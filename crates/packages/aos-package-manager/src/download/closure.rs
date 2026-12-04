//! Narinfo fetching, recursive closure traversal, and dependency-first ordering.

use super::*;

/// Fetch and parse the narinfo for each request in parallel.
///
/// Each GET hits `<mirror_url>/<storeHash>.narinfo`. The returned vector
/// preserves the input order. Fails fast on the first error.
///
/// # Errors
///
/// Returns an error if the request batch or metadata byte budget is exceeded,
/// any narinfo has too many references, a fetch fails (network error, missing
/// body, non-UTF-8 body, mismatched store path, or unparseable narinfo), or a
/// fetch task panics.
pub async fn fetch_narinfos(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<ResolvedDownload>> {
    let budget = Arc::new(MetadataBudget::new(MetadataLimits::default()));
    fetch_narinfos_with_budget(engine, requests, parallel, printer, budget).await
}

pub(super) async fn fetch_narinfos_with_budget(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
    budget: Arc<MetadataBudget>,
) -> Result<Vec<ResolvedDownload>> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    anyhow::ensure!(
        requests.len() <= budget.limits.closure_nodes,
        "narinfo request batch exceeds the closure node limit"
    );

    printer.info(&format!("Fetching {} narinfo(s)...", requests.len(),));

    let semaphore = Arc::new(Semaphore::new(parallel as usize));
    let mut handles = Vec::with_capacity(requests.len());

    for (idx, req) in requests.iter().enumerate() {
        let req_clone = req.clone();
        let engine = Arc::clone(&engine);
        let budget = Arc::clone(&budget);
        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .context("acquiring semaphore permit")?;

        let handle = tokio::spawn(async move {
            let result = fetch_one_narinfo(&engine, &req_clone, &budget).await;
            drop(permit);
            result.map(|(mirror_url, info)| {
                (
                    idx,
                    ResolvedDownload {
                        req: DownloadRequest {
                            // Pin the request to the mirror that actually
                            // served the narinfo, so the matching NAR is
                            // fetched from the same cache without re-probing.
                            mirror_url,
                            ..req_clone
                        },
                        narinfo: info,
                    },
                )
            })
        });

        handles.push(handle);
    }

    let mut buf: Vec<Option<ResolvedDownload>> = (0..requests.len()).map(|_| None).collect();
    for handle in handles {
        let (idx, resolved) = handle.await.context("narinfo task panicked")??;
        buf[idx] = Some(resolved);
    }

    buf.into_iter()
        .map(|slot| slot.context("missing resolved download slot"))
        .collect()
}

/// Fetch narinfos for the requested paths and all recursive NAR references.
///
/// References are fetched from the same cache mirror as the path that named
/// them. The returned vector is dependency-first, so callers can import the
/// downloaded NARs in order.
///
/// References whose store paths are already valid locally are not fetched
/// (checked via `nix-store --check-validity` between BFS waves).
///
/// # Errors
///
/// Returns an error if a narinfo fetch fails, the local store validity check
/// fails, the metadata, node, reference, edge, or depth budget is exceeded, or
/// the fetched reference graph contains a cycle.
pub async fn fetch_narinfo_closure(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<ResolvedDownload>> {
    fetch_narinfo_closure_with_policy(
        engine,
        requests,
        parallel,
        printer,
        filter_missing_download_requests,
        MetadataLimits::default(),
        None,
    )
    .await
}

/// Fetches a reference closure while restricting graph-backed traversal to
/// authenticated store-path hashes.
///
/// # Errors
///
/// Returns an error under the same conditions as [`fetch_narinfo_closure`], or
/// when a narinfo names a member outside `expected_hashes`.
pub(crate) async fn fetch_expected_narinfo_closure(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
    expected_hashes: &HashSet<String>,
) -> Result<Vec<ResolvedDownload>> {
    fetch_narinfo_closure_with_policy(
        engine,
        requests,
        parallel,
        printer,
        filter_missing_download_requests,
        MetadataLimits::default(),
        Some(expected_hashes),
    )
    .await
}

/// Fetches a closure and applies a closed signed-graph membership check when
/// every requested root belongs to the transaction's authenticated graph.
///
/// Mixed and legacy transactions retain cache discovery semantics while still
/// receiving the same byte, reference, node, edge, and depth limits.
///
/// # Errors
///
/// Returns an error under the same conditions as [`fetch_narinfo_closure`], or
/// when a graph-backed response introduces an unauthenticated member.
pub async fn fetch_narinfo_closure_for_trust(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
    trust: &TrustContext<'_>,
) -> Result<Vec<ResolvedDownload>> {
    let fully_graph_backed = requests
        .iter()
        .all(|request| trust.enforced(narinfo::store_hash(&request.store_path)));
    if fully_graph_backed {
        let expected = trust
            .attributed_hashes()
            .map(str::to_string)
            .collect::<HashSet<_>>();
        return fetch_expected_narinfo_closure(engine, requests, parallel, printer, &expected)
            .await;
    }

    fetch_narinfo_closure(engine, requests, parallel, printer).await
}

/// Fetches complete reference metadata, including paths already valid locally.
///
/// Admission needs every dependency's signed realization before checking its
/// pins. Local validity alone supplies neither those facts nor release authority.
///
/// # Errors
/// Rejects unavailable narinfos, malformed responses, exceeded closure
/// budgets, or reference cycles.
pub(crate) async fn fetch_complete_narinfo_closure(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<ResolvedDownload>> {
    fetch_narinfo_closure_with_policy(
        engine,
        requests,
        parallel,
        printer,
        |requests| std::future::ready(Ok(requests)),
        MetadataLimits::default(),
        None,
    )
    .await
}

pub(super) async fn fetch_narinfo_closure_with_policy<Filter, Future>(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
    mut filter_references: Filter,
    limits: MetadataLimits,
    expected_hashes: Option<&HashSet<String>>,
) -> Result<Vec<ResolvedDownload>>
where
    Filter: FnMut(Vec<DownloadRequest>) -> Future,
    Future: std::future::Future<Output = Result<Vec<DownloadRequest>>>,
{
    if requests.is_empty() {
        return Ok(Vec::new());
    }

    let mut fetched: HashMap<String, ResolvedDownload> = HashMap::new();
    let mut requested: HashSet<String> = HashSet::new();
    let mut pending = Vec::new();
    let mut depth = 0usize;
    let mut reference_edges = 0usize;
    let budget = Arc::new(MetadataBudget::new(limits));

    for request in requests {
        let hash = narinfo::store_hash(&request.store_path).to_string();
        if let Some(expected) = expected_hashes {
            anyhow::ensure!(
                expected.contains(&hash),
                "requested store path is outside the authenticated closure"
            );
        }
        if requested.insert(hash) {
            pending.push(request.clone());
        }
    }
    anyhow::ensure!(
        requested.len() <= limits.closure_nodes,
        "narinfo closure exceeds its node limit"
    );

    while !pending.is_empty() {
        let resolved = fetch_narinfos_with_budget(
            Arc::clone(&engine),
            &pending,
            parallel,
            printer,
            Arc::clone(&budget),
        )
        .await?;
        let mut candidates = Vec::new();

        for item in resolved {
            let hash = narinfo::store_hash(&item.narinfo.store_path).to_string();
            if fetched.contains_key(&hash) {
                continue;
            }

            reference_edges = reference_edges
                .checked_add(item.narinfo.references.len())
                .context("narinfo reference count overflow")?;
            anyhow::ensure!(
                reference_edges <= limits.closure_reference_edges,
                "narinfo closure exceeds its reference edge limit"
            );

            for reference in &item.narinfo.references {
                let reference_hash = narinfo::store_hash(reference).to_string();
                if let Some(expected) = expected_hashes {
                    anyhow::ensure!(
                        expected.contains(&reference_hash),
                        "narinfo references a store path outside the authenticated closure"
                    );
                }
                if fetched.contains_key(&reference_hash) || requested.contains(&reference_hash) {
                    continue;
                }
                requested.insert(reference_hash);
                anyhow::ensure!(
                    requested.len() <= limits.closure_nodes,
                    "narinfo closure exceeds its node limit"
                );
                candidates.push(DownloadRequest {
                    store_path: reference_store_path(reference, &item.narinfo.store_path),
                    mirror_url: item.req.mirror_url.clone(),
                    fallback_mirrors: item.req.fallback_mirrors.clone(),
                });
            }

            fetched.insert(hash, item);
        }

        if !candidates.is_empty() {
            depth = depth
                .checked_add(1)
                .context("narinfo closure depth overflow")?;
            anyhow::ensure!(
                depth <= limits.closure_depth,
                "narinfo closure exceeds its depth limit"
            );
        }
        pending = filter_references(candidates).await?;
    }

    order_narinfo_closure(requests, &fetched)
}

/// Drop candidate requests whose store paths are already valid locally,
/// keeping only those that actually need downloading.
pub(super) async fn filter_missing_download_requests(
    candidates: Vec<DownloadRequest>,
) -> Result<Vec<DownloadRequest>> {
    if candidates.is_empty() {
        return Ok(candidates);
    }

    let candidate_paths = candidates
        .iter()
        .map(|request| request.store_path.clone())
        .collect::<Vec<_>>();
    let missing = filter_missing(&candidate_paths).await?;
    let missing = missing.into_iter().collect::<HashSet<_>>();

    Ok(candidates
        .into_iter()
        .filter(|request| missing.contains(&request.store_path))
        .collect())
}

/// GET and parse a single narinfo document, falling through on cache misses.
///
/// Tries each cache in the request's [`mirror_chain`](DownloadRequest), in
/// priority order: a not-found (404 / `file://` miss) from one cache falls
/// through to the next, and only an all-caches miss surfaces the last
/// not-found error. Any non-miss error (hash mismatch, transient network,
/// unparseable body) fails immediately without consulting later caches.
///
/// Returns the base URL of the cache that served the narinfo alongside the
/// parsed document, so the NAR can be fetched from the same cache.
pub(super) async fn fetch_one_narinfo(
    engine: &TransferEngine,
    req: &DownloadRequest,
    budget: &MetadataBudget,
) -> Result<(String, NarInfo)> {
    let mut last_not_found: Option<anyhow::Error> = None;
    for mirror_url in req.mirror_chain() {
        let url = narinfo_url(mirror_url, &req.store_path);
        match fetch_one_narinfo_from(engine, &url, req, budget).await {
            Ok(info) => return Ok((mirror_url.to_string(), info)),
            Err(err) if is_not_found(&err) => {
                // Cache miss: fall through to the next cache in priority order.
                last_not_found = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_not_found
        .unwrap_or_else(|| anyhow::anyhow!("no cache configured for {}", req.store_path)))
}

/// GET and parse a single narinfo document from one specific cache URL.
pub(super) async fn fetch_one_narinfo_from(
    engine: &TransferEngine,
    url: &str,
    req: &DownloadRequest,
    budget: &MetadataBudget,
) -> Result<NarInfo> {
    let transfer_req = TransferRequest::get(url).with_maximum_bytes(budget.limits.document_bytes);
    let result = engine
        .execute(transfer_req)
        .await
        .with_context(|| format!("fetching {url}"))?;
    let body = result.body.ok_or_else(|| PackageError::DownloadError {
        message: format!("no response body for {url}"),
    })?;
    let text =
        std::str::from_utf8(&body).with_context(|| format!("narinfo body is not UTF-8: {url}"))?;
    let info = narinfo::parse(text)
        .with_context(|| format!("parsing narinfo for {} from {url}", req.store_path))?;
    anyhow::ensure!(
        info.store_path == req.store_path,
        "narinfo StorePath {} does not match requested path {}",
        info.store_path,
        req.store_path
    );
    budget.charge_document(body.len() as u64, info.references.len())?;
    Ok(info)
}

/// Expand a narinfo reference (bare basename or full path) to a full store
/// path, rooting basenames under the parent path's store directory.
pub(crate) fn reference_store_path(reference: &str, parent_store_path: &str) -> String {
    if reference.starts_with('/') {
        return reference.to_string();
    }

    let store_dir = parent_store_path
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or("/nix/store");
    format!("{store_dir}/{reference}")
}

/// Re-order an already-fetched set of narinfos into dependency-first order
/// rooted at `roots` (used when the caller fetched narinfos itself).
pub(crate) fn order_resolved_downloads(
    roots: &[DownloadRequest],
    resolved: Vec<ResolvedDownload>,
) -> Result<Vec<ResolvedDownload>> {
    let mut fetched = HashMap::new();

    for item in resolved {
        let hash = narinfo::store_hash(&item.narinfo.store_path).to_string();
        fetched.insert(hash, item);
    }

    order_narinfo_closure(roots, &fetched)
}

/// Topologically sort fetched narinfos so references precede referrers,
/// starting from each root.
pub(super) fn order_narinfo_closure(
    roots: &[DownloadRequest],
    fetched: &HashMap<String, ResolvedDownload>,
) -> Result<Vec<ResolvedDownload>> {
    let mut ordered = Vec::with_capacity(fetched.len());
    let mut pushed = HashSet::new();
    let mut visiting = HashSet::new();

    for root in roots {
        let hash = narinfo::store_hash(&root.store_path);
        push_narinfo_dependencies_first(hash, fetched, &mut pushed, &mut visiting, &mut ordered)?;
    }

    Ok(ordered)
}

/// Depth-first post-order push of one narinfo and its (fetched) references.
/// `visiting` tracks the current DFS stack so reference cycles are detected
/// rather than recursing forever; self-references are ignored.
pub(super) fn push_narinfo_dependencies_first(
    hash: &str,
    fetched: &HashMap<String, ResolvedDownload>,
    pushed: &mut HashSet<String>,
    visiting: &mut HashSet<String>,
    ordered: &mut Vec<ResolvedDownload>,
) -> Result<()> {
    if pushed.contains(hash) {
        return Ok(());
    }
    if !visiting.insert(hash.to_string()) {
        bail!("cycle in narinfo references at {hash}");
    }

    let item = fetched
        .get(hash)
        .with_context(|| format!("missing fetched narinfo for {hash}"))?;
    for reference in &item.narinfo.references {
        let reference_hash = narinfo::store_hash(reference);
        if reference_hash == hash {
            continue;
        }
        if fetched.contains_key(reference_hash) {
            push_narinfo_dependencies_first(reference_hash, fetched, pushed, visiting, ordered)?;
        }
    }

    visiting.remove(hash);
    pushed.insert(hash.to_string());
    ordered.push(item.clone());
    Ok(())
}

// ---------------------------------------------------------------------------
// Single-file download
// ---------------------------------------------------------------------------

