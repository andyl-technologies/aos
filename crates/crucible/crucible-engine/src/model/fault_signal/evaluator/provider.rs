//! DAG-backed normalized signal artifact providers and bounded content caches.

use super::sampling::{
    MappedTraceEntry, SeededFieldRequest, evaluate_seeded_field, map_trace_coordinate,
    numeric_as_i128, repeat_coordinate, sample_mapped_entries, trace_request_coordinate,
};
use super::*;

const MAX_CACHED_VERIFIED_PROVENANCE: usize = 4_096;
const MAX_CACHED_TRACE_MANIFESTS: usize = 256;
const MAX_CACHED_TRACE_CHUNKS: usize = 256;
const MAX_CACHED_SPATIAL_ARTIFACTS: usize = 128;
const MAX_CACHED_INVERSE_CDF_TABLES: usize = 256;

struct BoundedContentSet {
    order: VecDeque<ContentHash>,
    entries: HashSet<ContentHash>,
    capacity: usize,
}

impl BoundedContentSet {
    fn new(capacity: usize) -> Self {
        Self {
            order: VecDeque::new(),
            entries: HashSet::new(),
            capacity,
        }
    }

    fn contains(&self, key: &ContentHash) -> bool {
        self.entries.contains(key)
    }

    fn insert(&mut self, key: ContentHash) {
        if self.capacity == 0 || self.entries.contains(&key) {
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.entries.insert(key);
        self.order.push_back(key);
    }
}

struct BoundedContentCache<V> {
    order: VecDeque<ContentHash>,
    entries: HashMap<ContentHash, V>,
    capacity: usize,
}

impl<V> BoundedContentCache<V> {
    fn new(capacity: usize) -> Self {
        Self {
            order: VecDeque::new(),
            entries: HashMap::new(),
            capacity,
        }
    }

    fn get(&self, key: &ContentHash) -> Option<&V> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: ContentHash, value: V) {
        if self.capacity == 0 || self.entries.contains_key(&key) {
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.entries.insert(key, value);
        self.order.push_back(key);
    }
}

struct SignalArtifactCache {
    verified_provenance: BoundedContentSet,
    trace_manifests: BoundedContentCache<Arc<SignalTraceManifest>>,
    trace_chunks: BoundedContentCache<Arc<SignalTraceChunk>>,
    spatial_artifacts: BoundedContentCache<Arc<[u8]>>,
    inverse_cdf_tables: BoundedContentCache<Arc<InverseCdfTable>>,
}

impl SignalArtifactCache {
    fn new() -> Self {
        Self {
            verified_provenance: BoundedContentSet::new(MAX_CACHED_VERIFIED_PROVENANCE),
            trace_manifests: BoundedContentCache::new(MAX_CACHED_TRACE_MANIFESTS),
            trace_chunks: BoundedContentCache::new(MAX_CACHED_TRACE_CHUNKS),
            spatial_artifacts: BoundedContentCache::new(MAX_CACHED_SPATIAL_ARTIFACTS),
            inverse_cdf_tables: BoundedContentCache::new(MAX_CACHED_INVERSE_CDF_TABLES),
        }
    }
}

struct CachingSpatialDagStore<'a> {
    store: &'a dyn DagStore,
    cache: &'a RwLock<SignalArtifactCache>,
}

impl DagStore for CachingSpatialDagStore<'_> {
    fn put(&self, bytes: &[u8]) -> Result<ContentHash, DagStoreError> {
        self.store.put(bytes)
    }

    fn get(&self, key: &ContentHash) -> Result<Vec<u8>, DagStoreError> {
        if let Ok(cache) = self.cache.read()
            && let Some(bytes) = cache.spatial_artifacts.get(key)
        {
            return Ok(bytes.to_vec());
        }
        let bytes = self.store.get(key)?;
        if ContentHash::from_bytes(&bytes) == *key
            && let Ok(mut cache) = self.cache.write()
        {
            cache
                .spatial_artifacts
                .insert(*key, Arc::from(bytes.as_slice()));
        }
        Ok(bytes)
    }

    fn exists(&self, key: &ContentHash) -> Result<bool, DagStoreError> {
        self.store.exists(key)
    }

    fn delete(&self, key: &ContentHash) -> Result<bool, DagStoreError> {
        self.store.delete(key)
    }
}

/// Production artifact provider backed by Crucible's content-addressed store.
pub struct DagSignalArtifactProvider<'a> {
    store: &'a dyn DagStore,
    cache: Option<&'a RwLock<SignalArtifactCache>>,
}

impl<'a> DagSignalArtifactProvider<'a> {
    /// Wraps a content-addressed artifact store.
    #[must_use]
    pub const fn new(store: &'a dyn DagStore) -> Self {
        Self { store, cache: None }
    }

    const fn with_cache(store: &'a dyn DagStore, cache: &'a RwLock<SignalArtifactCache>) -> Self {
        Self {
            store,
            cache: Some(cache),
        }
    }

    fn get(&self, content: &ContentHash) -> Result<Vec<u8>, SignalEvaluationError> {
        let bytes = self
            .store
            .get(content)
            .map_err(SignalEvaluationError::Store)?;
        if ContentHash::from_bytes(&bytes) != *content {
            return Err(SignalEvaluationError::ArtifactContentMismatch(*content));
        }
        Ok(bytes)
    }
}

impl SignalArtifactProvider for DagSignalArtifactProvider<'_> {
    fn inverse_cdf_table(
        &self,
        content: &ContentHash,
    ) -> Result<InverseCdfTable, SignalEvaluationError> {
        if let Some(cache) = self.cache
            && let Ok(guard) = cache.read()
            && let Some(table) = guard.inverse_cdf_tables.get(content)
        {
            return Ok((**table).clone());
        }
        let table =
            InverseCdfTable::decode(&self.get(content)?).map_err(SignalEvaluationError::Sampler)?;
        if let Some(cache) = self.cache
            && let Ok(mut guard) = cache.write()
        {
            guard
                .inverse_cdf_tables
                .insert(*content, Arc::new(table.clone()));
        }
        Ok(table)
    }

    fn evaluate_artifact_source(
        &self,
        node: &SignalNode,
        source: &SignalSourceSpecification,
        coordinate: &SignalCoordinate,
        same_coordinate_sequence: u64,
        choice: &SignalChoiceContext,
        inputs: &[EvaluatedSignal],
        resource_limits: FaultResourceLimits,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        match source {
            SignalSourceSpecification::Trace {
                artifact,
                raw_provenance,
                channel,
                quality_channel,
                quality_accept,
                interpolation,
                before,
                after,
                missing,
                time_mapping,
            } => self.evaluate_trace(TraceEvaluationRequest {
                node,
                artifact: *artifact,
                raw_provenance: *raw_provenance,
                channel_id: channel,
                quality_channel: quality_channel.as_ref(),
                quality_accept: *quality_accept,
                interpolation: *interpolation,
                before,
                after,
                missing: *missing,
                mapping: time_mapping.as_ref(),
                coordinate,
                same_coordinate_sequence,
                resource_limits,
            }),
            SignalSourceSpecification::SeededField {
                field_seed_domain,
                coordinate_frame,
                quantization_mm,
                correlation_mm,
                distribution,
                distribution_parameters,
            } => evaluate_seeded_field(SeededFieldRequest {
                node,
                field_seed_domain,
                coordinate_frame,
                quantization_mm: *quantization_mm,
                correlation_mm: *correlation_mm,
                distribution,
                parameters: distribution_parameters,
                coordinate,
                choice,
            }),
            SignalSourceSpecification::PointSet { .. }
            | SignalSourceSpecification::RegularGrid { .. }
            | SignalSourceSpecification::TiledGrid { .. }
            | SignalSourceSpecification::ZoneMap { .. }
            | SignalSourceSpecification::PathProfile { .. }
            | SignalSourceSpecification::TransmitterField { .. } => {
                self.evaluate_spatial_artifact(node, source, coordinate, inputs)
            }
            _ => Err(SignalEvaluationError::ArtifactSourceRequired(
                node.id.clone(),
            )),
        }
    }
}

/// Production artifact provider that owns a shared content-addressed store.
///
/// This form is suitable for long-lived scheduler continuations, while
/// [`DagSignalArtifactProvider`] remains convenient for scoped evaluation.
/// Validated immutable artifacts are retained in a bounded in-memory cache
/// keyed strictly by [`ContentHash`].
#[derive(Clone)]
pub struct OwnedDagSignalArtifactProvider {
    store: Arc<dyn DagStore>,
    cache: Arc<RwLock<SignalArtifactCache>>,
}

impl OwnedDagSignalArtifactProvider {
    /// Wraps a shared production content-addressed store.
    #[must_use]
    pub fn new(store: Arc<dyn DagStore>) -> Self {
        Self {
            store,
            cache: Arc::new(RwLock::new(SignalArtifactCache::new())),
        }
    }
}

impl SignalArtifactProvider for OwnedDagSignalArtifactProvider {
    fn inverse_cdf_table(
        &self,
        content: &ContentHash,
    ) -> Result<InverseCdfTable, SignalEvaluationError> {
        DagSignalArtifactProvider::with_cache(self.store.as_ref(), self.cache.as_ref())
            .inverse_cdf_table(content)
    }

    fn evaluate_artifact_source(
        &self,
        node: &SignalNode,
        source: &SignalSourceSpecification,
        coordinate: &SignalCoordinate,
        same_coordinate_sequence: u64,
        choice: &SignalChoiceContext,
        inputs: &[EvaluatedSignal],
        resource_limits: FaultResourceLimits,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        DagSignalArtifactProvider::with_cache(self.store.as_ref(), self.cache.as_ref())
            .evaluate_artifact_source(
                node,
                source,
                coordinate,
                same_coordinate_sequence,
                choice,
                inputs,
                resource_limits,
            )
    }
}

impl DagSignalArtifactProvider<'_> {
    fn evaluate_spatial_artifact(
        &self,
        node: &SignalNode,
        source: &SignalSourceSpecification,
        coordinate: &SignalCoordinate,
        inputs: &[EvaluatedSignal],
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        if let Some(cache) = self.cache {
            let store = CachingSpatialDagStore {
                store: self.store,
                cache,
            };
            evaluate_normalized_spatial_source(&store, node, source, coordinate, inputs)
        } else {
            evaluate_normalized_spatial_source(self.store, node, source, coordinate, inputs)
        }
    }

    fn load_trace_manifest(
        &self,
        artifact: ContentHash,
        chunk_limit: usize,
    ) -> Result<Arc<SignalTraceManifest>, SignalEvaluationError> {
        if let Some(cache) = self.cache
            && let Ok(guard) = cache.read()
            && let Some(manifest) = guard.trace_manifests.get(&artifact)
        {
            let total_chunks = manifest
                .channels
                .iter()
                .try_fold(0_usize, |total, channel| {
                    total.checked_add(channel.chunks.len())
                })
                .ok_or(SignalEvaluationError::Trace(TraceError::MalformedCodec))?;
            if total_chunks > chunk_limit {
                return Err(SignalEvaluationError::Trace(TraceError::MalformedCodec));
            }
            return Ok(Arc::clone(manifest));
        }
        let manifest =
            SignalTraceManifest::decode_with_chunk_limit(&self.get(&artifact)?, chunk_limit)
                .map_err(SignalEvaluationError::Trace)?;
        let manifest = Arc::new(manifest);
        if let Some(cache) = self.cache
            && let Ok(mut guard) = cache.write()
        {
            guard
                .trace_manifests
                .insert(artifact, Arc::clone(&manifest));
        }
        Ok(manifest)
    }

    fn verify_raw_provenance_exists(
        &self,
        raw_provenance: &ContentHash,
    ) -> Result<bool, SignalEvaluationError> {
        if let Some(cache) = self.cache
            && let Ok(guard) = cache.read()
            && guard.verified_provenance.contains(raw_provenance)
        {
            return Ok(true);
        }
        let exists = self
            .store
            .exists(raw_provenance)
            .map_err(SignalEvaluationError::Store)?;
        if exists
            && let Some(cache) = self.cache
            && let Ok(mut guard) = cache.write()
        {
            guard.verified_provenance.insert(*raw_provenance);
        }
        Ok(exists)
    }

    fn load_trace_chunk(
        &self,
        content: ContentHash,
    ) -> Result<Arc<SignalTraceChunk>, SignalEvaluationError> {
        if let Some(cache) = self.cache
            && let Ok(guard) = cache.read()
            && let Some(chunk) = guard.trace_chunks.get(&content)
        {
            return Ok(Arc::clone(chunk));
        }
        let chunk =
            SignalTraceChunk::decode(&self.get(&content)?).map_err(SignalEvaluationError::Trace)?;
        let chunk = Arc::new(chunk);
        if let Some(cache) = self.cache
            && let Ok(mut guard) = cache.write()
        {
            guard.trace_chunks.insert(content, Arc::clone(&chunk));
        }
        Ok(chunk)
    }

    fn evaluate_trace(
        &self,
        request: TraceEvaluationRequest<'_>,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        let TraceEvaluationRequest {
            node,
            artifact,
            raw_provenance,
            channel_id,
            quality_channel,
            quality_accept,
            interpolation,
            before,
            after,
            missing,
            mapping,
            coordinate,
            same_coordinate_sequence,
            resource_limits,
        } = request;
        let chunk_limit = usize::try_from(resource_limits.trace_chunks_total)
            .map_err(|_| SignalEvaluationError::ResourceLimit)?;
        let manifest = self.load_trace_manifest(artifact, chunk_limit)?;
        if manifest.content != artifact
            || manifest.provenance.raw_content != Some(raw_provenance)
            || !self.verify_raw_provenance_exists(&raw_provenance)?
        {
            return Err(SignalEvaluationError::TraceProvenanceMismatch);
        }
        let channel = manifest
            .channels
            .iter()
            .find(|channel| &channel.id == channel_id)
            .ok_or_else(|| SignalEvaluationError::MissingTraceChannel(channel_id.clone()))?;
        if channel.shape != node.output {
            return Err(SignalEvaluationError::TraceShapeMismatch(node.id.clone()));
        }
        let simulation_coordinate = trace_request_coordinate(coordinate)?;
        let event_sequence = channel.event_channel.then_some(same_coordinate_sequence);
        let result = self.sample_trace_channel(TraceChannelSampleRequest {
            channel,
            coordinate: simulation_coordinate,
            event_sequence,
            interpolation,
            before,
            after,
            missing,
            mapping,
        })?;
        if let (Some(quality_channel), Some(quality_accept)) = (quality_channel, quality_accept) {
            let quality = manifest
                .channels
                .iter()
                .find(|channel| &channel.id == quality_channel)
                .ok_or_else(|| {
                    SignalEvaluationError::MissingTraceChannel(quality_channel.clone())
                })?;
            let quality = self.sample_trace_channel(TraceChannelSampleRequest {
                channel: quality,
                coordinate: simulation_coordinate,
                event_sequence: None,
                interpolation: SignalInterpolation::HoldPrevious,
                before: &SignalBoundaryBehavior::Error,
                after: &SignalBoundaryBehavior::Hold,
                missing: MissingSampleBehavior::Error,
                mapping,
            })?;
            let quality = quality.value()?;
            if numeric_as_i128(quality)? < i128::from(quality_accept) {
                return match missing {
                    MissingSampleBehavior::Inactive => Ok(EvaluatedSignal::Inactive),
                    _ => Err(SignalEvaluationError::TraceQualityRejected),
                };
            }
        }
        Ok(result)
    }

    fn sample_trace_channel(
        &self,
        request: TraceChannelSampleRequest<'_>,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        let TraceChannelSampleRequest {
            channel,
            mut coordinate,
            event_sequence,
            interpolation,
            before,
            after,
            missing,
            mapping,
        } = request;
        if channel.event_channel != event_sequence.is_some() {
            return Err(SignalEvaluationError::TraceEventCoordinateMismatch);
        }
        let first = map_trace_coordinate(channel.chunks[0].first_coordinate, mapping)?;
        let last = map_trace_coordinate(
            channel.chunks[channel.chunks.len() - 1].last_coordinate,
            mapping,
        )?;
        if coordinate < first {
            if matches!(before, SignalBoundaryBehavior::Repeat) {
                coordinate = repeat_coordinate(coordinate, first, last)?;
            } else {
                let nearest = self.load_trace_edge(channel, true)?;
                return evaluate_boundary(before, Some(&nearest.value), None);
            }
        } else if coordinate > last {
            if matches!(after, SignalBoundaryBehavior::Repeat) {
                coordinate = repeat_coordinate(coordinate, first, last)?;
            } else {
                let nearest = self.load_trace_edge(channel, false)?;
                return evaluate_boundary(after, Some(&nearest.value), None);
            }
        }
        let candidate = channel.chunks.partition_point(|chunk| {
            map_trace_coordinate(chunk.last_coordinate, mapping).is_ok_and(|last| last < coordinate)
        });
        let candidate = candidate.min(channel.chunks.len() - 1);
        let mut start = candidate;
        let mut end = candidate + 1;
        let mut mapped = self.load_mapped_trace_chunk(channel, candidate, mapping)?;
        loop {
            let lower = mapped.iter().any(|entry| {
                entry.coordinate <= coordinate && entry.validity == TraceValidity::Valid
            });
            let upper = mapped.iter().any(|entry| {
                entry.coordinate >= coordinate && entry.validity == TraceValidity::Valid
            });
            let exact_event = event_sequence.is_some_and(|sequence| {
                mapped.iter().any(|entry| {
                    entry.coordinate == coordinate && entry.event_sequence == Some(sequence)
                })
            });
            let need_upper = matches!(
                interpolation,
                SignalInterpolation::Nearest | SignalInterpolation::Linear { .. }
            );
            let expand_left = !channel.event_channel && !lower && start > 0;
            let expand_right = if channel.event_channel {
                if !exact_event && end < channel.chunks.len() {
                    map_trace_coordinate(channel.chunks[end].first_coordinate, mapping)?
                        <= coordinate
                } else {
                    false
                }
            } else {
                need_upper && !upper && end < channel.chunks.len()
            };
            if !expand_left && !expand_right {
                break;
            }
            if expand_left {
                start -= 1;
                let mut preceding = self.load_mapped_trace_chunk(channel, start, mapping)?;
                preceding.append(&mut mapped);
                mapped = preceding;
            }
            if expand_right {
                mapped.extend(self.load_mapped_trace_chunk(channel, end, mapping)?);
                end += 1;
            }
        }
        if mapped.windows(2).any(|pair| {
            if channel.event_channel {
                (pair[0].coordinate, pair[0].event_sequence)
                    >= (pair[1].coordinate, pair[1].event_sequence)
            } else {
                pair[0].coordinate >= pair[1].coordinate
            }
        }) {
            return Err(SignalEvaluationError::NonMonotoneTraceMapping);
        }
        sample_mapped_entries(
            &mut mapped,
            coordinate,
            event_sequence,
            interpolation,
            missing,
        )
    }

    fn load_mapped_trace_chunk(
        &self,
        channel: &TraceChannel,
        index: usize,
        mapping: Option<&TraceTimeMapping>,
    ) -> Result<Vec<MappedTraceEntry>, SignalEvaluationError> {
        let reference = &channel.chunks[index];
        let chunk = self.load_trace_chunk(reference.content)?;
        if chunk.content != reference.content
            || chunk.channel != channel.id
            || chunk.event_channel != channel.event_channel
            || chunk.reference() != *reference
        {
            return Err(SignalEvaluationError::TraceChunkMismatch(reference.content));
        }
        chunk
            .entries
            .iter()
            .map(|entry| {
                Ok(MappedTraceEntry {
                    coordinate: map_trace_coordinate(entry.coordinate, mapping)?,
                    event_sequence: entry.event_sequence,
                    value: entry.value.clone(),
                    validity: entry.validity,
                })
            })
            .collect()
    }

    fn load_trace_edge(
        &self,
        channel: &TraceChannel,
        first: bool,
    ) -> Result<TraceEntry, SignalEvaluationError> {
        for offset in 0..channel.chunks.len() {
            let index = if first {
                offset
            } else {
                channel.chunks.len() - 1 - offset
            };
            let reference = &channel.chunks[index];
            let chunk = self.load_trace_chunk(reference.content)?;
            if chunk.content != reference.content
                || chunk.channel != channel.id
                || chunk.event_channel != channel.event_channel
                || chunk.reference() != *reference
            {
                return Err(SignalEvaluationError::TraceChunkMismatch(reference.content));
            }
            let entry = if first {
                chunk
                    .entries
                    .iter()
                    .find(|entry| entry.validity == TraceValidity::Valid)
            } else {
                chunk
                    .entries
                    .iter()
                    .rev()
                    .find(|entry| entry.validity == TraceValidity::Valid)
            };
            if let Some(entry) = entry {
                return Ok(entry.clone());
            }
        }
        Err(SignalEvaluationError::TraceSampleMissing)
    }
}

struct TraceEvaluationRequest<'a> {
    node: &'a SignalNode,
    artifact: ContentHash,
    raw_provenance: ContentHash,
    channel_id: &'a SignalId,
    quality_channel: Option<&'a SignalId>,
    quality_accept: Option<i64>,
    interpolation: SignalInterpolation,
    before: &'a SignalBoundaryBehavior,
    after: &'a SignalBoundaryBehavior,
    missing: MissingSampleBehavior,
    mapping: Option<&'a TraceTimeMapping>,
    coordinate: &'a SignalCoordinate,
    same_coordinate_sequence: u64,
    resource_limits: FaultResourceLimits,
}

struct TraceChannelSampleRequest<'a> {
    channel: &'a TraceChannel,
    coordinate: u64,
    event_sequence: Option<u64>,
    interpolation: SignalInterpolation,
    before: &'a SignalBoundaryBehavior,
    after: &'a SignalBoundaryBehavior,
    missing: MissingSampleBehavior,
    mapping: Option<&'a TraceTimeMapping>,
}
