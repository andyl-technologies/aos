//! Live `/proc` resource and isolation audit for the five-guest Envoy HotFork.

use super::*;

#[derive(Debug)]
struct ProductQemuResources {
    pid: u32,
    parent_pid: u32,
    mappings: usize,
    descriptors: usize,
    threads: u64,
    private_dirty_kib: u64,
    writable_shared_guest_mappings: usize,
    ring_backings: BTreeSet<(String, u64)>,
    overlay_backings: BTreeSet<(u64, u64)>,
    read_only_overlay_backings: BTreeSet<(u64, u64)>,
}

#[derive(Debug)]
pub(super) struct ProductHotForkResourceAudit {
    sources: Vec<ProductQemuResources>,
    children: Vec<ProductQemuResources>,
}

impl ProductHotForkResourceAudit {
    pub(super) fn verify_source_dirty_growth(&self) -> Result<(), Box<dyn Error>> {
        let mut growth_kib = 0_u64;
        for source in &self.sources {
            let path = PathBuf::from(format!("/proc/{}", source.pid));
            if !path.exists() {
                return Err(format!(
                    "frozen Envoy HotFork source {} vanished before service stop",
                    source.pid
                )
                .into());
            }
            let now = proc_field_kib(&path.join("smaps_rollup"), "Private_Dirty:")?;
            growth_kib = growth_kib.saturating_add(now.saturating_sub(source.private_dirty_kib));
        }
        if growth_kib > 512 * 1024 {
            return Err(format!(
                "frozen five-node Envoy source dirtied {growth_kib} KiB after its child ran"
            )
            .into());
        }
        Ok(())
    }

    pub(super) fn verify_process_cleanup(&self) -> Result<(), Box<dyn Error>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = self
                .sources
                .iter()
                .chain(&self.children)
                .map(|process| process.pid)
                .filter(|pid| PathBuf::from(format!("/proc/{pid}")).exists())
                .collect::<Vec<_>>();
            if remaining.is_empty() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "packaged Envoy service left hot-fork QEMU processes {remaining:?}"
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

pub(super) fn wait_for_envoy_hot_fork_resources(
    service_pid: u32,
    canceled: &std::sync::atomic::AtomicBool,
) -> Result<ProductHotForkResourceAudit, String> {
    let deadline = Instant::now() + Duration::from_secs(1800);
    while Instant::now() < deadline && !canceled.load(std::sync::atomic::Ordering::Acquire) {
        if let Some(audit) = sample_envoy_hot_fork_resources(service_pid)? {
            return Ok(audit);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("five-node Envoy HotFork never exposed five live source/child QEMU pairs with private ring and overlay resources".into())
}

fn sample_envoy_hot_fork_resources(
    service_pid: u32,
) -> Result<Option<ProductHotForkResourceAudit>, String> {
    let expected_qemu = required_path("CRUCIBLE_FLIGHT_QEMU")
        .map_err(|error| error.to_string())?
        .to_string_lossy()
        .into_owned();
    let descendants =
        descendant_process_commands(service_pid).map_err(|error| error.to_string())?;
    let qemu_pids = descendants
        .into_iter()
        .filter(|(_, arguments)| arguments.first() == Some(&expected_qemu))
        .map(|(pid, _)| pid)
        .collect::<Vec<_>>();
    if qemu_pids.len() != 10 {
        return Ok(None);
    }

    let mut processes = BTreeMap::new();
    for pid in qemu_pids {
        let Some(resources) = product_qemu_resources(pid)? else {
            return Ok(None);
        };
        processes.insert(pid, resources);
    }
    validate_envoy_hot_fork_pairs(processes)
}

fn validate_envoy_hot_fork_pairs(
    mut processes: BTreeMap<u32, ProductQemuResources>,
) -> Result<Option<ProductHotForkResourceAudit>, String> {
    if processes.len() != 10 {
        return Ok(None);
    }
    let child_pids = processes
        .values()
        .filter(|process| processes.contains_key(&process.parent_pid))
        .map(|process| process.pid)
        .collect::<Vec<_>>();
    if child_pids.len() != 5 {
        return Ok(None);
    }

    let mut sources = Vec::new();
    let mut children = Vec::new();
    let mut ring_backings = BTreeSet::new();
    let mut overlay_backings = BTreeSet::new();
    for child_pid in child_pids {
        let Some(child) = processes.remove(&child_pid) else {
            return Ok(None);
        };
        let Some(source) = processes.remove(&child.parent_pid) else {
            return Ok(None);
        };
        let source_has_overlay =
            !source.read_only_overlay_backings.is_empty() || !source.overlay_backings.is_empty();
        if source.ring_backings.is_empty()
            || child.ring_backings.is_empty()
            || !source_has_overlay
            || child.overlay_backings.is_empty()
        {
            return Ok(None);
        }
        if !source.ring_backings.is_disjoint(&child.ring_backings) {
            // A just-forked child has not yet replaced the inherited mapping.
            return Ok(None);
        }
        // PREPARE seals the frozen source read-only; the child holds a private
        // writable overlay and may share the source's immutable basis read-only.
        if !source
            .read_only_overlay_backings
            .is_disjoint(&source.overlay_backings)
            || !source
                .read_only_overlay_backings
                .is_disjoint(&child.overlay_backings)
            || !child
                .read_only_overlay_backings
                .is_disjoint(&child.overlay_backings)
            || !source.overlay_backings.is_disjoint(&child.overlay_backings)
        {
            return Ok(None);
        }
        if source
            .read_only_overlay_backings
            .iter()
            .chain(&source.overlay_backings)
            .chain(&child.overlay_backings)
            .any(|backing| !overlay_backings.insert(*backing))
            || source
                .ring_backings
                .iter()
                .chain(&child.ring_backings)
                .any(|backing| !ring_backings.insert(backing.clone()))
        {
            return Ok(None);
        }
        sources.push(source);
        children.push(child);
    }

    let total_descriptors = sources
        .iter()
        .chain(&children)
        .map(|process| process.descriptors)
        .sum::<usize>();
    let total_threads = sources
        .iter()
        .chain(&children)
        .map(|process| process.threads)
        .sum::<u64>();
    let child_private_dirty_kib = children
        .iter()
        .map(|process| process.private_dirty_kib)
        .sum::<u64>();
    // Each guest has 512 MiB RAM. A full private copy of every child's RAM
    // would exceed this half-RAM-per-child dirty ceiling at child readiness.
    const MAX_CHILD_PRIVATE_DIRTY_KIB: u64 = 5 * 256 * 1024;
    if total_descriptors > 16_384
        || total_threads > 256
        || child_private_dirty_kib > MAX_CHILD_PRIVATE_DIRTY_KIB
        || sources
            .iter()
            .chain(&children)
            .any(|process| process.mappings == 0 || process.writable_shared_guest_mappings > 0)
    {
        return Err(format!(
            "Envoy HotFork exceeded product resource limits: descriptors={total_descriptors}, threads={total_threads}, child_private_dirty_kib={child_private_dirty_kib}"
        ));
    }
    Ok(Some(ProductHotForkResourceAudit { sources, children }))
}

fn product_qemu_resources(pid: u32) -> Result<Option<ProductQemuResources>, String> {
    product_qemu_resources_at(pid, &PathBuf::from(format!("/proc/{pid}")))
}

fn product_qemu_resources_at(
    pid: u32,
    process: &Path,
) -> Result<Option<ProductQemuResources>, String> {
    let Ok(stat) = fs::read_to_string(process.join("stat")) else {
        return Ok(None);
    };
    let Some(parent_pid) = stat
        .rsplit_once(") ")
        .and_then(|(_, fields)| fields.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u32>().ok())
    else {
        return Ok(None);
    };
    let Ok(maps) = fs::read_to_string(process.join("maps")) else {
        return Ok(None);
    };
    let ring_backings = maps
        .lines()
        .filter(|line| line.contains("memfd:crucible-qemu-shmem"))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let _address = fields.next()?;
            let _access = fields.next()?;
            let _offset = fields.next()?;
            let device = fields.next()?.to_owned();
            let inode = fields.next()?.parse::<u64>().ok()?;
            Some((device, inode))
        })
        .collect::<BTreeSet<_>>();
    let writable_shared_guest_mappings = maps
        .lines()
        .filter(|line| {
            let mut fields = line.split_whitespace();
            let Some(range) = fields.next() else {
                return false;
            };
            if !fields
                .next()
                .is_some_and(|access| access.starts_with("rw-s"))
            {
                return false;
            }
            let Some((start, end)) = range.split_once('-') else {
                return false;
            };
            match (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16)) {
                (Ok(start), Ok(end)) => end.saturating_sub(start) >= 256 * 1024 * 1024,
                _ => false,
            }
        })
        .count();

    let Ok(descriptors) = fs::read_dir(process.join("fd")) else {
        return Ok(None);
    };
    let mut descriptor_count = 0;
    let mut overlay_backings = BTreeSet::new();
    let mut read_only_overlay_backings = BTreeSet::new();
    for descriptor in descriptors {
        let Ok(descriptor) = descriptor else {
            return Ok(None);
        };
        descriptor_count += 1;
        let Ok(target) = fs::read_link(descriptor.path()) else {
            return Ok(None);
        };
        if !target
            .to_string_lossy()
            .contains("crucible-root-overlay.qcow2")
        {
            continue;
        }
        let Ok(fdinfo) = fs::read_to_string(process.join("fdinfo").join(descriptor.file_name()))
        else {
            return Ok(None);
        };
        let Some(flags) = fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| u64::from_str_radix(value, 8).ok())
        else {
            return Ok(None);
        };
        if flags & 0o3 == 0o3 || flags & u64::from(rustix::fs::OFlags::PATH.bits()) != 0 {
            return Ok(None);
        }
        let Ok(metadata) = fs::metadata(descriptor.path()) else {
            return Ok(None);
        };
        if !metadata.is_file() || metadata.ino() == 0 {
            return Ok(None);
        }
        let identity = (metadata.dev(), metadata.ino());
        if flags & 0o3 == 0 {
            read_only_overlay_backings.insert(identity);
        } else {
            overlay_backings.insert(identity);
        }
    }
    let Ok(status) = fs::read_to_string(process.join("status")) else {
        return Ok(None);
    };
    let Some(threads) = proc_field(&status, "Threads:") else {
        return Ok(None);
    };
    let Ok(private_dirty_kib) = proc_field_kib(&process.join("smaps_rollup"), "Private_Dirty:")
    else {
        return Ok(None);
    };

    Ok(Some(ProductQemuResources {
        pid,
        parent_pid,
        mappings: maps.lines().count(),
        descriptors: descriptor_count,
        threads,
        private_dirty_kib,
        writable_shared_guest_mappings,
        ring_backings,
        overlay_backings,
        read_only_overlay_backings,
    }))
}

fn proc_field_kib(path: &Path, field: &str) -> Result<u64, Box<dyn Error>> {
    let content = fs::read_to_string(path)?;
    proc_field(&content, field).ok_or_else(|| format!("{} omitted {field}", path.display()).into())
}

fn proc_field(content: &str, field: &str) -> Option<u64> {
    content
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_fixture(
        directory: &Path,
        pid: u32,
        parent_pid: u32,
        ring_inode: u64,
    ) -> Result<(), Box<dyn Error>> {
        fs::create_dir_all(directory.join("fd"))?;
        fs::create_dir_all(directory.join("fdinfo"))?;
        fs::write(
            directory.join("stat"),
            format!("{pid} (qemu-system-x86) S {parent_pid} 1 1 0 -1 0\n"),
        )?;
        fs::write(
            directory.join("maps"),
            format!(
                "1000-2000 rw-s 00000000 00:01 {ring_inode} /memfd:crucible-qemu-shmem (deleted)\n"
            ),
        )?;
        fs::write(directory.join("status"), "Name:\tqemu\nThreads:\t4\n")?;
        fs::write(
            directory.join("smaps_rollup"),
            "Private_Dirty:      1024 kB\n",
        )?;
        Ok(())
    }

    fn attach_overlay_fd(
        directory: &Path,
        fd_name: &str,
        overlay_path: &Path,
        writable: bool,
    ) -> Result<(u64, u64), Box<dyn Error>> {
        use std::os::fd::AsFd;

        let file = if writable {
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(overlay_path)?
        } else {
            if !overlay_path.exists() {
                fs::write(overlay_path, b"sealed-qcow2")?;
            }
            fs::File::open(overlay_path)?
        };
        symlink(overlay_path, directory.join("fd").join(fd_name))?;
        let flags = rustix::fs::fcntl_getfl(file.as_fd())?;
        fs::write(
            directory.join("fdinfo").join(fd_name),
            format!("flags:\t{:o}\n", flags.bits()),
        )?;
        let metadata = file.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }

    fn five_pair_fixture(
        child_shares_source_basis_ro: bool,
    ) -> BTreeMap<u32, ProductQemuResources> {
        let mut processes = BTreeMap::new();
        for index in 0_u32..5 {
            let source_pid = 100 + index;
            let child_pid = 200 + index;
            let source_overlay = (1, u64::from(1_000 + index));
            let child_overlay = (1, u64::from(2_000 + index));

            processes.insert(
                source_pid,
                ProductQemuResources {
                    pid: source_pid,
                    parent_pid: 1,
                    mappings: 32,
                    descriptors: 16,
                    threads: 4,
                    private_dirty_kib: 1024,
                    writable_shared_guest_mappings: 0,
                    ring_backings: BTreeSet::from([("00:01".into(), u64::from(10 + index))]),
                    overlay_backings: BTreeSet::new(),
                    read_only_overlay_backings: BTreeSet::from([source_overlay]),
                },
            );
            processes.insert(
                child_pid,
                ProductQemuResources {
                    pid: child_pid,
                    parent_pid: source_pid,
                    mappings: 32,
                    descriptors: 16,
                    threads: 4,
                    private_dirty_kib: 2048,
                    writable_shared_guest_mappings: 0,
                    ring_backings: BTreeSet::from([("00:01".into(), u64::from(20 + index))]),
                    overlay_backings: BTreeSet::from([child_overlay]),
                    read_only_overlay_backings: if child_shares_source_basis_ro {
                        BTreeSet::from([source_overlay])
                    } else {
                        BTreeSet::new()
                    },
                },
            );
        }
        processes
    }

    #[test]
    fn resource_audit_accepts_five_read_only_sealed_sources_and_private_writable_children() {
        let audit = validate_envoy_hot_fork_pairs(five_pair_fixture(false))
            .expect("valid pairs should not error")
            .expect("five read-only sources with private writable children must pass");
        assert_eq!(audit.sources.len(), 5);
        assert_eq!(audit.children.len(), 5);

        let audit_with_ro_backing = validate_envoy_hot_fork_pairs(five_pair_fixture(true))
            .expect("valid pairs with shared read-only backing should not error")
            .expect("child reading immutable source basis read-only must pass");
        assert_eq!(audit_with_ro_backing.sources.len(), 5);
        assert_eq!(audit_with_ro_backing.children.len(), 5);
    }

    #[test]
    fn resource_audit_rejects_missing_or_aliased_overlays() {
        // Source missing both read-only and writable overlay.
        let mut missing_source_overlay = five_pair_fixture(false);
        missing_source_overlay
            .get_mut(&100)
            .unwrap()
            .read_only_overlay_backings
            .clear();
        assert!(
            validate_envoy_hot_fork_pairs(missing_source_overlay)
                .unwrap()
                .is_none()
        );

        // Child holding only a read-only overlay and no private writable overlay.
        let mut read_only_child = five_pair_fixture(true);
        read_only_child
            .get_mut(&200)
            .unwrap()
            .overlay_backings
            .clear();
        assert!(
            validate_envoy_hot_fork_pairs(read_only_child)
                .unwrap()
                .is_none()
        );

        // Child writable overlay aliases its source's sealed read-only overlay.
        let mut child_aliases_source_ro = five_pair_fixture(false);
        let source_ro = child_aliases_source_ro[&100]
            .read_only_overlay_backings
            .clone();
        child_aliases_source_ro
            .get_mut(&200)
            .unwrap()
            .overlay_backings = source_ro;
        assert!(
            validate_envoy_hot_fork_pairs(child_aliases_source_ro)
                .unwrap()
                .is_none()
        );

        // Source holds a writable alias to its own sealed read-only overlay.
        let mut source_writable_alias = five_pair_fixture(false);
        let source_ro = source_writable_alias[&100]
            .read_only_overlay_backings
            .clone();
        source_writable_alias
            .get_mut(&100)
            .unwrap()
            .overlay_backings = source_ro;
        assert!(
            validate_envoy_hot_fork_pairs(source_writable_alias)
                .unwrap()
                .is_none()
        );

        // Child holds a read-only alias to its own writable overlay.
        let mut child_ro_alias = five_pair_fixture(false);
        let child_rw = child_ro_alias[&200].overlay_backings.clone();
        child_ro_alias
            .get_mut(&200)
            .unwrap()
            .read_only_overlay_backings = child_rw;
        assert!(
            validate_envoy_hot_fork_pairs(child_ro_alias)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn product_qemu_resources_classifies_read_only_and_writable_overlay_fds()
    -> Result<(), Box<dyn Error>> {
        let source_dir = tempfile::tempdir()?;
        let child_dir = tempfile::tempdir()?;
        proc_fixture(source_dir.path(), 100, 1, 71)?;
        proc_fixture(child_dir.path(), 200, 100, 72)?;

        let source_overlay_path = source_dir.path().join("crucible-root-overlay.qcow2");
        let child_overlay_path = child_dir.path().join("crucible-root-overlay.qcow2");
        let source_id = attach_overlay_fd(source_dir.path(), "10", &source_overlay_path, false)?;
        let child_id = attach_overlay_fd(child_dir.path(), "11", &child_overlay_path, true)?;
        let child_ro_basis =
            attach_overlay_fd(child_dir.path(), "12", &source_overlay_path, false)?;
        assert_eq!(source_id, child_ro_basis);

        let source = product_qemu_resources_at(100, source_dir.path())?
            .ok_or("read-only source fixture unavailable")?;
        let child = product_qemu_resources_at(200, child_dir.path())?
            .ok_or("writable child fixture unavailable")?;

        assert!(source.overlay_backings.is_empty());
        assert_eq!(
            source.read_only_overlay_backings,
            BTreeSet::from([source_id])
        );
        assert_eq!(child.overlay_backings, BTreeSet::from([child_id]));
        assert_eq!(
            child.read_only_overlay_backings,
            BTreeSet::from([source_id])
        );
        Ok(())
    }
}
