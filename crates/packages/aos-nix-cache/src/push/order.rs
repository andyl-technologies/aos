//! Topological import ordering for Nix store path closures.
//!
//! Ensures references precede referrers so `nix-store --import` on the
//! receiving side can validate every path as it arrives.

use std::collections::{BTreeMap, VecDeque};

use aos_nix::PathInfo;

/// Topologically sorts path infos so references precede their referrers.
///
/// `nix-store --import` on the receiving side rejects a path whose
/// references are not yet valid, so upload order matters. This is Kahn's
/// algorithm over the in-closure reference edges; references outside the
/// set and self-references are ignored. If a cycle prevents a complete
/// ordering (which should not happen for a valid closure), the leftover
/// paths are appended in their original order rather than dropped.
pub(super) fn order_path_infos_for_import(infos: &mut Vec<PathInfo>) {
    let index_by_path: BTreeMap<&str, usize> = infos
        .iter()
        .enumerate()
        .map(|(idx, info)| (info.path.as_str(), idx))
        .collect();
    let mut indegree = vec![0usize; infos.len()];
    let mut dependents = vec![Vec::new(); infos.len()];

    for (idx, info) in infos.iter().enumerate() {
        for reference in &info.references {
            let Some(&reference_idx) = index_by_path.get(reference.as_str()) else {
                continue;
            };
            if reference_idx == idx {
                continue;
            }
            indegree[idx] += 1;
            dependents[reference_idx].push(idx);
        }
    }

    let mut ready = VecDeque::new();
    for (idx, degree) in indegree.iter().enumerate() {
        if *degree == 0 {
            ready.push_back(idx);
        }
    }

    let mut ordered_indices = Vec::with_capacity(infos.len());
    while let Some(idx) = ready.pop_front() {
        ordered_indices.push(idx);
        for dependent in &dependents[idx] {
            indegree[*dependent] -= 1;
            if indegree[*dependent] == 0 {
                ready.push_back(*dependent);
            }
        }
    }

    if ordered_indices.len() != infos.len() {
        let mut seen = vec![false; infos.len()];
        for idx in &ordered_indices {
            seen[*idx] = true;
        }
        for (idx, is_seen) in seen.iter().enumerate() {
            if !is_seen {
                ordered_indices.push(idx);
            }
        }
    }

    *infos = ordered_indices
        .into_iter()
        .map(|idx| infos[idx].clone())
        .collect();
}
