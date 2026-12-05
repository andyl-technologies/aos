//! Nix daemon worker-protocol operation classification (`Sandbox.NixProxy`).
//!
//! Closed allowlist checked against `worker-protocol.hh` of Nix 2.24.12.
//! Unknown and administrative operations are refused fail-closed.

/// Proxy handling class for a Nix worker-protocol operation number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpClass {
    /// Forward read-only query unchanged.
    Query,
    /// Forward realization, then register realized outputs as GC roots and sync
    /// store mounts before replying to the sandbox.
    Realize,
    /// Forward `SetOptions` with all client setting overrides stripped.
    Settings,
    /// Refuse without forwarding to the host Nix daemon.
    Refuse,
}

impl OpClass {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Realize => "realize",
            Self::Settings => "settings",
            Self::Refuse => "refuse",
        }
    }
}

/// Complete operation table for Nix 2.24.12 worker protocol.
pub const TABLE: [(u64, OpClass); 38] = [
    (1, OpClass::Query),     // IsValidPath
    (3, OpClass::Query),     // HasSubstitutes
    (5, OpClass::Query),     // QueryReferences (obsolete)
    (6, OpClass::Query),     // QueryReferrers
    (7, OpClass::Realize),   // AddToStore
    (8, OpClass::Realize),   // AddTextToStore (obsolete)
    (9, OpClass::Realize),   // BuildPaths
    (10, OpClass::Realize),  // EnsurePath
    (11, OpClass::Query),    // AddTempRoot
    (12, OpClass::Refuse),   // AddIndirectRoot
    (13, OpClass::Query),    // SyncWithGC (obsolete)
    (14, OpClass::Refuse),   // FindRoots
    (18, OpClass::Query),    // QueryDeriver (obsolete)
    (19, OpClass::Settings), // SetOptions
    (20, OpClass::Refuse),   // CollectGarbage
    (21, OpClass::Query),    // QuerySubstitutablePathInfo
    (22, OpClass::Query),    // QueryDerivationOutputs (obsolete)
    (23, OpClass::Refuse),   // QueryAllValidPaths (blocked: leaks host store inventory)
    (26, OpClass::Query),    // QueryPathInfo
    (29, OpClass::Query),    // QueryPathFromHashPart
    (30, OpClass::Query),    // QuerySubstitutablePathInfos
    (31, OpClass::Query),    // QueryValidPaths
    (32, OpClass::Query),    // QuerySubstitutablePaths
    (33, OpClass::Query),    // QueryValidDerivers
    (34, OpClass::Refuse),   // OptimiseStore
    (35, OpClass::Refuse),   // VerifyStore
    (36, OpClass::Realize),  // BuildDerivation
    (37, OpClass::Refuse),   // AddSignatures
    (38, OpClass::Refuse),   // NarFromPath (blocked: leaks arbitrary host store paths)
    (39, OpClass::Realize),  // AddToStoreNar
    (40, OpClass::Query),    // QueryMissing
    (41, OpClass::Query),    // QueryDerivationOutputMap
    (42, OpClass::Refuse),   // RegisterDrvOutput
    (43, OpClass::Query),    // QueryRealisation
    (44, OpClass::Realize),  // AddMultipleToStore
    (45, OpClass::Refuse),   // AddBuildLog
    (46, OpClass::Realize),  // BuildPathsWithResults
    (47, OpClass::Refuse),   // AddPermRoot
];

/// Classifies a Nix worker-protocol operation number; unknown ops return [`OpClass::Refuse`].
#[must_use]
pub fn classify(op: u64) -> OpClass {
    TABLE
        .iter()
        .find_map(|&(code, class)| (code == op).then_some(class))
        .unwrap_or(OpClass::Refuse)
}

/// Strips all client `SetOptions` overrides.
#[must_use]
pub fn sanitize<T>(_overrides: Vec<T>) -> Vec<T> {
    Vec::new()
}
