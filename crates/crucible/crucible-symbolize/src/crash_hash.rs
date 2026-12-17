//! PIE/ASLR/KASLR/icount-invariant crash deduplication hashes ([`CrashStackHash`]).
//!
//! Computes a domain-separated BLAKE3 digest:
//!
//! ```text
//! CrashStackHash = BLAKE3("crucible.crash-stack-hash.v1",
//!     denylist_version || crash_class || signal_or_vector || top_k_canonical_frames)
//! ```
//!
//! Leading frames matching the closed, versioned boilerplate denylist
//! ([`BOILERPLATE_TOP_FRAME_DENYLIST`]) are stripped so equivalent crashes reaching
//! `abort`, `panic`, or `oops_enter` deduplicate identically. Stripped binaries without
//! symbol names fall back to `(build_id, relative_offset)`, preserving invariance across
//! PIE/ASLR/KASLR randomization and retired-instruction count (`icount`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bundle::encode_hex;
use crate::dwarf::SymbolizedFrame;

/// Domain-separation prefix for [`CrashStackHash`] digests.
pub const CRASH_STACK_HASH_DOMAIN: &str = "crucible.crash-stack-hash.v1";

/// Monotonic version of [`BOILERPLATE_TOP_FRAME_DENYLIST`] encoded into every hash.
pub const BOILERPLATE_TOP_FRAME_DENYLIST_VERSION: u32 = 1;

/// Default maximum number of canonical frames included after boilerplate stripping.
pub const DEFAULT_CRASH_STACK_TOP_K: usize = 8;

/// Closed, versioned denylist of leading crash-handler, panic, oops, and allocator
/// boilerplate frames stripped from the top of a crash stack before hashing.
pub const BOILERPLATE_TOP_FRAME_DENYLIST: &[&str] = &[
    "__GI_raise",
    "raise",
    "gsignal",
    "__pthread_kill_implementation",
    "pthread_kill",
    "abort",
    "__GI_abort",
    "__assert_fail",
    "__assert_fail_base",
    "__restore_rt",
    "__kernel_rt_sigreturn",
    "panic",
    "rust_begin_unwind",
    "core::panicking::panic",
    "core::panicking::panic_fmt",
    "core::panicking::panic_explicit",
    "std::panicking::begin_panic_handler",
    "std::panicking::rust_panic_with_hook",
    "__rust_start_panic",
    "oops_enter",
    "oops_end",
    "die",
    "die_addr",
    "do_trap",
    "exc_general_protection",
    "exc_page_fault",
    "malloc",
    "free",
    "realloc",
    "calloc",
    "__libc_malloc",
    "__libc_free",
    "malloc_printerr",
    "alloc::alloc::handle_alloc_error",
    "__rust_alloc_error_handler",
    "operator new",
    "operator delete",
];

/// Coarse classification of a guest crash or fatal stop condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CrashClass {
    /// Kernel or runtime panic.
    Panic,
    /// Linux kernel oops.
    Oops,
    /// Segmentation fault / invalid memory access (`SIGSEGV` / `#PF`).
    Segfault,
    /// Process abort (`SIGABRT`).
    Abort,
    /// Illegal instruction (`SIGILL` / `#UD`).
    IllegalInstruction,
    /// Bus error (`SIGBUS`).
    BusError,
    /// Arithmetic / floating-point exception (`SIGFPE` / `#DE`).
    FloatingPointException,
    /// Assertion failure.
    AssertionFailure,
    /// Watchdog or hang timeout.
    Watchdog,
    /// Unclassified crash condition.
    Unknown,
}

impl CrashClass {
    const fn canonical_tag(self) -> &'static str {
        match self {
            Self::Panic => "panic",
            Self::Oops => "oops",
            Self::Segfault => "segfault",
            Self::Abort => "abort",
            Self::IllegalInstruction => "illegal-instruction",
            Self::BusError => "bus-error",
            Self::FloatingPointException => "fpe",
            Self::AssertionFailure => "assertion-failure",
            Self::Watchdog => "watchdog",
            Self::Unknown => "unknown",
        }
    }
}

/// Input parameters for computing a [`CrashStackHash`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashStackHashInput<'a> {
    /// Coarse crash classification.
    pub crash_class: CrashClass,
    /// POSIX signal number (userspace) or architectural trap/exception vector (kernel).
    pub signal_or_vector: u32,
    /// Innermost-to-outermost symbolized frames recovered from the crashed thread.
    pub frames: &'a [SymbolizedFrame],
    /// Maximum number of non-boilerplate frames to incorporate into the digest.
    pub top_k: usize,
}

impl<'a> CrashStackHashInput<'a> {
    /// Constructs an input using [`DEFAULT_CRASH_STACK_TOP_K`].
    #[must_use]
    pub const fn new(
        crash_class: CrashClass,
        signal_or_vector: u32,
        frames: &'a [SymbolizedFrame],
    ) -> Self {
        Self {
            crash_class,
            signal_or_vector,
            frames,
            top_k: DEFAULT_CRASH_STACK_TOP_K,
        }
    }
}

/// PIE/ASLR/KASLR/icount-invariant 32-byte BLAKE3 crash deduplication hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CrashStackHash([u8; 32]);

impl CrashStackHash {
    /// Computes the canonical [`CrashStackHash`] over `(crash_class, signal_or_vector, top_k_frames)`.
    #[must_use]
    pub fn compute(input: &CrashStackHashInput<'_>) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CRASH_STACK_HASH_DOMAIN.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&BOILERPLATE_TOP_FRAME_DENYLIST_VERSION.to_le_bytes());

        let class_tag = input.crash_class.canonical_tag().as_bytes();
        hasher.update(&(class_tag.len() as u32).to_le_bytes());
        hasher.update(class_tag);
        hasher.update(&input.signal_or_vector.to_le_bytes());

        let first_non_boilerplate = input
            .frames
            .iter()
            .position(|frame| !is_boilerplate_frame(frame))
            .unwrap_or(0);
        let selected = &input.frames[first_non_boilerplate..];
        let count = selected.len().min(input.top_k);
        hasher.update(&(count as u32).to_le_bytes());

        for frame in &selected[..count] {
            hash_canonical_frame(&mut hasher, frame);
        }

        Self(*hasher.finalize().as_bytes())
    }

    /// Returns the raw 32-byte BLAKE3 digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the digest as lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Display for CrashStackHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// Returns `true` when `frame`'s symbol or demangled symbol matches the closed
/// [`BOILERPLATE_TOP_FRAME_DENYLIST`].
#[must_use]
pub fn is_boilerplate_frame(frame: &SymbolizedFrame) -> bool {
    if let Some(raw) = frame.symbol.as_deref()
        && matches_denylist(raw)
    {
        return true;
    }
    if let Some(demangled) = frame.demangled_symbol.as_deref()
        && matches_denylist(demangled)
    {
        return true;
    }
    false
}

fn matches_denylist(name: &str) -> bool {
    let trimmed = strip_rust_hash_suffix(name.trim());
    BOILERPLATE_TOP_FRAME_DENYLIST.iter().any(|&denied| {
        trimmed == denied
            || trimmed
                .strip_prefix(denied)
                .is_some_and(|rest| rest.starts_with('(') || rest.starts_with('<'))
    })
}

fn hash_canonical_frame(hasher: &mut blake3::Hasher, frame: &SymbolizedFrame) {
    let canonical_sym = frame
        .demangled_symbol
        .as_deref()
        .or(frame.symbol.as_deref())
        .map(strip_rust_hash_suffix);

    if let Some(sym_name) = canonical_sym {
        hasher.update(b"sym\0");
        let module = frame.module.as_deref().unwrap_or("");
        hasher.update(&(module.len() as u32).to_le_bytes());
        hasher.update(module.as_bytes());
        hasher.update(&(sym_name.len() as u32).to_le_bytes());
        hasher.update(sym_name.as_bytes());

        hasher.update(&(frame.inlines.len() as u32).to_le_bytes());
        for inline in &frame.inlines {
            let inline_name = inline
                .demangled_symbol
                .as_deref()
                .or(inline.symbol.as_deref())
                .map(strip_rust_hash_suffix)
                .unwrap_or("");
            hasher.update(&(inline_name.len() as u32).to_le_bytes());
            hasher.update(inline_name.as_bytes());
        }
    } else if let Some(build_id) = &frame.build_id {
        // Stripped binary fallback: (build_id, relative_offset) remains invariant across
        // PIE/ASLR/KASLR load bases and execution icount.
        hasher.update(b"off\0");
        let id_bytes = build_id.as_bytes();
        hasher.update(&(id_bytes.len() as u32).to_le_bytes());
        hasher.update(id_bytes);
        hasher.update(&frame.relative_offset.to_le_bytes());
    } else {
        // Never hash raw randomized guest PCs so ASLR/KASLR invariance always holds.
        hasher.update(b"unk\0");
    }
}

fn strip_rust_hash_suffix(name: &str) -> &str {
    if let Some((prefix, suffix)) = name.rsplit_once("::h")
        && suffix.len() == 16
        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return prefix;
    }
    name
}
