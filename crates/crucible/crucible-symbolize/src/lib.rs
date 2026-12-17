//! Host-side read-only ELF, DWARF, and BTF symbolization, offline CFI unwinding,
//! crash deduplication, and pure-RAM forensic extraction for Crucible.
//!
//! This crate belongs strictly to the Apache-2.0 Crucible host side of the
//! Crucible/QEMU license boundary. It performs zero network access, links zero
//! QEMU code, and never perturbs guest execution.
//!
//! # Modules
//!
//! - [`bundle`]: Content-addressed immutable [`SymbolBundleIndex`] over local
//!   operator-supplied ELF binaries and split `.debug` files keyed by GNU `build-id`.
//! - [`dwarf`]: Full DWARF symbol lookup (`symbol`, `module!symbol`, `module!symbol+0xoff`),
//!   PIE/ASLR/KASLR address normalization, and PC symbolization via `object`, `gimli`,
//!   `addr2line`, `rustc-demangle`, and `cpp_demangle`.
//! - [`offsets`]: DWARF `.debug_info` and Linux `.BTF` struct-offset extraction into a
//!   flat, fixed-width, pointer-free [`KernelOffsetTable`].
//! - [`unwind`]: Offline `.eh_frame` / `.debug_frame` CFI stack unwinder with automatic
//!   frame-pointer fallback over bounded guest stack snapshots.
//! - [`crash_hash`]: Domain-separated BLAKE3 [`CrashStackHash`] with a closed, versioned
//!   boilerplate top-frame denylist and `(build_id, relative_offset)` stripped fallback.
//! - [`forensics`]: Read-only Linux `printk_ringbuffer` (`prb`) `dmesg` decoder and
//!   deterministic ELF64 `ET_CORE` (`core` / `vmcore`) synthesizer.
//! - [`error`]: Typed fail-closed [`SymbolizeError`] diagnostics.

#![forbid(unsafe_code)]

pub mod bundle;
pub mod crash_hash;
pub mod dwarf;
pub mod error;
pub mod forensics;
pub mod offsets;
pub mod unwind;

pub use bundle::{
    BuildId, ElfArchitecture, ElfKind, SYMBOL_BUNDLE_DIGEST_DOMAIN, SymbolBundleBuilder,
    SymbolBundleDigest, SymbolBundleIndex, SymbolEntry, SymbolModule,
};
pub use crash_hash::{
    BOILERPLATE_TOP_FRAME_DENYLIST, BOILERPLATE_TOP_FRAME_DENYLIST_VERSION,
    CRASH_STACK_HASH_DOMAIN, CrashClass, CrashStackHash, CrashStackHashInput,
    DEFAULT_CRASH_STACK_TOP_K, is_boilerplate_frame,
};
pub use dwarf::{
    InlinedFrame, ObservedModuleMapping, ResolvedSymbol, SymbolSpec, SymbolizedFrame,
    demangle_symbol,
};
pub use error::SymbolizeError;
pub use forensics::{
    Aarch64UserRegs, CoreArchitecture, CoreMemorySegment, CoreThreadRegisters, DmesgRecord, PF_R,
    PF_W, PF_X, RamImage, RamSegment, X86_64UserRegs, extract_printk_dmesg, synthesize_elf64_core,
};
pub use offsets::{
    KernelOffsetTable, StructLayout, StructLayoutIndex, extract_struct_layouts_from_btf,
    extract_struct_layouts_from_dwarf,
};
pub use unwind::{
    StackSnapshot, UnwindArchitecture, UnwindConfig, UnwindMethod, UnwindRegisters, UnwoundFrame,
    unwind_stack,
};

#[cfg(test)]
mod tests;
