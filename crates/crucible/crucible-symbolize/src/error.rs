//! Typed fail-closed errors for host-side symbolization and forensic extraction.

use std::path::PathBuf;

use thiserror::Error;

/// Error returned by read-only ELF, DWARF, BTF, CFI, or pure-RAM forensic operations.
#[derive(Debug, Error)]
pub enum SymbolizeError {
    /// Reading an operator-supplied local binary or debug file failed.
    #[error("failed to read local symbol file `{path}`: {source}")]
    Io {
        /// Local filesystem path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Input bytes could not be parsed as a valid ELF object.
    #[error("invalid ELF binary for module `{module}`: {reason}")]
    InvalidElf {
        /// Operator-supplied module identifier.
        module: String,
        /// Human-readable parser failure detail.
        reason: String,
    },

    /// An ELF object lacked a GNU build-id note (`.note.gnu.build-id`).
    #[error("module `{module}` does not contain a GNU build-id (.note.gnu.build-id)")]
    MissingBuildId {
        /// Operator-supplied module identifier.
        module: String,
    },

    /// A separate debug file's build-id did not match the target module's build-id.
    #[error(
        "debug file build-id mismatch for module `{module}`: expected `{expected}`, found `{actual}`"
    )]
    DebugBuildIdMismatch {
        /// Target module name.
        module: String,
        /// Expected GNU build-id hex string from the main binary.
        expected: String,
        /// Actual GNU build-id hex string from the separate `.debug` file.
        actual: String,
    },

    /// Two distinct modules registered the same GNU build-id.
    #[error(
        "duplicate GNU build-id `{build_id}` registered by modules `{first_module}` and `{second_module}`"
    )]
    DuplicateBuildId {
        /// Conflicting GNU build-id hex string.
        build_id: String,
        /// Previously registered module name.
        first_module: String,
        /// Newly conflicting module name.
        second_module: String,
    },

    /// Two entries attempted to register the same module name.
    #[error("duplicate module name `{module}` in symbol bundle")]
    DuplicateModuleName {
        /// Conflicting module name.
        module: String,
    },

    /// A module name did not exist in the symbol bundle.
    #[error("module `{module}` was not found in symbol bundle")]
    ModuleNotFound {
        /// Requested module name.
        module: String,
    },

    /// A symbol specification string was syntactically invalid.
    #[error("invalid symbol specification `{spec}`: {reason}")]
    InvalidSymbolSpec {
        /// Original caller-supplied symbol specification.
        spec: String,
        /// Explanation of the parse failure.
        reason: String,
    },

    /// No symbol in the bundle matched the requested specification.
    #[error("symbol `{spec}` was not found in symbol bundle")]
    SymbolNotFound {
        /// Requested symbol specification.
        spec: String,
    },

    /// Multiple distinct symbols matched an unqualified or overloaded specification.
    #[error("symbol `{spec}` is ambiguous across matches: {matches:?}")]
    AmbiguousSymbol {
        /// Requested symbol specification.
        spec: String,
        /// Candidate module/symbol matches that caused the ambiguity.
        matches: Vec<String>,
    },

    /// Parsing DWARF sections failed.
    #[error("DWARF parsing failed for module `{module}`: {reason}")]
    DwarfParse {
        /// Module whose DWARF sections failed to parse.
        module: String,
        /// Detailed failure message.
        reason: String,
    },

    /// Parsing a Linux `.BTF` section failed.
    #[error("BTF parsing failed for module `{module}`: {reason}")]
    BtfParse {
        /// Module whose `.BTF` section failed to parse.
        module: String,
        /// Detailed failure message.
        reason: String,
    },

    /// A required kernel or target struct definition was absent from debug info.
    #[error("required struct `{name}` is missing from DWARF/BTF debug info")]
    MissingStruct {
        /// Missing C struct name.
        name: String,
    },

    /// A required struct field was absent from debug info.
    #[error("required field `{struct_name}.{field_name}` is missing from DWARF/BTF debug info")]
    MissingField {
        /// Enclosing struct name.
        struct_name: String,
        /// Missing field or nested field path.
        field_name: String,
    },

    /// Address arithmetic overflowed 64-bit guest address space.
    #[error("guest address arithmetic overflow: base=0x{base:x} offset=0x{offset:x}")]
    AddressOverflow {
        /// Base address operand.
        base: u64,
        /// Offset operand.
        offset: u64,
    },

    /// Offline CFI or frame-pointer stack unwinding failed.
    #[error("offline stack unwind failed: {reason}")]
    UnwindFailed {
        /// Detailed unwind error message.
        reason: String,
    },

    /// A pure-RAM forensic read fell outside the captured RAM segments.
    #[error("RAM read out of bounds at 0x{address:x} (len={len}): {reason}")]
    RamBoundsExceeded {
        /// Guest address requested.
        address: u64,
        /// Byte count requested.
        len: usize,
        /// Diagnostic detail.
        reason: String,
    },

    /// Linux `printk_ringbuffer` metadata in captured RAM was invalid or inconsistent.
    #[error("invalid Linux printk_ringbuffer structure: {reason}")]
    InvalidPrintkRingBuffer {
        /// Diagnostic detail explaining the validation failure.
        reason: String,
    },

    /// Synthesizing an ELF64 `ET_CORE` file failed validation.
    #[error("failed to synthesize ELF64 core dump: {reason}")]
    CoreDumpFailed {
        /// Diagnostic detail explaining the failure.
        reason: String,
    },
}
