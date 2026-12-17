//! Content-addressed immutable index over operator-supplied ELF binaries and debug files.
//!
//! [`SymbolBundleIndex`] parses local ELF executables, shared libraries, `vmlinux`
//! images, and optional split `.debug` objects strictly from local read-only files
//! or byte slices with zero network access. Every entry is keyed by its GNU
//! `build-id` (`.note.gnu.build-id`) and contributes to a canonical, insertion-order-
//! independent [`SymbolBundleDigest`]:
//!
//! ```text
//! SymbolBundleDigest = BLAKE3("crucible.symbol-bundle.v1",
//!     for each module sorted by (build_id, module_name):
//!         len(module_name) || module_name
//!      || len(build_id)    || build_id
//!      || elf_kind_tag
//!      || BLAKE3(elf_bytes)
//!      || has_debug_flag
//!      || [BLAKE3(debug_bytes) if attached])
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use object::elf::{ET_DYN, ET_EXEC, ET_REL, PT_LOAD};
use object::read::elf::{ElfFile, FileHeader, ProgramHeader};
use object::{Architecture, Endianness, Object, ObjectSymbol, SymbolKind};
use serde::{Deserialize, Serialize};

use crate::dwarf::demangle_symbol;
use crate::error::SymbolizeError;

/// Domain-separation prefix for canonical [`SymbolBundleDigest`] computation.
pub const SYMBOL_BUNDLE_DIGEST_DOMAIN: &str = "crucible.symbol-bundle.v1";

/// GNU `build-id` byte sequence extracted from an ELF `.note.gnu.build-id` section.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BuildId(Vec<u8>);

impl BuildId {
    /// Wraps raw build-id bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::InvalidElf`] when `bytes` is empty.
    pub fn new(bytes: Vec<u8>) -> Result<Self, SymbolizeError> {
        if bytes.is_empty() {
            return Err(SymbolizeError::InvalidElf {
                module: String::from("<build-id>"),
                reason: String::from("GNU build-id cannot be empty"),
            });
        }
        Ok(Self(bytes))
    }

    /// Parses a lowercase or uppercase hexadecimal build-id string.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::InvalidSymbolSpec`] if the string is empty,
    /// has odd length, or contains non-hexadecimal characters.
    pub fn from_hex(hex: &str) -> Result<Self, SymbolizeError> {
        let trimmed = hex.trim();
        if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
            return Err(SymbolizeError::InvalidSymbolSpec {
                spec: hex.to_owned(),
                reason: String::from("build-id hex string must be non-empty with even length"),
            });
        }
        let mut bytes = Vec::with_capacity(trimmed.len() / 2);
        let raw = trimmed.as_bytes();
        let mut idx = 0usize;
        while idx < raw.len() {
            let hi =
                decode_hex_nibble(raw[idx]).ok_or_else(|| SymbolizeError::InvalidSymbolSpec {
                    spec: hex.to_owned(),
                    reason: String::from("invalid hex digit in build-id"),
                })?;
            let lo = decode_hex_nibble(raw[idx + 1]).ok_or_else(|| {
                SymbolizeError::InvalidSymbolSpec {
                    spec: hex.to_owned(),
                    reason: String::from("invalid hex digit in build-id"),
                }
            })?;
            bytes.push((hi << 4) | lo);
            idx += 2;
        }
        Ok(Self(bytes))
    }

    /// Returns the raw build-id bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encodes the build-id as lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Display for BuildId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// Content-addressed BLAKE3 digest uniquely identifying an immutable [`SymbolBundleIndex`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SymbolBundleDigest([u8; 32]);

impl SymbolBundleDigest {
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

impl fmt::Display for SymbolBundleDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// Target instruction-set architecture parsed from an ELF header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ElfArchitecture {
    /// 64-bit x86 (`EM_X86_64`).
    X86_64,
    /// 64-bit Arm (`EM_AARCH64`).
    Aarch64,
    /// Other ELF architecture value.
    Other(u16),
}

/// ELF object classification relevant to PIE/ASLR/KASLR address normalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ElfKind {
    /// Non-PIE executable (`ET_EXEC`), including `vmlinux` kernels.
    Executable,
    /// Shared library or position-independent executable (`ET_DYN`).
    SharedObject,
    /// Relocatable object file (`ET_REL`), such as kernel modules (`.ko`).
    Relocatable,
    /// Other ELF file type.
    Other(u16),
}

impl ElfKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Executable => 1,
            Self::SharedObject => 2,
            Self::Relocatable => 3,
            Self::Other(_) => 4,
        }
    }
}

/// Indexed ELF symbol entry extracted from `.symtab` or `.dynsym`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolEntry {
    /// Raw mangled or C symbol name.
    pub name: String,
    /// Human-readable demangled symbol name.
    pub demangled: String,
    /// Static virtual address in the ELF binary.
    pub static_addr: u64,
    /// Symbol size in bytes (`0` when unspecified in the ELF symbol table).
    pub size: u64,
    /// Whether the ELF symbol table marks this entry as a function (`STT_FUNC`).
    pub is_function: bool,
}

/// Immutable, parsed ELF module indexed within a [`SymbolBundleIndex`].
#[derive(Clone, Debug)]
pub struct SymbolModule {
    module_name: String,
    build_id: BuildId,
    architecture: ElfArchitecture,
    endianness: Endianness,
    elf_kind: ElfKind,
    link_base: u64,
    image_size: u64,
    elf_bytes: Vec<u8>,
    debug_bytes: Option<Vec<u8>>,
    symbols_by_name: BTreeMap<String, Vec<SymbolEntry>>,
    symbols_by_addr: Vec<SymbolEntry>,
}

impl SymbolModule {
    /// Returns the operator-supplied module name (for example `vmlinux` or `libc.so.6`).
    #[must_use]
    pub fn module_name(&self) -> &str {
        &self.module_name
    }

    /// Returns the module's GNU build-id.
    #[must_use]
    pub fn build_id(&self) -> &BuildId {
        &self.build_id
    }

    /// Returns the parsed ELF architecture.
    #[must_use]
    pub const fn architecture(&self) -> ElfArchitecture {
        self.architecture
    }

    /// Returns the ELF byte order.
    #[must_use]
    pub const fn endianness(&self) -> Endianness {
        self.endianness
    }

    /// Returns the ELF object kind (`ET_EXEC`, `ET_DYN`, `ET_REL`, ...).
    #[must_use]
    pub const fn elf_kind(&self) -> ElfKind {
        self.elf_kind
    }

    /// Returns whether this module is a PIE executable or shared library (`ET_DYN`).
    #[must_use]
    pub const fn is_pie_or_shared(&self) -> bool {
        matches!(self.elf_kind, ElfKind::SharedObject)
    }

    /// Returns the static link base address (minimum `PT_LOAD` virtual address, or `0`).
    #[must_use]
    pub const fn link_base(&self) -> u64 {
        self.link_base
    }

    /// Returns the virtual address span covered by `PT_LOAD` segments (or `0` if none).
    #[must_use]
    pub const fn image_size(&self) -> u64 {
        self.image_size
    }

    /// Returns the raw immutable ELF bytes for this module.
    #[must_use]
    pub fn elf_bytes(&self) -> &[u8] {
        &self.elf_bytes
    }

    /// Returns the raw bytes containing DWARF debug info (separate `.debug` file when attached,
    /// otherwise the main ELF bytes).
    #[must_use]
    pub fn debug_elf_bytes(&self) -> &[u8] {
        self.debug_bytes.as_deref().unwrap_or(&self.elf_bytes)
    }

    /// Returns whether a separate `.debug` object is attached to this module.
    #[must_use]
    pub const fn has_separate_debug(&self) -> bool {
        self.debug_bytes.is_some()
    }

    /// Looks up all ELF symbol table entries with exact raw name `name`.
    #[must_use]
    pub fn lookup_symbols_by_name(&self, name: &str) -> &[SymbolEntry] {
        self.symbols_by_name.get(name).map_or(&[], Vec::as_slice)
    }

    /// Looks up the closest symbol at or preceding `static_addr`.
    #[must_use]
    pub fn lookup_symbol_by_static_addr(&self, static_addr: u64) -> Option<&SymbolEntry> {
        let idx = self
            .symbols_by_addr
            .partition_point(|entry| entry.static_addr <= static_addr);
        if idx == 0 {
            return None;
        }
        let candidate = &self.symbols_by_addr[idx - 1];
        if candidate.size > 0 {
            let end = candidate.static_addr.saturating_add(candidate.size);
            if static_addr < end {
                return Some(candidate);
            }
            return None;
        }
        // When a symbol has size 0 (common in hand-written assembly or minimal symbol tables),
        // admit exact matches or bounded nearby offsets within the same symbol range.
        if static_addr == candidate.static_addr {
            return Some(candidate);
        }
        let next_start = self
            .symbols_by_addr
            .get(idx)
            .map_or(u64::MAX, |next| next.static_addr);
        if static_addr < next_start {
            Some(candidate)
        } else {
            None
        }
    }

    /// Translates a static ELF virtual address into a runtime guest address given `load_base`.
    ///
    /// For PIE/DSO modules (`link_base == 0`), this computes `load_base + static_addr`.
    /// For non-zero link-base images such as KASLR `vmlinux`, this computes
    /// `load_base + (static_addr - link_base)`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::AddressOverflow`] if `static_addr < link_base` or if
    /// adding the runtime load base overflows `u64`.
    pub fn static_to_runtime_addr(
        &self,
        static_addr: u64,
        load_base: u64,
    ) -> Result<u64, SymbolizeError> {
        let relative =
            static_addr
                .checked_sub(self.link_base)
                .ok_or(SymbolizeError::AddressOverflow {
                    base: static_addr,
                    offset: self.link_base,
                })?;
        load_base
            .checked_add(relative)
            .ok_or(SymbolizeError::AddressOverflow {
                base: load_base,
                offset: relative,
            })
    }

    /// Translates a runtime guest PC into a static ELF virtual address given `load_base`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::AddressOverflow`] if `runtime_pc < load_base` or
    /// adding `link_base` overflows `u64`.
    pub fn runtime_to_static_addr(
        &self,
        runtime_pc: u64,
        load_base: u64,
    ) -> Result<u64, SymbolizeError> {
        let relative =
            runtime_pc
                .checked_sub(load_base)
                .ok_or(SymbolizeError::AddressOverflow {
                    base: runtime_pc,
                    offset: load_base,
                })?;
        self.link_base
            .checked_add(relative)
            .ok_or(SymbolizeError::AddressOverflow {
                base: self.link_base,
                offset: relative,
            })
    }
}

/// Content-addressed immutable index over operator-supplied ELF binaries and debug info.
#[derive(Clone, Debug)]
pub struct SymbolBundleIndex {
    digest: SymbolBundleDigest,
    modules_by_build_id: BTreeMap<BuildId, SymbolModule>,
    build_id_by_name: BTreeMap<String, BuildId>,
}

impl SymbolBundleIndex {
    /// Starts building a new [`SymbolBundleIndex`].
    #[must_use]
    pub fn builder() -> SymbolBundleBuilder {
        SymbolBundleBuilder::default()
    }

    /// Returns the canonical content-addressed BLAKE3 digest of this bundle.
    #[must_use]
    pub const fn digest(&self) -> SymbolBundleDigest {
        self.digest
    }

    /// Returns the number of indexed modules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.modules_by_build_id.len()
    }

    /// Returns `true` when no modules have been indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.modules_by_build_id.is_empty()
    }

    /// Looks up a module by GNU build-id.
    #[must_use]
    pub fn module_by_build_id(&self, build_id: &BuildId) -> Option<&SymbolModule> {
        self.modules_by_build_id.get(build_id)
    }

    /// Looks up a module by operator-supplied module name.
    #[must_use]
    pub fn module_by_name(&self, module_name: &str) -> Option<&SymbolModule> {
        let build_id = self.build_id_by_name.get(module_name)?;
        self.modules_by_build_id.get(build_id)
    }

    /// Iterates over all indexed modules in deterministic GNU build-id order.
    pub fn modules(&self) -> impl Iterator<Item = &SymbolModule> {
        self.modules_by_build_id.values()
    }
}

/// Builder for constructing a verified, immutable [`SymbolBundleIndex`].
#[derive(Clone, Debug, Default)]
pub struct SymbolBundleBuilder {
    modules_by_name: BTreeMap<String, SymbolModule>,
    name_by_build_id: BTreeMap<BuildId, String>,
}

impl SymbolBundleBuilder {
    /// Parses and adds an ELF binary from local read-only bytes, requiring `.note.gnu.build-id`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError`] if `bytes` is not a valid ELF file, lacks a GNU build-id,
    /// or collides with an existing module name or build-id.
    pub fn add_elf_bytes(
        mut self,
        module_name: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<Self, SymbolizeError> {
        let module_name = module_name.into();
        let parsed = parse_elf_module(module_name, bytes, None)?;
        self.insert_module(parsed)?;
        Ok(self)
    }

    /// Parses and adds an ELF binary from local read-only bytes using an explicit [`BuildId`]
    /// when the binary does not embed `.note.gnu.build-id` (or verifying it matches when present).
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError`] if `bytes` is not a valid ELF file, embeds a different
    /// GNU build-id than `explicit_build_id`, or collides with an existing entry.
    pub fn add_elf_bytes_with_build_id(
        mut self,
        module_name: impl Into<String>,
        explicit_build_id: BuildId,
        bytes: Vec<u8>,
    ) -> Result<Self, SymbolizeError> {
        let module_name = module_name.into();
        let parsed = parse_elf_module(module_name, bytes, Some(explicit_build_id))?;
        self.insert_module(parsed)?;
        Ok(self)
    }

    /// Reads an ELF binary from a local filesystem path and adds it to the bundle.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::Io`] if reading the file fails, or any ELF/index error
    /// produced by [`Self::add_elf_bytes`].
    pub fn add_elf_file(
        self,
        module_name: impl Into<String>,
        path: impl AsRef<Path>,
    ) -> Result<Self, SymbolizeError> {
        let path_ref = path.as_ref();
        let bytes = fs::read(path_ref).map_err(|source| SymbolizeError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        self.add_elf_bytes(module_name, bytes)
    }

    /// Attaches a separate `.debug` ELF file (in bytes) to an already-added module.
    ///
    /// If the `.debug` object carries a `.note.gnu.build-id`, it must match the target
    /// module's build-id.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::ModuleNotFound`] if `module_name` has not been added,
    /// [`SymbolizeError::InvalidElf`] if `debug_bytes` is malformed, or
    /// [`SymbolizeError::DebugBuildIdMismatch`] if the build-ids disagree.
    pub fn add_debug_bytes(
        mut self,
        module_name: &str,
        debug_bytes: Vec<u8>,
    ) -> Result<Self, SymbolizeError> {
        let module = self.modules_by_name.get_mut(module_name).ok_or_else(|| {
            SymbolizeError::ModuleNotFound {
                module: module_name.to_owned(),
            }
        })?;

        let parsed_debug = object::File::parse(debug_bytes.as_slice()).map_err(|err| {
            SymbolizeError::InvalidElf {
                module: module_name.to_owned(),
                reason: format!("invalid separate debug ELF: {err}"),
            }
        })?;

        if let Some(note_id) =
            parsed_debug
                .build_id()
                .map_err(|err| SymbolizeError::InvalidElf {
                    module: module_name.to_owned(),
                    reason: format!("failed to read debug file build-id: {err}"),
                })?
            && note_id != module.build_id.as_bytes()
        {
            return Err(SymbolizeError::DebugBuildIdMismatch {
                module: module_name.to_owned(),
                expected: module.build_id.to_hex(),
                actual: encode_hex(note_id),
            });
        }

        // Merge any additional symbol table entries present in the split debug file.
        merge_symbols_from_file(
            &parsed_debug,
            &mut module.symbols_by_name,
            &mut module.symbols_by_addr,
        );
        module.debug_bytes = Some(debug_bytes);
        Ok(self)
    }

    /// Reads a separate `.debug` ELF file from a local path and attaches it to `module_name`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::Io`] if reading fails, or any error from [`Self::add_debug_bytes`].
    pub fn add_debug_file(
        self,
        module_name: &str,
        path: impl AsRef<Path>,
    ) -> Result<Self, SymbolizeError> {
        let path_ref = path.as_ref();
        let bytes = fs::read(path_ref).map_err(|source| SymbolizeError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        self.add_debug_bytes(module_name, bytes)
    }

    /// Finalizes the bundle and computes its canonical [`SymbolBundleDigest`].
    #[must_use]
    pub fn build(self) -> SymbolBundleIndex {
        let mut modules_by_build_id = BTreeMap::new();
        let mut build_id_by_name = BTreeMap::new();

        for (name, module) in self.modules_by_name {
            let build_id = module.build_id.clone();
            build_id_by_name.insert(name, build_id.clone());
            modules_by_build_id.insert(build_id, module);
        }

        let digest = compute_bundle_digest(&modules_by_build_id);
        SymbolBundleIndex {
            digest,
            modules_by_build_id,
            build_id_by_name,
        }
    }

    fn insert_module(&mut self, module: SymbolModule) -> Result<(), SymbolizeError> {
        if self.modules_by_name.contains_key(&module.module_name) {
            return Err(SymbolizeError::DuplicateModuleName {
                module: module.module_name,
            });
        }
        if let Some(existing_module) = self.name_by_build_id.get(&module.build_id) {
            return Err(SymbolizeError::DuplicateBuildId {
                build_id: module.build_id.to_hex(),
                first_module: existing_module.clone(),
                second_module: module.module_name,
            });
        }
        self.name_by_build_id
            .insert(module.build_id.clone(), module.module_name.clone());
        self.modules_by_name
            .insert(module.module_name.clone(), module);
        Ok(())
    }
}

fn parse_elf_module(
    module_name: String,
    elf_bytes: Vec<u8>,
    explicit_build_id: Option<BuildId>,
) -> Result<SymbolModule, SymbolizeError> {
    let parsed =
        object::File::parse(elf_bytes.as_slice()).map_err(|err| SymbolizeError::InvalidElf {
            module: module_name.clone(),
            reason: err.to_string(),
        })?;

    let (elf_kind, link_base, image_size, endianness) =
        parse_elf_header_layout(&module_name, &elf_bytes)?;

    let extracted_build_id = parsed
        .build_id()
        .map_err(|err| SymbolizeError::InvalidElf {
            module: module_name.clone(),
            reason: format!("failed to parse .note.gnu.build-id: {err}"),
        })?
        .map(|slice| BuildId::new(slice.to_vec()))
        .transpose()?;

    let build_id = match (extracted_build_id, explicit_build_id) {
        (Some(found), Some(expected)) if found != expected => {
            return Err(SymbolizeError::DebugBuildIdMismatch {
                module: module_name,
                expected: expected.to_hex(),
                actual: found.to_hex(),
            });
        }
        (Some(found), _) => found,
        (None, Some(explicit)) => explicit,
        (None, None) => {
            return Err(SymbolizeError::MissingBuildId {
                module: module_name,
            });
        }
    };

    let architecture = match parsed.architecture() {
        Architecture::X86_64 => ElfArchitecture::X86_64,
        Architecture::Aarch64 => ElfArchitecture::Aarch64,
        _ => ElfArchitecture::Other(0),
    };

    let mut symbols_by_name: BTreeMap<String, Vec<SymbolEntry>> = BTreeMap::new();
    let mut symbols_by_addr: Vec<SymbolEntry> = Vec::new();
    merge_symbols_from_file(&parsed, &mut symbols_by_name, &mut symbols_by_addr);

    Ok(SymbolModule {
        module_name,
        build_id,
        architecture,
        endianness,
        elf_kind,
        link_base,
        image_size,
        elf_bytes,
        debug_bytes: None,
        symbols_by_name,
        symbols_by_addr,
    })
}

fn parse_elf_header_layout(
    module_name: &str,
    elf_bytes: &[u8],
) -> Result<(ElfKind, u64, u64, Endianness), SymbolizeError> {
    if let Ok(elf64) = ElfFile::<object::elf::FileHeader64<Endianness>>::parse(elf_bytes) {
        let endian = elf64.endian();
        let header = elf64.elf_header();
        let kind = classify_elf_type(header.e_type(endian));
        let (link_base, image_size) = compute_load_span_64(elf64.elf_program_headers(), endian);
        return Ok((kind, link_base, image_size, endian));
    }
    if let Ok(elf32) = ElfFile::<object::elf::FileHeader32<Endianness>>::parse(elf_bytes) {
        let endian = elf32.endian();
        let header = elf32.elf_header();
        let kind = classify_elf_type(header.e_type(endian));
        let (link_base, image_size) = compute_load_span_32(elf32.elf_program_headers(), endian);
        return Ok((kind, link_base, image_size, endian));
    }
    Err(SymbolizeError::InvalidElf {
        module: module_name.to_owned(),
        reason: String::from("input is not a supported ELF32 or ELF64 object"),
    })
}

const fn classify_elf_type(e_type: u16) -> ElfKind {
    match e_type {
        ET_EXEC => ElfKind::Executable,
        ET_DYN => ElfKind::SharedObject,
        ET_REL => ElfKind::Relocatable,
        other => ElfKind::Other(other),
    }
}

fn compute_load_span_64(
    headers: &[object::elf::ProgramHeader64<Endianness>],
    endian: Endianness,
) -> (u64, u64) {
    let mut min_vaddr: Option<u64> = None;
    let mut max_end: u64 = 0;

    for phdr in headers {
        if phdr.p_type(endian) != PT_LOAD {
            continue;
        }
        let vaddr = phdr.p_vaddr(endian);
        let memsz = phdr.p_memsz(endian);
        let end = vaddr.saturating_add(memsz);
        min_vaddr = Some(match min_vaddr {
            Some(existing) => existing.min(vaddr),
            None => vaddr,
        });
        if end > max_end {
            max_end = end;
        }
    }

    match min_vaddr {
        Some(base) => (base, max_end.saturating_sub(base)),
        None => (0, 0),
    }
}

fn compute_load_span_32(
    headers: &[object::elf::ProgramHeader32<Endianness>],
    endian: Endianness,
) -> (u64, u64) {
    let mut min_vaddr: Option<u64> = None;
    let mut max_end: u64 = 0;

    for phdr in headers {
        if phdr.p_type(endian) != PT_LOAD {
            continue;
        }
        let vaddr = u64::from(phdr.p_vaddr(endian));
        let memsz = u64::from(phdr.p_memsz(endian));
        let end = vaddr.saturating_add(memsz);
        min_vaddr = Some(match min_vaddr {
            Some(existing) => existing.min(vaddr),
            None => vaddr,
        });
        if end > max_end {
            max_end = end;
        }
    }

    match min_vaddr {
        Some(base) => (base, max_end.saturating_sub(base)),
        None => (0, 0),
    }
}

fn merge_symbols_from_file(
    parsed: &object::File<'_>,
    symbols_by_name: &mut BTreeMap<String, Vec<SymbolEntry>>,
    symbols_by_addr: &mut Vec<SymbolEntry>,
) {
    for sym in parsed.symbols().chain(parsed.dynamic_symbols()) {
        if !sym.is_definition() {
            continue;
        }
        let Ok(name) = sym.name() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let kind = sym.kind();
        if !matches!(
            kind,
            SymbolKind::Text | SymbolKind::Data | SymbolKind::Tls | SymbolKind::Unknown
        ) {
            continue;
        }
        let entry = SymbolEntry {
            name: name.to_owned(),
            demangled: demangle_symbol(name),
            static_addr: sym.address(),
            size: sym.size(),
            is_function: matches!(kind, SymbolKind::Text),
        };

        let bucket = symbols_by_name.entry(entry.name.clone()).or_default();
        if !bucket.iter().any(|existing| {
            existing.static_addr == entry.static_addr && existing.size == entry.size
        }) {
            bucket.push(entry.clone());
            symbols_by_addr.push(entry);
        }
    }

    symbols_by_addr.sort_by(|left, right| {
        left.static_addr
            .cmp(&right.static_addr)
            .then_with(|| right.size.cmp(&left.size))
            .then_with(|| left.name.cmp(&right.name))
    });
    symbols_by_addr
        .dedup_by(|right, left| left.static_addr == right.static_addr && left.name == right.name);
}

fn compute_bundle_digest(modules: &BTreeMap<BuildId, SymbolModule>) -> SymbolBundleDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SYMBOL_BUNDLE_DIGEST_DOMAIN.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&(modules.len() as u64).to_le_bytes());

    for (build_id, module) in modules {
        let name_bytes = module.module_name.as_bytes();
        hasher.update(&(name_bytes.len() as u64).to_le_bytes());
        hasher.update(name_bytes);

        let id_bytes = build_id.as_bytes();
        hasher.update(&(id_bytes.len() as u64).to_le_bytes());
        hasher.update(id_bytes);

        hasher.update(&[module.elf_kind.digest_tag()]);

        let elf_hash = blake3::hash(&module.elf_bytes);
        hasher.update(elf_hash.as_bytes());

        match &module.debug_bytes {
            Some(debug) => {
                hasher.update(&[1u8]);
                let debug_hash = blake3::hash(debug);
                hasher.update(debug_hash.as_bytes());
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
    }

    SymbolBundleDigest(*hasher.finalize().as_bytes())
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
