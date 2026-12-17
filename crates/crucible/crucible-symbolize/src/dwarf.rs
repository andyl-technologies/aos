//! Full DWARF symbol lookup, PIE/ASLR/KASLR address normalization, and PC symbolization.
//!
//! This module resolves authored symbol specifications (`symbol`, `module!symbol`,
//! `module!symbol+0xoff`) against a read-only [`SymbolBundleIndex`] and symbolizes
//! raw guest program counters using `object`, `gimli`, `addr2line`, `rustc-demangle`,
//! and `cpp_demangle`.

use std::borrow::Cow;

use gimli::{EndianSlice, LittleEndian, RunTimeEndian};
use object::{Endianness, Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::bundle::{BuildId, SymbolBundleIndex, SymbolModule};
use crate::error::SymbolizeError;

/// Parsed symbol lookup specification (`symbol`, `module!symbol`, `module!symbol+0xoff`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SymbolSpec {
    /// Optional module qualifier preceding `!` (for example `vmlinux` or `libc.so.6`).
    pub module: Option<String>,
    /// Target symbol name.
    pub symbol: String,
    /// Optional byte offset following `+` (for example `0x10`).
    pub offset: u64,
}

impl SymbolSpec {
    /// Parses a symbol specification in one of the canonical forms:
    ///
    /// - `symbol`
    /// - `symbol+0xoff` (or decimal `symbol+off`)
    /// - `module!symbol`
    /// - `module!symbol+0xoff`
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::InvalidSymbolSpec`] when the module name, symbol name,
    /// or byte offset is empty or malformed.
    pub fn parse(raw: &str) -> Result<Self, SymbolizeError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SymbolizeError::InvalidSymbolSpec {
                spec: raw.to_owned(),
                reason: String::from("symbol specification cannot be empty"),
            });
        }

        let (module, remainder) = match trimmed.split_once('!') {
            Some((module_part, rest)) => {
                let module_name = module_part.trim();
                if module_name.is_empty() {
                    return Err(SymbolizeError::InvalidSymbolSpec {
                        spec: raw.to_owned(),
                        reason: String::from("module qualifier before `!` cannot be empty"),
                    });
                }
                if rest.contains('!') {
                    return Err(SymbolizeError::InvalidSymbolSpec {
                        spec: raw.to_owned(),
                        reason: String::from("symbol specification may contain at most one `!`"),
                    });
                }
                (Some(module_name.to_owned()), rest.trim())
            }
            None => (None, trimmed),
        };

        let (symbol_part, offset) = match remainder.rsplit_once('+') {
            Some((sym, off_str)) => {
                let parsed_offset = parse_offset(off_str.trim()).ok_or_else(|| {
                    SymbolizeError::InvalidSymbolSpec {
                        spec: raw.to_owned(),
                        reason: format!("invalid byte offset `+{off_str}`"),
                    }
                })?;
                (sym.trim(), parsed_offset)
            }
            None => (remainder, 0),
        };

        if symbol_part.is_empty() {
            return Err(SymbolizeError::InvalidSymbolSpec {
                spec: raw.to_owned(),
                reason: String::from("symbol name cannot be empty"),
            });
        }

        Ok(Self {
            module,
            symbol: symbol_part.to_owned(),
            offset,
        })
    }
}

/// Static resolution of a [`SymbolSpec`] against a [`SymbolBundleIndex`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSymbol {
    /// Name of the module owning the resolved symbol.
    pub module: String,
    /// GNU build-id of the owning module.
    pub build_id: BuildId,
    /// Raw ELF/DWARF symbol name.
    pub symbol: String,
    /// Demangled human-readable symbol name.
    pub demangled_symbol: String,
    /// Static virtual address of the symbol base in the ELF binary.
    pub symbol_static_addr: u64,
    /// Byte offset applied from `+0xoff` (zero when omitted).
    pub offset: u64,
    /// Effective static virtual address (`symbol_static_addr + offset`).
    pub static_addr: u64,
    /// Symbol byte size reported by ELF/DWARF (`0` if unspecified).
    pub size: u64,
    /// Static link base address of the owning module (minimum `PT_LOAD` `p_vaddr`).
    pub link_base: u64,
    /// Whether the owning module is a PIE executable or shared library (`ET_DYN`).
    pub is_pie_or_shared: bool,
}

impl ResolvedSymbol {
    /// Computes the runtime guest address for this symbol when its module is loaded at `load_base`.
    ///
    /// For PIE executables and shared libraries (`link_base == 0`), this returns
    /// `load_base + static_addr`. For KASLR kernels or relocated non-zero-base binaries,
    /// this returns `load_base + (static_addr - link_base)`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::AddressOverflow`] if the address calculation underflows or overflows `u64`.
    pub fn runtime_address(&self, load_base: u64) -> Result<u64, SymbolizeError> {
        let relative = self.static_addr.checked_sub(self.link_base).ok_or(
            SymbolizeError::AddressOverflow {
                base: self.static_addr,
                offset: self.link_base,
            },
        )?;
        load_base
            .checked_add(relative)
            .ok_or(SymbolizeError::AddressOverflow {
                base: load_base,
                offset: relative,
            })
    }
}

/// Observed runtime virtual mapping of one guest module (used for PIE/ASLR/KASLR normalization).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedModuleMapping {
    /// GNU build-id identifying the mapped ELF image.
    pub build_id: BuildId,
    /// Runtime virtual base address where the module's first `PT_LOAD` segment is mapped.
    pub load_base: u64,
    /// Mapped virtual address span in bytes.
    pub size: u64,
}

impl ObservedModuleMapping {
    /// Returns whether `pc` falls inside `[load_base, load_base + size)`.
    #[must_use]
    pub const fn contains(&self, pc: u64) -> bool {
        if pc < self.load_base {
            return false;
        }
        pc - self.load_base < self.size
    }
}

/// One inlined call frame recovered from DWARF debug info at a guest PC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlinedFrame {
    /// Raw symbol or linkage name of the inlined function, if available.
    pub symbol: Option<String>,
    /// Demangled symbol name of the inlined function, if available.
    pub demangled_symbol: Option<String>,
    /// Source file path from DWARF `.debug_line`, if available.
    pub file: Option<String>,
    /// 1-based source line number, if available.
    pub line: Option<u32>,
    /// 1-based source column number, if available.
    pub column: Option<u32>,
}

/// Structured host-side symbolization result for one raw guest program counter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolizedFrame {
    /// Indexed module name containing the PC, if present in the bundle.
    pub module: Option<String>,
    /// GNU build-id of the mapped module, if known.
    pub build_id: Option<BuildId>,
    /// Original raw guest program counter before ASLR/KASLR normalization.
    pub raw_pc: u64,
    /// Module-relative byte offset (`raw_pc - load_base`) when mapped, or `raw_pc` when unmapped.
    pub relative_offset: u64,
    /// Outermost (non-inlined) function symbol name, if resolved.
    pub symbol: Option<String>,
    /// Demangled outermost function symbol name, if resolved.
    pub demangled_symbol: Option<String>,
    /// Innermost-to-outermost inlined frames executing at this PC (excluding the outermost frame).
    pub inlines: Vec<InlinedFrame>,
    /// Source file path for the outermost frame (or innermost location when no inlines exist).
    pub file: Option<String>,
    /// 1-based source line number.
    pub line: Option<u32>,
    /// 1-based source column number.
    pub column: Option<u32>,
}

/// Demangles a Rust (`_R...` / legacy `_ZN...h<hash>E`) or C++ Itanium ABI (`_Z...`) symbol name.
///
/// Unmangled C symbols and unrecognized names are returned unchanged.
#[must_use]
pub fn demangle_symbol(raw: &str) -> String {
    if let Ok(demangled) = rustc_demangle::try_demangle(raw) {
        return format!("{demangled:#}");
    }
    if let Ok(cpp_sym) = cpp_demangle::Symbol::new(raw)
        && let Ok(rendered) = cpp_sym.demangle(&cpp_demangle::DemangleOptions::new())
    {
        return rendered;
    }
    raw.to_owned()
}

impl SymbolBundleIndex {
    /// Resolves a symbol specification (`symbol`, `module!symbol`, or `module!symbol+0xoff`)
    /// to its static ELF/DWARF address and owning module metadata.
    ///
    /// Fails closed on missing or ambiguous symbols so scenario predicates never silently
    /// pick an arbitrary duplicate definition.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::InvalidSymbolSpec`] for malformed syntax,
    /// [`SymbolizeError::ModuleNotFound`] when an explicit module qualifier is missing,
    /// [`SymbolizeError::SymbolNotFound`] when no symbol matches,
    /// [`SymbolizeError::AmbiguousSymbol`] when multiple distinct symbols match, or
    /// [`SymbolizeError::AddressOverflow`] when adding `+offset` overflows `u64`.
    pub fn resolve_symbol(&self, spec: &str) -> Result<ResolvedSymbol, SymbolizeError> {
        let parsed = SymbolSpec::parse(spec)?;
        let candidate_modules: Vec<&SymbolModule> = match &parsed.module {
            Some(module_name) => {
                let module = self.module_by_name(module_name).ok_or_else(|| {
                    SymbolizeError::ModuleNotFound {
                        module: module_name.clone(),
                    }
                })?;
                vec![module]
            }
            None => self.modules().collect(),
        };

        let mut matches: Vec<ResolvedSymbol> = Vec::new();
        for module in candidate_modules {
            collect_module_symbol_matches(module, &parsed, &mut matches)?;
        }

        match matches.len() {
            0 => Err(SymbolizeError::SymbolNotFound {
                spec: spec.to_owned(),
            }),
            1 => matches
                .into_iter()
                .next()
                .ok_or_else(|| SymbolizeError::SymbolNotFound {
                    spec: spec.to_owned(),
                }),
            _ => {
                let descriptions = matches
                    .iter()
                    .map(|item| format!("{}!{}@0x{:x}", item.module, item.symbol, item.static_addr))
                    .collect();
                Err(SymbolizeError::AmbiguousSymbol {
                    spec: spec.to_owned(),
                    matches: descriptions,
                })
            }
        }
    }

    /// Symbolizes a raw guest PC against observed runtime module mappings (normalizing PIE/ASLR/KASLR).
    ///
    /// When the mapped module is present in this bundle and contains DWARF debug info,
    /// full inline frame chains and source file/line/column metadata are recovered via
    /// `gimli` and `addr2line`. When debug info is absent (stripped binaries), this falls
    /// back cleanly to ELF `.symtab`/`.dynsym` or `(build_id, relative_offset)`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::DwarfParse`] if an indexed module has corrupt DWARF sections,
    /// or [`SymbolizeError::AddressOverflow`] if normalizing the PC overflows `u64`.
    pub fn symbolize_pc(
        &self,
        raw_pc: u64,
        mappings: &[ObservedModuleMapping],
    ) -> Result<SymbolizedFrame, SymbolizeError> {
        let Some(mapping) = mappings.iter().find(|entry| entry.contains(raw_pc)) else {
            return Ok(SymbolizedFrame {
                module: None,
                build_id: None,
                raw_pc,
                relative_offset: raw_pc,
                symbol: None,
                demangled_symbol: None,
                inlines: Vec::new(),
                file: None,
                line: None,
                column: None,
            });
        };

        let relative_offset = raw_pc - mapping.load_base;
        let Some(module) = self.module_by_build_id(&mapping.build_id) else {
            return Ok(SymbolizedFrame {
                module: None,
                build_id: Some(mapping.build_id.clone()),
                raw_pc,
                relative_offset,
                symbol: None,
                demangled_symbol: None,
                inlines: Vec::new(),
                file: None,
                line: None,
                column: None,
            });
        };

        let static_pc = module.runtime_to_static_addr(raw_pc, mapping.load_base)?;
        symbolize_static_pc_in_module(module, raw_pc, relative_offset, static_pc)
    }
}

fn collect_module_symbol_matches(
    module: &SymbolModule,
    spec: &SymbolSpec,
    matches: &mut Vec<ResolvedSymbol>,
) -> Result<(), SymbolizeError> {
    let entries = module.lookup_symbols_by_name(&spec.symbol);
    if !entries.is_empty() {
        for entry in entries {
            let static_addr = entry.static_addr.checked_add(spec.offset).ok_or(
                SymbolizeError::AddressOverflow {
                    base: entry.static_addr,
                    offset: spec.offset,
                },
            )?;
            matches.push(ResolvedSymbol {
                module: module.module_name().to_owned(),
                build_id: module.build_id().clone(),
                symbol: entry.name.clone(),
                demangled_symbol: entry.demangled.clone(),
                symbol_static_addr: entry.static_addr,
                offset: spec.offset,
                static_addr,
                size: entry.size,
                link_base: module.link_base(),
                is_pie_or_shared: module.is_pie_or_shared(),
            });
        }
        return Ok(());
    }

    // Fallback to DWARF .debug_info subprograms when a debug-only or stripped-symtab binary
    // defines the function only in DWARF DIEs.
    let dwarf_hits = find_dwarf_subprogram_by_name(module, &spec.symbol)?;
    for (name, low_pc, size) in dwarf_hits {
        let static_addr =
            low_pc
                .checked_add(spec.offset)
                .ok_or(SymbolizeError::AddressOverflow {
                    base: low_pc,
                    offset: spec.offset,
                })?;
        matches.push(ResolvedSymbol {
            module: module.module_name().to_owned(),
            build_id: module.build_id().clone(),
            demangled_symbol: demangle_symbol(&name),
            symbol: name,
            symbol_static_addr: low_pc,
            offset: spec.offset,
            static_addr,
            size,
            link_base: module.link_base(),
            is_pie_or_shared: module.is_pie_or_shared(),
        });
    }

    Ok(())
}

fn symbolize_static_pc_in_module(
    module: &SymbolModule,
    raw_pc: u64,
    relative_offset: u64,
    static_pc: u64,
) -> Result<SymbolizedFrame, SymbolizeError> {
    let dwarf_result = symbolize_via_addr2line(module, static_pc)?;

    if let Some(frames) = dwarf_result
        && !frames.is_empty()
    {
        let mut iter = frames.into_iter().rev();
        let outermost = iter.next();
        let inlines: Vec<InlinedFrame> = iter.collect();
        if let Some(outer) = outermost {
            let fallback_sym = if outer.symbol.is_none() {
                module.lookup_symbol_by_static_addr(static_pc)
            } else {
                None
            };
            let symbol = outer
                .symbol
                .or_else(|| fallback_sym.map(|entry| entry.name.clone()));
            let demangled_symbol = outer
                .demangled_symbol
                .or_else(|| fallback_sym.map(|entry| entry.demangled.clone()));

            return Ok(SymbolizedFrame {
                module: Some(module.module_name().to_owned()),
                build_id: Some(module.build_id().clone()),
                raw_pc,
                relative_offset,
                symbol,
                demangled_symbol,
                inlines,
                file: outer.file,
                line: outer.line,
                column: outer.column,
            });
        }
    }

    let sym = module.lookup_symbol_by_static_addr(static_pc);
    Ok(SymbolizedFrame {
        module: Some(module.module_name().to_owned()),
        build_id: Some(module.build_id().clone()),
        raw_pc,
        relative_offset,
        symbol: sym.map(|entry| entry.name.clone()),
        demangled_symbol: sym.map(|entry| entry.demangled.clone()),
        inlines: Vec::new(),
        file: None,
        line: None,
        column: None,
    })
}

fn symbolize_via_addr2line(
    module: &SymbolModule,
    static_pc: u64,
) -> Result<Option<Vec<InlinedFrame>>, SymbolizeError> {
    let debug_bytes = module.debug_elf_bytes();
    let parsed = object::File::parse(debug_bytes).map_err(|err| SymbolizeError::DwarfParse {
        module: module.module_name().to_owned(),
        reason: err.to_string(),
    })?;

    if parsed.section_by_name(".debug_info").is_none() {
        return Ok(None);
    }

    let endian = to_gimli_endian(module.endianness());
    let load_section = |id: gimli::SectionId| -> Result<Cow<'_, [u8]>, gimli::Error> {
        let data = parsed
            .section_by_name(id.name())
            .and_then(|section| section.uncompressed_data().ok())
            .unwrap_or(Cow::Borrowed(&[]));
        Ok(data)
    };

    let dwarf_sections =
        gimli::DwarfSections::load(load_section).map_err(|err| SymbolizeError::DwarfParse {
            module: module.module_name().to_owned(),
            reason: err.to_string(),
        })?;
    let dwarf = dwarf_sections.borrow(|section| EndianSlice::new(section, endian));
    let context =
        addr2line::Context::from_dwarf(dwarf).map_err(|err| SymbolizeError::DwarfParse {
            module: module.module_name().to_owned(),
            reason: err.to_string(),
        })?;

    let mut frame_iter = context
        .find_frames(static_pc)
        .skip_all_loads()
        .map_err(|err| SymbolizeError::DwarfParse {
            module: module.module_name().to_owned(),
            reason: err.to_string(),
        })?;

    let mut recovered = Vec::new();
    while let Some(frame) = frame_iter
        .next()
        .map_err(|err| SymbolizeError::DwarfParse {
            module: module.module_name().to_owned(),
            reason: err.to_string(),
        })?
    {
        let raw_name = frame
            .function
            .as_ref()
            .and_then(|func| func.raw_name().ok())
            .map(Cow::into_owned);
        let demangled_name = raw_name.as_deref().map(demangle_symbol);
        let file = frame
            .location
            .as_ref()
            .and_then(|loc| loc.file)
            .map(ToOwned::to_owned);
        let line = frame.location.as_ref().and_then(|loc| loc.line);
        let column = frame.location.as_ref().and_then(|loc| loc.column);

        recovered.push(InlinedFrame {
            symbol: raw_name,
            demangled_symbol: demangled_name,
            file,
            line,
            column,
        });
    }

    if recovered.is_empty() {
        // Check line table even when no subprogram DIE covered the PC.
        if let Some(loc) =
            context
                .find_location(static_pc)
                .map_err(|err| SymbolizeError::DwarfParse {
                    module: module.module_name().to_owned(),
                    reason: err.to_string(),
                })?
        {
            recovered.push(InlinedFrame {
                symbol: None,
                demangled_symbol: None,
                file: loc.file.map(ToOwned::to_owned),
                line: loc.line,
                column: loc.column,
            });
        }
    }

    Ok(Some(recovered))
}

fn find_dwarf_subprogram_by_name(
    module: &SymbolModule,
    target_name: &str,
) -> Result<Vec<(String, u64, u64)>, SymbolizeError> {
    let debug_bytes = module.debug_elf_bytes();
    let parsed = object::File::parse(debug_bytes).map_err(|err| SymbolizeError::DwarfParse {
        module: module.module_name().to_owned(),
        reason: err.to_string(),
    })?;

    if parsed.section_by_name(".debug_info").is_none() {
        return Ok(Vec::new());
    }

    let endian = to_gimli_endian(module.endianness());
    let load_section = |id: gimli::SectionId| -> Result<Cow<'_, [u8]>, gimli::Error> {
        let data = parsed
            .section_by_name(id.name())
            .and_then(|section| section.uncompressed_data().ok())
            .unwrap_or(Cow::Borrowed(&[]));
        Ok(data)
    };
    let dwarf_sections =
        gimli::DwarfSections::load(load_section).map_err(|err| SymbolizeError::DwarfParse {
            module: module.module_name().to_owned(),
            reason: err.to_string(),
        })?;
    let dwarf = dwarf_sections.borrow(|section| EndianSlice::new(section, endian));

    let mut hits = Vec::new();
    let mut units = dwarf.units();
    while let Some(header) = units.next().map_err(|err| SymbolizeError::DwarfParse {
        module: module.module_name().to_owned(),
        reason: err.to_string(),
    })? {
        let unit = dwarf
            .unit(header)
            .map_err(|err| SymbolizeError::DwarfParse {
                module: module.module_name().to_owned(),
                reason: err.to_string(),
            })?;
        let mut entries = unit.entries();
        while let Some((_, entry)) =
            entries
                .next_dfs()
                .map_err(|err| SymbolizeError::DwarfParse {
                    module: module.module_name().to_owned(),
                    reason: err.to_string(),
                })?
        {
            if entry.tag() != gimli::DW_TAG_subprogram {
                continue;
            }
            let name_attr = entry
                .attr_value(gimli::DW_AT_linkage_name)
                .ok()
                .flatten()
                .or_else(|| entry.attr_value(gimli::DW_AT_name).ok().flatten());
            let Some(name_val) = name_attr else {
                continue;
            };
            let Ok(name_slice) = dwarf.attr_string(&unit, name_val) else {
                continue;
            };
            let Ok(name_str) = name_slice.to_string() else {
                continue;
            };
            if name_str != target_name {
                continue;
            }
            let Some(low_pc_attr) = entry.attr_value(gimli::DW_AT_low_pc).ok().flatten() else {
                continue;
            };
            let Ok(Some(low_pc)) = dwarf.attr_address(&unit, low_pc_attr) else {
                continue;
            };
            let size = match entry.attr_value(gimli::DW_AT_high_pc).ok().flatten() {
                Some(gimli::AttributeValue::Addr(high)) => high.saturating_sub(low_pc),
                Some(attr) => attr.udata_value().unwrap_or(0),
                None => 0,
            };
            hits.push((name_str.to_owned(), low_pc, size));
        }
    }

    Ok(hits)
}

pub(crate) const fn to_gimli_endian(endian: Endianness) -> RunTimeEndian {
    match endian {
        Endianness::Little => RunTimeEndian::Little,
        Endianness::Big => RunTimeEndian::Big,
    }
}

#[allow(dead_code)]
pub(crate) const fn default_little_endian() -> LittleEndian {
    LittleEndian
}

fn parse_offset(text: &str) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u64>().ok()
    }
}
