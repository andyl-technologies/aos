//! DWARF `.debug_info` and Linux `.BTF` struct-offset extraction into [`KernelOffsetTable`].
//!
//! Extracts exact byte offsets of Linux kernel structures (`task_struct`, `mm_struct`,
//! `pt_regs`, `kernel_siginfo`, and `printk_ringbuffer` sub-structures) into a flat,
//! fixed-width, pointer-free [`KernelOffsetTable`] ready for Phase 5 `PluginSetupPlan`
//! and pure-RAM forensic extractors.
//!
//! Extraction fails closed with [`SymbolizeError::MissingStruct`] or
//! [`SymbolizeError::MissingField`] whenever any required kernel structure or field is
//! absent from the supplied DWARF/BTF debug info.

use std::borrow::Cow;
use std::collections::BTreeMap;

use gimli::{AttributeValue, EndianSlice, Reader, Unit, UnitOffset};
use object::{Endianness, Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::dwarf::to_gimli_endian;
use crate::error::SymbolizeError;

/// BTF header magic (`0xeb9f`) in native BTF endianness.
const BTF_MAGIC: u16 = 0xeb9f;
const BTF_HEADER_LEN: usize = 24;

const BTF_KIND_INT: u32 = 1;
const BTF_KIND_PTR: u32 = 2;
const BTF_KIND_ARRAY: u32 = 3;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_ENUM: u32 = 6;
const BTF_KIND_FWD: u32 = 7;
const BTF_KIND_TYPEDEF: u32 = 8;
const BTF_KIND_VOLATILE: u32 = 9;
const BTF_KIND_CONST: u32 = 10;
const BTF_KIND_RESTRICT: u32 = 11;
const BTF_KIND_FUNC: u32 = 12;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BTF_KIND_VAR: u32 = 14;
const BTF_KIND_DATASEC: u32 = 15;
const BTF_KIND_FLOAT: u32 = 16;
const BTF_KIND_DECL_TAG: u32 = 17;
const BTF_KIND_TYPE_TAG: u32 = 18;
const BTF_KIND_ENUM64: u32 = 19;

/// Flat, fixed-width, pointer-free table of extracted Linux kernel struct field offsets.
///
/// Designed to cross the Crucible/QEMU boundary cleanly via Phase 5 `PluginSetupPlan`
/// and to drive read-only pure-RAM forensic extraction with zero native pointers or
/// Rust-private layouts.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KernelOffsetTable {
    /// Byte offset of `task_struct.pid`.
    pub task_struct_pid: u32,
    /// Byte offset of `task_struct.tgid`.
    pub task_struct_tgid: u32,
    /// Byte offset of `task_struct.comm`.
    pub task_struct_comm: u32,
    /// Byte offset of `task_struct.mm`.
    pub task_struct_mm: u32,
    /// Byte offset of `task_struct.thread.sp` (or `task_struct.thread_sp`).
    pub task_struct_thread_sp: u32,
    /// Byte offset of `task_struct.__state` (Linux >= 5.14) or `task_struct.state`.
    pub task_struct_state: u32,

    /// Byte offset of `mm_struct.pgd`.
    pub mm_struct_pgd: u32,

    /// Byte offset of `pt_regs.ip` (x86_64) or `pt_regs.pc` (aarch64).
    pub pt_regs_ip: u32,
    /// Byte offset of `pt_regs.sp`.
    pub pt_regs_sp: u32,
    /// Byte offset of `pt_regs.bp` (x86_64) or frame pointer register (aarch64).
    pub pt_regs_bp: u32,
    /// Byte offset of `pt_regs.flags` (x86_64) or `pt_regs.pstate` (aarch64).
    pub pt_regs_flags: u32,

    /// Byte offset of `kernel_siginfo.si_signo`.
    pub kernel_siginfo_si_signo: u32,
    /// Byte offset of `kernel_siginfo.si_addr` (including nested `_sifields._sigfault._addr`).
    pub kernel_siginfo_si_addr: u32,

    /// Byte offset of `printk_ringbuffer.desc_ring`.
    pub printk_ringbuffer_desc_ring: u32,
    /// Byte offset of `printk_ringbuffer.text_data_ring`.
    pub printk_ringbuffer_text_data_ring: u32,

    /// Byte offset of `prb_desc_ring.count_bits`.
    pub prb_desc_ring_count_bits: u32,
    /// Byte offset of `prb_desc_ring.descs`.
    pub prb_desc_ring_descs: u32,
    /// Byte offset of `prb_desc_ring.infos`.
    pub prb_desc_ring_infos: u32,
    /// Byte offset of `prb_desc_ring.head_id`.
    pub prb_desc_ring_head_id: u32,
    /// Byte offset of `prb_desc_ring.tail_id`.
    pub prb_desc_ring_tail_id: u32,

    /// Byte offset of `prb_desc.state_var`.
    pub prb_desc_state_var: u32,
    /// Byte offset of `prb_desc.text_blk_lpos`.
    pub prb_desc_text_blk_lpos: u32,
    /// Total byte size (`sizeof(struct prb_desc)`).
    pub prb_desc_size: u32,

    /// Byte offset of `prb_data_blk_lpos.begin`.
    pub prb_data_blk_lpos_begin: u32,
    /// Byte offset of `prb_data_blk_lpos.next`.
    pub prb_data_blk_lpos_next: u32,

    /// Byte offset of `prb_data_ring.size_bits`.
    pub prb_data_ring_size_bits: u32,
    /// Byte offset of `prb_data_ring.data`.
    pub prb_data_ring_data: u32,

    /// Byte offset of `printk_info.seq`.
    pub printk_info_seq: u32,
    /// Byte offset of `printk_info.ts_nsec`.
    pub printk_info_ts_nsec: u32,
    /// Byte offset of `printk_info.text_len`.
    pub printk_info_text_len: u32,
    /// Byte offset of `printk_info.facility`.
    pub printk_info_facility: u32,
    /// Byte offset of `printk_info.flags`.
    pub printk_info_flags: u32,
    /// Byte offset of `printk_info.level`.
    pub printk_info_level: u32,
    /// Byte offset of `printk_info.caller_id`.
    pub printk_info_caller_id: u32,
    /// Total byte size (`sizeof(struct printk_info)`).
    pub printk_info_size: u32,
}

/// Extracted layout of one C struct or union, indexed by field path (including flattened anonymous
/// sub-structs and dot-separated nested fields).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StructLayout {
    /// Total byte size of the struct (`sizeof`).
    pub byte_size: u32,
    /// Byte offsets keyed by field name or dot-separated nested field path.
    pub fields: BTreeMap<String, u32>,
}

/// Map from C struct name to its extracted [`StructLayout`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StructLayoutIndex {
    structs: BTreeMap<String, StructLayout>,
}

impl StructLayoutIndex {
    /// Looks up a struct layout by C name.
    #[must_use]
    pub fn get_struct(&self, name: &str) -> Option<&StructLayout> {
        self.structs.get(name)
    }

    /// Looks up the byte offset of `struct_name.field_path` (supporting dot-separated nested paths).
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::MissingStruct`] if `struct_name` is absent, or
    /// [`SymbolizeError::MissingField`] if `field_path` is absent.
    pub fn require_field(
        &self,
        struct_name: &str,
        field_path: &str,
    ) -> Result<u32, SymbolizeError> {
        let layout =
            self.structs
                .get(struct_name)
                .ok_or_else(|| SymbolizeError::MissingStruct {
                    name: struct_name.to_owned(),
                })?;
        layout
            .fields
            .get(field_path)
            .copied()
            .ok_or_else(|| SymbolizeError::MissingField {
                struct_name: struct_name.to_owned(),
                field_name: field_path.to_owned(),
            })
    }

    /// Looks up the first matching field candidate among `candidates` within `struct_name`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::MissingStruct`] if `struct_name` is absent, or
    /// [`SymbolizeError::MissingField`] if none of `candidates` exist.
    pub fn require_any_field(
        &self,
        struct_name: &str,
        candidates: &[&str],
    ) -> Result<u32, SymbolizeError> {
        let layout =
            self.structs
                .get(struct_name)
                .ok_or_else(|| SymbolizeError::MissingStruct {
                    name: struct_name.to_owned(),
                })?;
        for candidate in candidates {
            if let Some(offset) = layout.fields.get(*candidate) {
                return Ok(*offset);
            }
        }
        Err(SymbolizeError::MissingField {
            struct_name: struct_name.to_owned(),
            field_name: candidates.join(" | "),
        })
    }

    /// Returns the total byte size of `struct_name`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::MissingStruct`] if `struct_name` is absent.
    pub fn require_size(&self, struct_name: &str) -> Result<u32, SymbolizeError> {
        self.structs
            .get(struct_name)
            .map(|layout| layout.byte_size)
            .ok_or_else(|| SymbolizeError::MissingStruct {
                name: struct_name.to_owned(),
            })
    }

    /// Merges another [`StructLayoutIndex`] into `self`, filling in missing structs and fields.
    pub fn merge_missing(&mut self, other: Self) {
        for (name, layout) in other.structs {
            let entry = self.structs.entry(name).or_default();
            if entry.byte_size == 0 {
                entry.byte_size = layout.byte_size;
            }
            for (field, offset) in layout.fields {
                entry.fields.entry(field).or_insert(offset);
            }
        }
    }
}

impl KernelOffsetTable {
    /// Extracts a complete [`KernelOffsetTable`] from an ELF binary containing DWARF
    /// `.debug_info`, a Linux `.BTF` section, or both.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError`] if ELF, DWARF, or BTF parsing fails, or if any required
    /// kernel struct or field is missing.
    pub fn extract_from_elf(module_name: &str, elf_bytes: &[u8]) -> Result<Self, SymbolizeError> {
        let parsed = object::File::parse(elf_bytes).map_err(|err| SymbolizeError::InvalidElf {
            module: module_name.to_owned(),
            reason: err.to_string(),
        })?;

        let mut layouts = StructLayoutIndex::default();
        if parsed.section_by_name(".debug_info").is_some() {
            let dwarf_layouts = extract_struct_layouts_from_dwarf(module_name, &parsed)?;
            layouts.merge_missing(dwarf_layouts);
        }
        if let Some(btf_section) = parsed.section_by_name(".BTF") {
            let btf_bytes =
                btf_section
                    .uncompressed_data()
                    .map_err(|err| SymbolizeError::BtfParse {
                        module: module_name.to_owned(),
                        reason: err.to_string(),
                    })?;
            let btf_layouts = extract_struct_layouts_from_btf(module_name, &btf_bytes)?;
            layouts.merge_missing(btf_layouts);
        }

        Self::from_layout_index(&layouts)
    }

    /// Extracts a complete [`KernelOffsetTable`] solely from raw `.BTF` section bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::BtfParse`] on malformed BTF or
    /// [`SymbolizeError::MissingStruct`]/[`SymbolizeError::MissingField`] if required
    /// kernel definitions are absent.
    pub fn extract_from_btf(module_name: &str, btf_bytes: &[u8]) -> Result<Self, SymbolizeError> {
        let layouts = extract_struct_layouts_from_btf(module_name, btf_bytes)?;
        Self::from_layout_index(&layouts)
    }

    /// Constructs a [`KernelOffsetTable`] from a pre-extracted [`StructLayoutIndex`],
    /// failing closed when any required struct or field is absent.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::MissingStruct`] or [`SymbolizeError::MissingField`] when
    /// any required kernel struct or field is missing.
    pub fn from_layout_index(layouts: &StructLayoutIndex) -> Result<Self, SymbolizeError> {
        Ok(Self {
            task_struct_pid: layouts.require_field("task_struct", "pid")?,
            task_struct_tgid: layouts.require_field("task_struct", "tgid")?,
            task_struct_comm: layouts.require_field("task_struct", "comm")?,
            task_struct_mm: layouts.require_field("task_struct", "mm")?,
            task_struct_thread_sp: layouts
                .require_any_field("task_struct", &["thread.sp", "thread_sp"])?,
            task_struct_state: layouts.require_any_field("task_struct", &["__state", "state"])?,

            mm_struct_pgd: layouts.require_field("mm_struct", "pgd")?,

            pt_regs_ip: layouts.require_any_field("pt_regs", &["ip", "pc"])?,
            pt_regs_sp: layouts.require_field("pt_regs", "sp")?,
            pt_regs_bp: layouts.require_any_field("pt_regs", &["bp", "fp", "regs"])?,
            pt_regs_flags: layouts.require_any_field("pt_regs", &["flags", "pstate"])?,

            kernel_siginfo_si_signo: layouts.require_field("kernel_siginfo", "si_signo")?,
            kernel_siginfo_si_addr: layouts.require_any_field(
                "kernel_siginfo",
                &[
                    "si_addr",
                    "_sifields._sigfault._addr",
                    "__sifields._sigfault._addr",
                ],
            )?,

            printk_ringbuffer_desc_ring: layouts.require_field("printk_ringbuffer", "desc_ring")?,
            printk_ringbuffer_text_data_ring: layouts
                .require_field("printk_ringbuffer", "text_data_ring")?,

            prb_desc_ring_count_bits: layouts.require_field("prb_desc_ring", "count_bits")?,
            prb_desc_ring_descs: layouts.require_field("prb_desc_ring", "descs")?,
            prb_desc_ring_infos: layouts.require_field("prb_desc_ring", "infos")?,
            prb_desc_ring_head_id: layouts.require_field("prb_desc_ring", "head_id")?,
            prb_desc_ring_tail_id: layouts.require_field("prb_desc_ring", "tail_id")?,

            prb_desc_state_var: layouts.require_field("prb_desc", "state_var")?,
            prb_desc_text_blk_lpos: layouts.require_field("prb_desc", "text_blk_lpos")?,
            prb_desc_size: layouts.require_size("prb_desc")?,

            prb_data_blk_lpos_begin: layouts.require_field("prb_data_blk_lpos", "begin")?,
            prb_data_blk_lpos_next: layouts.require_field("prb_data_blk_lpos", "next")?,

            prb_data_ring_size_bits: layouts.require_field("prb_data_ring", "size_bits")?,
            prb_data_ring_data: layouts.require_field("prb_data_ring", "data")?,

            printk_info_seq: layouts.require_field("printk_info", "seq")?,
            printk_info_ts_nsec: layouts.require_field("printk_info", "ts_nsec")?,
            printk_info_text_len: layouts.require_field("printk_info", "text_len")?,
            printk_info_facility: layouts.require_field("printk_info", "facility")?,
            printk_info_flags: layouts.require_field("printk_info", "flags")?,
            printk_info_level: layouts.require_field("printk_info", "level")?,
            printk_info_caller_id: layouts.require_field("printk_info", "caller_id")?,
            printk_info_size: layouts.require_size("printk_info")?,
        })
    }
}

/// Extracts all named struct layouts from DWARF `.debug_info` sections of a parsed ELF object.
///
/// # Errors
///
/// Returns [`SymbolizeError::DwarfParse`] when DWARF sections are malformed.
pub fn extract_struct_layouts_from_dwarf(
    module_name: &str,
    parsed: &object::File<'_>,
) -> Result<StructLayoutIndex, SymbolizeError> {
    let endian = to_gimli_endian(parsed.endianness());
    let load_section = |id: gimli::SectionId| -> Result<Cow<'_, [u8]>, gimli::Error> {
        let data = parsed
            .section_by_name(id.name())
            .and_then(|section| section.uncompressed_data().ok())
            .unwrap_or(Cow::Borrowed(&[]));
        Ok(data)
    };

    let dwarf_sections =
        gimli::DwarfSections::load(load_section).map_err(|err| SymbolizeError::DwarfParse {
            module: module_name.to_owned(),
            reason: err.to_string(),
        })?;
    let dwarf = dwarf_sections.borrow(|section| EndianSlice::new(section, endian));

    let mut index = StructLayoutIndex::default();
    let mut units = dwarf.units();
    while let Some(header) = units.next().map_err(|err| SymbolizeError::DwarfParse {
        module: module_name.to_owned(),
        reason: err.to_string(),
    })? {
        let unit = dwarf
            .unit(header)
            .map_err(|err| SymbolizeError::DwarfParse {
                module: module_name.to_owned(),
                reason: err.to_string(),
            })?;
        collect_dwarf_unit_structs(module_name, &dwarf, &unit, &mut index)?;
    }

    Ok(index)
}

#[derive(Clone, Debug)]
struct DwarfComposite {
    name: Option<String>,
    byte_size: u32,
    members: Vec<DwarfMember>,
}

#[derive(Clone, Debug)]
struct DwarfMember {
    name: Option<String>,
    offset: u32,
    type_offset: Option<UnitOffset>,
}

fn collect_dwarf_unit_structs<R: Reader<Offset = usize>>(
    module_name: &str,
    dwarf: &gimli::Dwarf<R>,
    unit: &Unit<R>,
    index: &mut StructLayoutIndex,
) -> Result<(), SymbolizeError> {
    let mut composites: BTreeMap<UnitOffset, DwarfComposite> = BTreeMap::new();
    let mut type_aliases: BTreeMap<UnitOffset, UnitOffset> = BTreeMap::new();
    let mut named_typedefs: Vec<(String, UnitOffset)> = Vec::new();

    let mut tree = unit
        .entries_tree(None)
        .map_err(|err| SymbolizeError::DwarfParse {
            module: module_name.to_owned(),
            reason: err.to_string(),
        })?;
    let root = tree.root().map_err(|err| SymbolizeError::DwarfParse {
        module: module_name.to_owned(),
        reason: err.to_string(),
    })?;

    collect_dwarf_node(
        module_name,
        dwarf,
        unit,
        root,
        &mut composites,
        &mut type_aliases,
        &mut named_typedefs,
    )?;

    for (&offset, comp) in &composites {
        let Some(name) = &comp.name else {
            continue;
        };
        if comp.members.is_empty() && comp.byte_size == 0 {
            continue;
        }
        let mut fields = BTreeMap::new();
        flatten_dwarf_fields(offset, "", 0, 0, &composites, &type_aliases, &mut fields);
        let entry = index.structs.entry(name.clone()).or_default();
        if entry.byte_size == 0 {
            entry.byte_size = comp.byte_size;
        }
        for (field_path, byte_offset) in fields {
            entry.fields.entry(field_path).or_insert(byte_offset);
        }
    }

    for (typedef_name, target_offset) in named_typedefs {
        let resolved = resolve_dwarf_alias(target_offset, &type_aliases);
        if let Some(comp) = composites.get(&resolved) {
            let mut fields = BTreeMap::new();
            flatten_dwarf_fields(resolved, "", 0, 0, &composites, &type_aliases, &mut fields);
            let entry = index.structs.entry(typedef_name).or_default();
            if entry.byte_size == 0 {
                entry.byte_size = comp.byte_size;
            }
            for (field_path, byte_offset) in fields {
                entry.fields.entry(field_path).or_insert(byte_offset);
            }
        }
    }

    Ok(())
}

fn collect_dwarf_node<R: Reader<Offset = usize>>(
    module_name: &str,
    dwarf: &gimli::Dwarf<R>,
    unit: &Unit<R>,
    node: gimli::EntriesTreeNode<'_, '_, '_, R>,
    composites: &mut BTreeMap<UnitOffset, DwarfComposite>,
    type_aliases: &mut BTreeMap<UnitOffset, UnitOffset>,
    named_typedefs: &mut Vec<(String, UnitOffset)>,
) -> Result<(), SymbolizeError> {
    let entry = node.entry();
    let tag = entry.tag();
    let offset = entry.offset();

    match tag {
        gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type => {
            let name = dwarf_entry_name(dwarf, unit, entry);
            let byte_size = entry
                .attr_value(gimli::DW_AT_byte_size)
                .ok()
                .flatten()
                .and_then(|val| val.udata_value())
                .and_then(|val| u32::try_from(val).ok())
                .unwrap_or(0);

            let mut members = Vec::new();
            let mut children = node.children();
            while let Some(child) = children.next().map_err(|err| SymbolizeError::DwarfParse {
                module: module_name.to_owned(),
                reason: err.to_string(),
            })? {
                if child.entry().tag() == gimli::DW_TAG_member {
                    let member_entry = child.entry();
                    let member_name = dwarf_entry_name(dwarf, unit, member_entry);
                    let member_offset = dwarf_member_offset(member_entry, unit.encoding());
                    let type_offset = member_entry
                        .attr_value(gimli::DW_AT_type)
                        .ok()
                        .flatten()
                        .and_then(|val| match val {
                            AttributeValue::UnitRef(off) => Some(off),
                            _ => None,
                        });
                    members.push(DwarfMember {
                        name: member_name,
                        offset: member_offset,
                        type_offset,
                    });
                } else {
                    collect_dwarf_node(
                        module_name,
                        dwarf,
                        unit,
                        child,
                        composites,
                        type_aliases,
                        named_typedefs,
                    )?;
                }
            }

            composites.insert(
                offset,
                DwarfComposite {
                    name,
                    byte_size,
                    members,
                },
            );
            return Ok(());
        }
        gimli::DW_TAG_typedef
        | gimli::DW_TAG_const_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type => {
            if let Some(AttributeValue::UnitRef(target)) =
                entry.attr_value(gimli::DW_AT_type).ok().flatten()
            {
                type_aliases.insert(offset, target);
                if tag == gimli::DW_TAG_typedef
                    && let Some(typedef_name) = dwarf_entry_name(dwarf, unit, entry)
                {
                    named_typedefs.push((typedef_name, target));
                }
            }
        }
        _ => {}
    }

    let mut children = node.children();
    while let Some(child) = children.next().map_err(|err| SymbolizeError::DwarfParse {
        module: module_name.to_owned(),
        reason: err.to_string(),
    })? {
        collect_dwarf_node(
            module_name,
            dwarf,
            unit,
            child,
            composites,
            type_aliases,
            named_typedefs,
        )?;
    }

    Ok(())
}

fn dwarf_entry_name<R: Reader<Offset = usize>>(
    dwarf: &gimli::Dwarf<R>,
    unit: &Unit<R>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R>,
) -> Option<String> {
    let val = entry.attr_value(gimli::DW_AT_name).ok().flatten()?;
    let slice = dwarf.attr_string(unit, val).ok()?;
    slice.to_string_lossy().ok().map(Cow::into_owned)
}

fn dwarf_member_offset<R: Reader<Offset = usize>>(
    entry: &gimli::DebuggingInformationEntry<'_, '_, R>,
    encoding: gimli::Encoding,
) -> u32 {
    if let Some(attr) = entry
        .attr_value(gimli::DW_AT_data_member_location)
        .ok()
        .flatten()
    {
        if let Some(val) = attr.udata_value() {
            return u32::try_from(val).unwrap_or(0);
        }
        if let Some(val) = attr.sdata_value()
            && val >= 0
        {
            return u32::try_from(val).unwrap_or(0);
        }
        if let AttributeValue::Exprloc(expr) = attr {
            let mut ops = expr.operations(encoding);
            if let Ok(Some(gimli::Operation::PlusConstant { value })) = ops.next() {
                return u32::try_from(value).unwrap_or(0);
            }
        }
    }
    if let Some(attr) = entry
        .attr_value(gimli::DW_AT_data_bit_offset)
        .ok()
        .flatten()
        && let Some(bit_offset) = attr.udata_value()
    {
        return u32::try_from(bit_offset / 8).unwrap_or(0);
    }
    0
}

fn resolve_dwarf_alias(
    mut offset: UnitOffset,
    aliases: &BTreeMap<UnitOffset, UnitOffset>,
) -> UnitOffset {
    for _ in 0..16 {
        match aliases.get(&offset) {
            Some(&next) if next != offset => offset = next,
            _ => break,
        }
    }
    offset
}

fn flatten_dwarf_fields(
    composite_offset: UnitOffset,
    prefix: &str,
    base_offset: u32,
    depth: u8,
    composites: &BTreeMap<UnitOffset, DwarfComposite>,
    aliases: &BTreeMap<UnitOffset, UnitOffset>,
    out: &mut BTreeMap<String, u32>,
) {
    if depth >= 6 {
        return;
    }
    let Some(composite) = composites.get(&composite_offset) else {
        return;
    };

    for member in &composite.members {
        let Some(total_offset) = base_offset.checked_add(member.offset) else {
            continue;
        };
        let next_prefix = match (&member.name, prefix.is_empty()) {
            (Some(name), true) => {
                out.entry(name.clone()).or_insert(total_offset);
                name.clone()
            }
            (Some(name), false) => {
                let path = format!("{prefix}.{name}");
                out.entry(path.clone()).or_insert(total_offset);
                path
            }
            (None, _) => prefix.to_owned(),
        };

        if let Some(raw_type) = member.type_offset {
            let resolved_type = resolve_dwarf_alias(raw_type, aliases);
            if composites.contains_key(&resolved_type) {
                flatten_dwarf_fields(
                    resolved_type,
                    &next_prefix,
                    total_offset,
                    depth + 1,
                    composites,
                    aliases,
                    out,
                );
            }
        }
    }
}

/// Extracts all named struct layouts from a raw Linux `.BTF` section payload.
///
/// Supports both little-endian and big-endian BTF headers, bitfield `kflag` encoding,
/// typedef/const/volatile chasing, and anonymous struct/union member flattening.
///
/// # Errors
///
/// Returns [`SymbolizeError::BtfParse`] when the BTF header, type stream, or string table
/// is truncated or invalid.
pub fn extract_struct_layouts_from_btf(
    module_name: &str,
    btf_bytes: &[u8],
) -> Result<StructLayoutIndex, SymbolizeError> {
    if btf_bytes.len() < BTF_HEADER_LEN {
        return Err(SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("BTF section is shorter than 24-byte header"),
        });
    }

    let endian = detect_btf_endianness(module_name, btf_bytes)?;
    let version = btf_bytes[2];
    if version != 1 {
        return Err(SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: format!("unsupported BTF version {version}"),
        });
    }

    let hdr_len = usize::try_from(read_u32(btf_bytes, 4, endian)).unwrap_or(usize::MAX);
    let type_off = usize::try_from(read_u32(btf_bytes, 8, endian)).unwrap_or(usize::MAX);
    let type_len = usize::try_from(read_u32(btf_bytes, 12, endian)).unwrap_or(usize::MAX);
    let str_off = usize::try_from(read_u32(btf_bytes, 16, endian)).unwrap_or(usize::MAX);
    let str_len = usize::try_from(read_u32(btf_bytes, 20, endian)).unwrap_or(usize::MAX);

    let type_start = hdr_len
        .checked_add(type_off)
        .ok_or_else(|| SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("BTF type section offset overflow"),
        })?;
    let type_end = type_start
        .checked_add(type_len)
        .ok_or_else(|| SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("BTF type section length overflow"),
        })?;
    let str_start = hdr_len
        .checked_add(str_off)
        .ok_or_else(|| SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("BTF string section offset overflow"),
        })?;
    let str_end = str_start
        .checked_add(str_len)
        .ok_or_else(|| SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("BTF string section length overflow"),
        })?;

    if hdr_len < BTF_HEADER_LEN || type_end > btf_bytes.len() || str_end > btf_bytes.len() {
        return Err(SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("BTF section bounds exceed payload size"),
        });
    }

    let type_slice = &btf_bytes[type_start..type_end];
    let str_slice = &btf_bytes[str_start..str_end];

    let mut composites: BTreeMap<u32, BtfComposite> = BTreeMap::new();
    let mut aliases: BTreeMap<u32, u32> = BTreeMap::new();
    let mut named_typedefs: Vec<(String, u32)> = Vec::new();

    let mut cursor = 0usize;
    let mut type_id = 1u32;

    while cursor < type_slice.len() {
        if cursor + 12 > type_slice.len() {
            return Err(SymbolizeError::BtfParse {
                module: module_name.to_owned(),
                reason: String::from("truncated btf_type record"),
            });
        }

        let name_off = read_u32(type_slice, cursor, endian);
        let info = read_u32(type_slice, cursor + 4, endian);
        let size_or_type = read_u32(type_slice, cursor + 8, endian);
        cursor += 12;

        let vlen = usize::try_from(info & 0xffff).unwrap_or(0);
        let kind = (info >> 24) & 0x1f;
        let kflag = (info >> 31) != 0;

        let name = read_btf_string(module_name, str_slice, name_off)?;

        match kind {
            BTF_KIND_INT => {
                cursor = advance_btf(module_name, cursor, 4, type_slice.len())?;
            }
            BTF_KIND_PTR | BTF_KIND_FWD | BTF_KIND_FUNC | BTF_KIND_FLOAT => {}
            BTF_KIND_TYPEDEF | BTF_KIND_VOLATILE | BTF_KIND_CONST | BTF_KIND_RESTRICT
            | BTF_KIND_TYPE_TAG => {
                aliases.insert(type_id, size_or_type);
                if kind == BTF_KIND_TYPEDEF && !name.is_empty() {
                    named_typedefs.push((name, size_or_type));
                }
            }
            BTF_KIND_ARRAY => {
                cursor = advance_btf(module_name, cursor, 12, type_slice.len())?;
            }
            BTF_KIND_STRUCT | BTF_KIND_UNION => {
                let members_bytes =
                    vlen.checked_mul(12)
                        .ok_or_else(|| SymbolizeError::BtfParse {
                            module: module_name.to_owned(),
                            reason: String::from("BTF struct member count overflow"),
                        })?;
                let next_cursor =
                    advance_btf(module_name, cursor, members_bytes, type_slice.len())?;
                let mut members = Vec::with_capacity(vlen);
                let mut member_cursor = cursor;
                for _ in 0..vlen {
                    let m_name_off = read_u32(type_slice, member_cursor, endian);
                    let m_type = read_u32(type_slice, member_cursor + 4, endian);
                    let m_offset_raw = read_u32(type_slice, member_cursor + 8, endian);
                    member_cursor += 12;

                    let bit_offset = if kflag {
                        m_offset_raw & 0x00ff_ffff
                    } else {
                        m_offset_raw
                    };
                    let member_name = read_btf_string(module_name, str_slice, m_name_off)?;
                    members.push(BtfMember {
                        name: (!member_name.is_empty()).then_some(member_name),
                        byte_offset: bit_offset / 8,
                        type_id: m_type,
                    });
                }
                composites.insert(
                    type_id,
                    BtfComposite {
                        name: (!name.is_empty()).then_some(name),
                        byte_size: size_or_type,
                        members,
                    },
                );
                cursor = next_cursor;
            }
            BTF_KIND_ENUM => {
                cursor = advance_btf(
                    module_name,
                    cursor,
                    vlen.saturating_mul(8),
                    type_slice.len(),
                )?;
            }
            BTF_KIND_ENUM64 => {
                cursor = advance_btf(
                    module_name,
                    cursor,
                    vlen.saturating_mul(12),
                    type_slice.len(),
                )?;
            }
            BTF_KIND_FUNC_PROTO => {
                cursor = advance_btf(
                    module_name,
                    cursor,
                    vlen.saturating_mul(8),
                    type_slice.len(),
                )?;
            }
            BTF_KIND_VAR => {
                cursor = advance_btf(module_name, cursor, 4, type_slice.len())?;
            }
            BTF_KIND_DATASEC => {
                cursor = advance_btf(
                    module_name,
                    cursor,
                    vlen.saturating_mul(12),
                    type_slice.len(),
                )?;
            }
            BTF_KIND_DECL_TAG => {
                cursor = advance_btf(module_name, cursor, 4, type_slice.len())?;
            }
            other => {
                return Err(SymbolizeError::BtfParse {
                    module: module_name.to_owned(),
                    reason: format!("unsupported BTF type kind {other} at type_id={type_id}"),
                });
            }
        }

        type_id = type_id
            .checked_add(1)
            .ok_or_else(|| SymbolizeError::BtfParse {
                module: module_name.to_owned(),
                reason: String::from("BTF type id overflow"),
            })?;
    }

    let mut index = StructLayoutIndex::default();
    for (&id, comp) in &composites {
        let Some(name) = &comp.name else {
            continue;
        };
        let mut fields = BTreeMap::new();
        flatten_btf_fields(id, "", 0, 0, &composites, &aliases, &mut fields);
        index.structs.insert(
            name.clone(),
            StructLayout {
                byte_size: comp.byte_size,
                fields,
            },
        );
    }

    for (typedef_name, target_id) in named_typedefs {
        let resolved = resolve_btf_alias(target_id, &aliases);
        if let Some(comp) = composites.get(&resolved) {
            let mut fields = BTreeMap::new();
            flatten_btf_fields(resolved, "", 0, 0, &composites, &aliases, &mut fields);
            index.structs.entry(typedef_name).or_insert(StructLayout {
                byte_size: comp.byte_size,
                fields,
            });
        }
    }

    Ok(index)
}

#[derive(Clone, Debug)]
struct BtfComposite {
    name: Option<String>,
    byte_size: u32,
    members: Vec<BtfMember>,
}

#[derive(Clone, Debug)]
struct BtfMember {
    name: Option<String>,
    byte_offset: u32,
    type_id: u32,
}

fn resolve_btf_alias(mut id: u32, aliases: &BTreeMap<u32, u32>) -> u32 {
    for _ in 0..16 {
        match aliases.get(&id) {
            Some(&next) if next != id => id = next,
            _ => break,
        }
    }
    id
}

fn flatten_btf_fields(
    composite_id: u32,
    prefix: &str,
    base_offset: u32,
    depth: u8,
    composites: &BTreeMap<u32, BtfComposite>,
    aliases: &BTreeMap<u32, u32>,
    out: &mut BTreeMap<String, u32>,
) {
    if depth >= 6 {
        return;
    }
    let Some(composite) = composites.get(&composite_id) else {
        return;
    };

    for member in &composite.members {
        let Some(total_offset) = base_offset.checked_add(member.byte_offset) else {
            continue;
        };
        let next_prefix = match (&member.name, prefix.is_empty()) {
            (Some(name), true) => {
                out.entry(name.clone()).or_insert(total_offset);
                name.clone()
            }
            (Some(name), false) => {
                let path = format!("{prefix}.{name}");
                out.entry(path.clone()).or_insert(total_offset);
                path
            }
            (None, _) => prefix.to_owned(),
        };

        let resolved_type = resolve_btf_alias(member.type_id, aliases);
        if composites.contains_key(&resolved_type) {
            flatten_btf_fields(
                resolved_type,
                &next_prefix,
                total_offset,
                depth + 1,
                composites,
                aliases,
                out,
            );
        }
    }
}

fn detect_btf_endianness(
    module_name: &str,
    btf_bytes: &[u8],
) -> Result<Endianness, SymbolizeError> {
    let le = u16::from_le_bytes([btf_bytes[0], btf_bytes[1]]);
    if le == BTF_MAGIC {
        return Ok(Endianness::Little);
    }
    let be = u16::from_be_bytes([btf_bytes[0], btf_bytes[1]]);
    if be == BTF_MAGIC {
        return Ok(Endianness::Big);
    }
    Err(SymbolizeError::BtfParse {
        module: module_name.to_owned(),
        reason: format!("invalid BTF magic 0x{le:04x}"),
    })
}

fn read_u32(slice: &[u8], offset: usize, endian: Endianness) -> u32 {
    let bytes = [
        slice[offset],
        slice[offset + 1],
        slice[offset + 2],
        slice[offset + 3],
    ];
    match endian {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    }
}

fn advance_btf(
    module_name: &str,
    cursor: usize,
    delta: usize,
    limit: usize,
) -> Result<usize, SymbolizeError> {
    let next = cursor
        .checked_add(delta)
        .ok_or_else(|| SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("BTF cursor overflow"),
        })?;
    if next > limit {
        return Err(SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("truncated BTF type payload"),
        });
    }
    Ok(next)
}

fn read_btf_string(
    module_name: &str,
    str_slice: &[u8],
    offset: u32,
) -> Result<String, SymbolizeError> {
    let start = usize::try_from(offset).map_err(|_| SymbolizeError::BtfParse {
        module: module_name.to_owned(),
        reason: String::from("BTF string offset overflow"),
    })?;
    if start >= str_slice.len() {
        return Err(SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: format!("BTF string offset {start} out of range"),
        });
    }
    let tail = &str_slice[start..];
    let end = tail
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| SymbolizeError::BtfParse {
            module: module_name.to_owned(),
            reason: String::from("unterminated BTF string"),
        })?;
    Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
}
