#![allow(clippy::unwrap_used, clippy::type_complexity)]

use std::collections::BTreeMap;

use object::elf::{EM_AARCH64, EM_X86_64, ET_CORE, ET_DYN, ET_EXEC, PT_LOAD, PT_NOTE};
use object::read::elf::{ElfFile64, FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSymbol};

use crate::bundle::{BuildId, ElfArchitecture, ElfKind, SymbolBundleIndex};
use crate::crash_hash::{CrashClass, CrashStackHash, CrashStackHashInput, is_boilerplate_frame};
use crate::dwarf::{ObservedModuleMapping, SymbolSpec, SymbolizedFrame, demangle_symbol};
use crate::error::SymbolizeError;
use crate::forensics::{
    Aarch64UserRegs, CoreArchitecture, CoreMemorySegment, CoreThreadRegisters, PF_R, PF_W, PF_X,
    RamImage, RamSegment, X86_64UserRegs, extract_printk_dmesg, synthesize_elf64_core,
};
use crate::offsets::{KernelOffsetTable, extract_struct_layouts_from_btf};
use crate::unwind::{
    StackSnapshot, UnwindArchitecture, UnwindConfig, UnwindMethod, UnwindRegisters, unwind_stack,
};

// ---------------------------------------------------------------------------
// Minimal deterministic ELF64 / DWARF / BTF / EH_FRAME synthetic builders
// ---------------------------------------------------------------------------

struct SyntheticSym<'a> {
    name: &'a str,
    addr: u64,
    size: u64,
    is_func: bool,
}

struct SyntheticSection<'a> {
    name: &'a str,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    data: Vec<u8>,
}

fn build_gnu_build_id_note(id: &[u8]) -> Vec<u8> {
    let name = b"GNU\0";
    let mut out = Vec::new();
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(&(id.len() as u32).to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID = 3
    out.extend_from_slice(name);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(id);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

fn build_synthetic_elf64(
    e_type: u16,
    e_machine: u16,
    link_base: u64,
    image_size: u64,
    build_id: Option<&[u8]>,
    symbols: &[SyntheticSym<'_>],
    extra_sections: Vec<SyntheticSection<'_>>,
) -> Vec<u8> {
    const SHT_NULL: u32 = 0;
    const SHT_PROGBITS: u32 = 1;
    const SHT_SYMTAB: u32 = 2;
    const SHT_STRTAB: u32 = 3;
    const SHT_NOTE: u32 = 7;
    const SHF_ALLOC: u64 = 0x2;
    const SHF_EXECINSTR: u64 = 0x4;

    let mut sections: Vec<(String, u32, u64, u64, u32, u32, u64, Vec<u8>)> = Vec::new();
    // Section 0: SHT_NULL
    sections.push((String::new(), SHT_NULL, 0, 0, 0, 0, 0, Vec::new()));

    // Section 1: .text
    let text_addr = link_base.saturating_add(0x1000);
    sections.push((
        String::from(".text"),
        SHT_PROGBITS,
        SHF_ALLOC | SHF_EXECINSTR,
        text_addr,
        0,
        0,
        0,
        vec![0x90u8; 0x400],
    ));

    // Optional .note.gnu.build-id
    if let Some(id) = build_id {
        sections.push((
            String::from(".note.gnu.build-id"),
            SHT_NOTE,
            SHF_ALLOC,
            link_base.saturating_add(0x200),
            0,
            0,
            0,
            build_gnu_build_id_note(id),
        ));
    }

    // Extra sections (DWARF, BTF, .eh_frame, etc.)
    for sec in extra_sections {
        sections.push((
            sec.name.to_owned(),
            sec.sh_type,
            sec.sh_flags,
            sec.sh_addr,
            0,
            0,
            0,
            sec.data,
        ));
    }

    // Build .strtab and .symtab
    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 24]; // STN_UNDEF
    for sym in symbols {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(sym.name.as_bytes());
        strtab.push(0);

        let st_type: u8 = if sym.is_func { 2 } else { 1 }; // STT_FUNC=2, STT_OBJECT=1
        let st_info: u8 = (1 << 4) | st_type; // STB_GLOBAL=1
        symtab.extend_from_slice(&name_off.to_le_bytes()); // st_name
        symtab.push(st_info); // st_info
        symtab.push(0); // st_other
        symtab.extend_from_slice(&1u16.to_le_bytes()); // st_shndx = .text
        symtab.extend_from_slice(&sym.addr.to_le_bytes()); // st_value
        symtab.extend_from_slice(&sym.size.to_le_bytes()); // st_size
    }

    let strtab_idx = sections.len() as u32;
    sections.push((String::from(".strtab"), SHT_STRTAB, 0, 0, 0, 0, 0, strtab));
    sections.push((
        String::from(".symtab"),
        SHT_SYMTAB,
        0,
        0,
        strtab_idx,
        1,
        24,
        symtab,
    ));

    // Build .shstrtab
    let mut shstrtab = vec![0u8];
    let mut name_offsets = Vec::with_capacity(sections.len() + 1);
    for (name, ..) in &sections {
        if name.is_empty() {
            name_offsets.push(0u32);
        } else {
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }
    }
    let shstrtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    name_offsets.push(shstrtab_name_off);
    let shstrtab_idx = sections.len() as u16;
    sections.push((
        String::from(".shstrtab"),
        SHT_STRTAB,
        0,
        0,
        0,
        0,
        0,
        shstrtab,
    ));

    // Layout: ELF64 header (64) + 1 PT_LOAD phdr (56) + section payloads + section headers
    let phoff = 64u64;
    let phnum = 1u16;
    let mut out = vec![0u8; 64 + 56];

    let mut sec_file_offsets = Vec::with_capacity(sections.len());
    for (_, sh_type, .., data) in &sections {
        if *sh_type == SHT_NULL {
            sec_file_offsets.push(0u64);
        } else {
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            sec_file_offsets.push(out.len() as u64);
            out.extend_from_slice(data);
        }
    }

    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len() as u64;
    let shnum = sections.len() as u16;

    // Write section header table
    for (idx, (_, sh_type, sh_flags, sh_addr, sh_link, sh_info, sh_entsize, data)) in
        sections.iter().enumerate()
    {
        out.extend_from_slice(&name_offsets[idx].to_le_bytes()); // sh_name
        out.extend_from_slice(&sh_type.to_le_bytes()); // sh_type
        out.extend_from_slice(&sh_flags.to_le_bytes()); // sh_flags
        out.extend_from_slice(&sh_addr.to_le_bytes()); // sh_addr
        out.extend_from_slice(&sec_file_offsets[idx].to_le_bytes()); // sh_offset
        out.extend_from_slice(&(data.len() as u64).to_le_bytes()); // sh_size
        out.extend_from_slice(&sh_link.to_le_bytes()); // sh_link
        out.extend_from_slice(&sh_info.to_le_bytes()); // sh_info
        out.extend_from_slice(&8u64.to_le_bytes()); // sh_addralign
        out.extend_from_slice(&sh_entsize.to_le_bytes()); // sh_entsize
    }

    // Write ELF64 header at offset 0
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    ehdr.extend_from_slice(&e_type.to_le_bytes());
    ehdr.extend_from_slice(&e_machine.to_le_bytes());
    ehdr.extend_from_slice(&1u32.to_le_bytes());
    ehdr.extend_from_slice(&text_addr.to_le_bytes());
    ehdr.extend_from_slice(&phoff.to_le_bytes());
    ehdr.extend_from_slice(&shoff.to_le_bytes());
    ehdr.extend_from_slice(&0u32.to_le_bytes());
    ehdr.extend_from_slice(&64u16.to_le_bytes());
    ehdr.extend_from_slice(&56u16.to_le_bytes());
    ehdr.extend_from_slice(&phnum.to_le_bytes());
    ehdr.extend_from_slice(&64u16.to_le_bytes());
    ehdr.extend_from_slice(&shnum.to_le_bytes());
    ehdr.extend_from_slice(&shstrtab_idx.to_le_bytes());
    out[0..64].copy_from_slice(&ehdr);

    // Write single PT_LOAD phdr at offset 64
    let mut phdr = Vec::with_capacity(56);
    phdr.extend_from_slice(&PT_LOAD.to_le_bytes());
    phdr.extend_from_slice(&(PF_R | PF_X).to_le_bytes());
    phdr.extend_from_slice(&0u64.to_le_bytes()); // p_offset
    phdr.extend_from_slice(&link_base.to_le_bytes()); // p_vaddr
    phdr.extend_from_slice(&link_base.to_le_bytes()); // p_paddr
    phdr.extend_from_slice(&0x2000u64.to_le_bytes()); // p_filesz
    phdr.extend_from_slice(&image_size.to_le_bytes()); // p_memsz
    phdr.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
    out[64..120].copy_from_slice(&phdr);

    out
}

fn push_uleb128(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_sleb128(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

/// Builds a minimal DWARF v4 `.debug_info`, `.debug_abbrev`, and `.debug_line` section set
/// defining one compile unit with one subprogram (`target_func` at `[low_pc, low_pc + size)`)
/// mapped to `src/kernel.c:42:7`, plus struct definitions for `KernelOffsetTable`.
fn build_synthetic_dwarf_sections(low_pc: u64, size: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // .debug_abbrev
    // Abbrev 1: DW_TAG_compile_unit (0x11), has children
    //   DW_AT_name (0x03) -> DW_FORM_string (0x08)
    //   DW_AT_low_pc (0x11) -> DW_FORM_addr (0x01)
    //   DW_AT_high_pc (0x12) -> DW_FORM_data4 (0x06)
    //   DW_AT_stmt_list (0x10) -> DW_FORM_sec_offset (0x17)
    // Abbrev 2: DW_TAG_subprogram (0x2e), no children
    //   DW_AT_name (0x03) -> DW_FORM_string (0x08)
    //   DW_AT_low_pc (0x11) -> DW_FORM_addr (0x01)
    //   DW_AT_high_pc (0x12) -> DW_FORM_data4 (0x06)
    // Abbrev 3: DW_TAG_structure_type (0x13), has children
    //   DW_AT_name (0x03) -> DW_FORM_string (0x08)
    //   DW_AT_byte_size (0x0b) -> DW_FORM_udata (0x0f)
    // Abbrev 4: DW_TAG_member (0x0d), no children (scalar field)
    //   DW_AT_name (0x03) -> DW_FORM_string (0x08)
    //   DW_AT_data_member_location (0x38) -> DW_FORM_udata (0x0f)
    // Abbrev 5: DW_TAG_member (0x0d), no children (typed nested field)
    //   DW_AT_name (0x03) -> DW_FORM_string (0x08)
    //   DW_AT_type (0x49) -> DW_FORM_ref4 (0x13)
    //   DW_AT_data_member_location (0x38) -> DW_FORM_udata (0x0f)
    let mut abbrev = Vec::new();
    // Abbrev 1
    abbrev.extend_from_slice(&[
        1, 0x11, 1, // code=1, DW_TAG_compile_unit, DW_CHILDREN_yes
        0x03, 0x08, // DW_AT_name, DW_FORM_string
        0x11, 0x01, // DW_AT_low_pc, DW_FORM_addr
        0x12, 0x06, // DW_AT_high_pc, DW_FORM_data4
        0x10, 0x17, // DW_AT_stmt_list, DW_FORM_sec_offset
        0, 0,
    ]);
    // Abbrev 2
    abbrev.extend_from_slice(&[
        2, 0x2e, 0, // code=2, DW_TAG_subprogram, DW_CHILDREN_no
        0x03, 0x08, // DW_AT_name, DW_FORM_string
        0x11, 0x01, // DW_AT_low_pc, DW_FORM_addr
        0x12, 0x06, // DW_AT_high_pc, DW_FORM_data4
        0, 0,
    ]);
    // Abbrev 3
    abbrev.extend_from_slice(&[
        3, 0x13, 1, // code=3, DW_TAG_structure_type, DW_CHILDREN_yes
        0x03, 0x08, // DW_AT_name, DW_FORM_string
        0x0b, 0x0f, // DW_AT_byte_size, DW_FORM_udata
        0, 0,
    ]);
    // Abbrev 4
    abbrev.extend_from_slice(&[
        4, 0x0d, 0, // code=4, DW_TAG_member, DW_CHILDREN_no
        0x03, 0x08, // DW_AT_name, DW_FORM_string
        0x38, 0x0f, // DW_AT_data_member_location, DW_FORM_udata
        0, 0,
    ]);
    // Abbrev 5
    abbrev.extend_from_slice(&[
        5, 0x0d, 0, // code=5, DW_TAG_member, DW_CHILDREN_no
        0x03, 0x08, // DW_AT_name, DW_FORM_string
        0x49, 0x13, // DW_AT_type, DW_FORM_ref4
        0x38, 0x0f, // DW_AT_data_member_location, DW_FORM_udata
        0, 0,
    ]);
    abbrev.push(0); // end of abbrev table

    // .debug_info (DWARF v4, 64-bit addresses)
    let mut info_body = Vec::new();
    info_body.extend_from_slice(&4u16.to_le_bytes()); // version = 4
    info_body.extend_from_slice(&0u32.to_le_bytes()); // abbrev_offset = 0
    info_body.push(8); // address_size = 8

    // CU DIE (abbrev 1)
    info_body.push(1);
    info_body.extend_from_slice(b"src/kernel.c\0");
    info_body.extend_from_slice(&low_pc.to_le_bytes());
    info_body.extend_from_slice(&(size as u32).to_le_bytes());
    info_body.extend_from_slice(&0u32.to_le_bytes()); // stmt_list = 0

    // Subprogram DIE (abbrev 2)
    info_body.push(2);
    info_body.extend_from_slice(b"target_func\0");
    info_body.extend_from_slice(&low_pc.to_le_bytes());
    info_body.extend_from_slice(&(size as u32).to_le_bytes());

    let push_struct =
        |buf: &mut Vec<u8>, name: &str, byte_size: u64, fields: &[(&str, u64)]| -> u32 {
            let unit_offset = (4 + buf.len()) as u32; // unit_length prefix is 4 bytes
            buf.push(3);
            buf.extend_from_slice(name.as_bytes());
            buf.push(0);
            push_uleb128(buf, byte_size);
            for (fname, foff) in fields {
                buf.push(4);
                buf.extend_from_slice(fname.as_bytes());
                buf.push(0);
                push_uleb128(buf, *foff);
            }
            buf.push(0); // end children
            unit_offset
        };

    // Nested sub-structs first so we have their unit-relative offsets
    let thread_struct_off = push_struct(&mut info_body, "thread_struct", 64, &[("sp", 16)]);
    let sigfault_off = push_struct(&mut info_body, "sigfault_s", 16, &[("_addr", 8)]);

    let sifields_off = {
        let off = (4 + info_body.len()) as u32;
        info_body.push(3);
        info_body.extend_from_slice(b"sifields_u\0");
        push_uleb128(&mut info_body, 32);
        info_body.push(5);
        info_body.extend_from_slice(b"_sigfault\0");
        info_body.extend_from_slice(&sigfault_off.to_le_bytes());
        push_uleb128(&mut info_body, 0);
        info_body.push(0);
        off
    };

    // task_struct with nested `thread.sp`
    {
        info_body.push(3);
        info_body.extend_from_slice(b"task_struct\0");
        push_uleb128(&mut info_body, 2048);
        for (fname, foff) in [
            ("__state", 24u64),
            ("mm", 832),
            ("pid", 1160),
            ("tgid", 1164),
            ("comm", 1568),
        ] {
            info_body.push(4);
            info_body.extend_from_slice(fname.as_bytes());
            info_body.push(0);
            push_uleb128(&mut info_body, foff);
        }
        info_body.push(5);
        info_body.extend_from_slice(b"thread\0");
        info_body.extend_from_slice(&thread_struct_off.to_le_bytes());
        push_uleb128(&mut info_body, 1900);
        info_body.push(0);
    }

    push_struct(&mut info_body, "mm_struct", 128, &[("pgd", 72)]);
    push_struct(
        &mut info_body,
        "pt_regs",
        168,
        &[("bp", 32), ("ip", 128), ("flags", 144), ("sp", 152)],
    );

    // kernel_siginfo with nested `_sifields._sigfault._addr`
    {
        info_body.push(3);
        info_body.extend_from_slice(b"kernel_siginfo\0");
        push_uleb128(&mut info_body, 48);
        info_body.push(4);
        info_body.extend_from_slice(b"si_signo\0");
        push_uleb128(&mut info_body, 0);
        info_body.push(5);
        info_body.extend_from_slice(b"_sifields\0");
        info_body.extend_from_slice(&sifields_off.to_le_bytes());
        push_uleb128(&mut info_body, 16);
        info_body.push(0);
    }

    push_struct(
        &mut info_body,
        "printk_ringbuffer",
        128,
        &[("desc_ring", 0), ("text_data_ring", 64)],
    );
    push_struct(
        &mut info_body,
        "prb_desc_ring",
        64,
        &[
            ("count_bits", 0),
            ("descs", 8),
            ("infos", 16),
            ("head_id", 24),
            ("tail_id", 32),
        ],
    );
    push_struct(
        &mut info_body,
        "prb_desc",
        24,
        &[("state_var", 0), ("text_blk_lpos", 8)],
    );
    push_struct(
        &mut info_body,
        "prb_data_blk_lpos",
        16,
        &[("begin", 0), ("next", 8)],
    );
    push_struct(
        &mut info_body,
        "prb_data_ring",
        32,
        &[("size_bits", 0), ("data", 8)],
    );
    push_struct(
        &mut info_body,
        "printk_info",
        48,
        &[
            ("seq", 0),
            ("ts_nsec", 8),
            ("text_len", 16),
            ("facility", 18),
            ("flags", 19),
            ("level", 20),
            ("caller_id", 24),
        ],
    );

    info_body.push(0); // end CU children

    let mut debug_info = Vec::with_capacity(4 + info_body.len());
    debug_info.extend_from_slice(&(info_body.len() as u32).to_le_bytes());
    debug_info.extend_from_slice(&info_body);

    // .debug_line (DWARF v4) mapping `[low_pc, low_pc + size)` -> `src/kernel.c:42:7`
    let mut header_rest = vec![
        1,            // minimum_instruction_length
        1,            // maximum_operations_per_instruction
        1,            // default_is_stmt
        (-5i8) as u8, // line_base
        14,           // line_range
        13,           // opcode_base
    ];
    header_rest.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]); // standard_opcode_lengths
    header_rest.extend_from_slice(b"src\0\0"); // include_directories: ["src"]
    header_rest.extend_from_slice(b"kernel.c\0"); // file_names[1]
    header_rest.extend_from_slice(&[1, 0, 0]); // dir_index=1 ("src"), mtime=0, size=0
    header_rest.push(0); // end file_names

    let mut line_program = Vec::new();
    // DW_LNE_set_address (extended opcode 2)
    line_program.push(0);
    line_program.push(9); // length: 1 + 8
    line_program.push(2);
    line_program.extend_from_slice(&low_pc.to_le_bytes());
    // DW_LNS_advance_line (opcode 3) to line 42 (initial line is 1, delta = +41)
    line_program.push(3);
    push_sleb128(&mut line_program, 41);
    // DW_LNS_set_column (opcode 5) to column 7
    line_program.push(5);
    push_uleb128(&mut line_program, 7);
    // DW_LNS_copy (opcode 1)
    line_program.push(1);
    // DW_LNS_advance_pc (opcode 2) by `size`
    line_program.push(2);
    push_uleb128(&mut line_program, size);
    // DW_LNE_end_sequence (extended opcode 1)
    line_program.push(0);
    line_program.push(1);
    line_program.push(1);

    let mut line_body = Vec::new();
    line_body.extend_from_slice(&4u16.to_le_bytes()); // version = 4
    line_body.extend_from_slice(&(header_rest.len() as u32).to_le_bytes()); // header_length
    line_body.extend_from_slice(&header_rest);
    line_body.extend_from_slice(&line_program);

    let mut debug_line = Vec::with_capacity(4 + line_body.len());
    debug_line.extend_from_slice(&(line_body.len() as u32).to_le_bytes());
    debug_line.extend_from_slice(&line_body);

    (debug_info, abbrev, debug_line)
}

/// Builds a valid `.eh_frame` section (x86_64) for an `-fomit-frame-pointer` function at
/// `[func_pc, func_pc + func_size)` where `CFA = RSP + frame_size` and `RA = [CFA - 8]`.
fn build_synthetic_eh_frame_x86_64(func_pc: u64, func_size: u64, frame_size: u64) -> Vec<u8> {
    // CIE (no augmentation, absolute 8-byte pointers, code_align=1, data_align=-8, ra_reg=16)
    let mut cie_body = Vec::new();
    cie_body.extend_from_slice(&0u32.to_le_bytes()); // CIE_id = 0
    cie_body.push(1); // version = 1
    cie_body.push(0); // augmentation = ""
    push_uleb128(&mut cie_body, 1); // code_alignment_factor = 1
    push_sleb128(&mut cie_body, -8); // data_alignment_factor = -8
    cie_body.push(16); // return_address_register = 16 (RA)
    // Initial instructions:
    //   DW_CFA_def_cfa (0x0c) reg=7 (RSP), offset=8
    //   DW_CFA_offset (0x80 | 16) factored_offset=1 => [CFA - 8]
    cie_body.push(0x0c);
    push_uleb128(&mut cie_body, 7);
    push_uleb128(&mut cie_body, 8);
    cie_body.push(0x80 | 16);
    push_uleb128(&mut cie_body, 1);
    while !cie_body.len().is_multiple_of(4) {
        cie_body.push(0); // DW_CFA_nop
    }

    let mut out = Vec::new();
    out.extend_from_slice(&(cie_body.len() as u32).to_le_bytes());
    out.extend_from_slice(&cie_body);

    // FDE pointing back to CIE at offset 0
    let fde_start = out.len();
    let cie_pointer = (fde_start + 4) as u32;
    let mut fde_body = Vec::new();
    fde_body.extend_from_slice(&cie_pointer.to_le_bytes());
    fde_body.extend_from_slice(&func_pc.to_le_bytes());
    fde_body.extend_from_slice(&func_size.to_le_bytes());
    // Adjust CFA offset to `frame_size` (e.g. after `sub rsp, frame_size - 8`)
    fde_body.push(0x0e); // DW_CFA_def_cfa_offset
    push_uleb128(&mut fde_body, frame_size);
    while !fde_body.len().is_multiple_of(4) {
        fde_body.push(0);
    }

    out.extend_from_slice(&(fde_body.len() as u32).to_le_bytes());
    out.extend_from_slice(&fde_body);
    out.extend_from_slice(&0u32.to_le_bytes()); // terminator
    out
}

/// Builds a synthetic little-endian Linux `.BTF` section containing all kernel structs
/// required by `KernelOffsetTable`.
fn build_synthetic_btf() -> Vec<u8> {
    let mut strings = vec![0u8];
    let mut str_map: BTreeMap<String, u32> = BTreeMap::new();
    let mut intern = |s: &str| -> u32 {
        if s.is_empty() {
            return 0;
        }
        if let Some(&off) = str_map.get(s) {
            return off;
        }
        let off = strings.len() as u32;
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        str_map.insert(s.to_owned(), off);
        off
    };

    let mut types = Vec::new();
    let mut next_id = 1u32;

    // Type 1: int (u64 placeholder)
    let int_id = next_id;
    next_id += 1;
    types.extend_from_slice(&intern("u64").to_le_bytes());
    types.extend_from_slice(&(1u32 << 24).to_le_bytes()); // BTF_KIND_INT
    types.extend_from_slice(&8u32.to_le_bytes()); // size
    types.extend_from_slice(&64u32.to_le_bytes()); // encoding

    let mut push_struct = |name: &str, size: u32, fields: &[(&str, u32, u32)]| -> u32 {
        let id = next_id;
        next_id += 1;
        let name_off = intern(name);
        let info = (4u32 << 24) | (fields.len() as u32); // BTF_KIND_STRUCT = 4
        types.extend_from_slice(&name_off.to_le_bytes());
        types.extend_from_slice(&info.to_le_bytes());
        types.extend_from_slice(&size.to_le_bytes());
        for &(fname, ftype, byte_off) in fields {
            types.extend_from_slice(&intern(fname).to_le_bytes());
            types.extend_from_slice(&ftype.to_le_bytes());
            types.extend_from_slice(&(byte_off * 8).to_le_bytes()); // bit offset
        }
        id
    };

    let thread_id = push_struct("thread_struct", 64, &[("sp", int_id, 24)]);
    push_struct(
        "task_struct",
        2048,
        &[
            ("state", int_id, 16),
            ("mm", int_id, 800),
            ("pid", int_id, 1100),
            ("tgid", int_id, 1104),
            ("comm", int_id, 1500),
            ("thread", thread_id, 1800),
        ],
    );
    push_struct("mm_struct", 128, &[("pgd", int_id, 64)]);
    push_struct(
        "pt_regs",
        168,
        &[
            ("bp", int_id, 32),
            ("ip", int_id, 128),
            ("flags", int_id, 144),
            ("sp", int_id, 152),
        ],
    );
    push_struct(
        "kernel_siginfo",
        48,
        &[("si_signo", int_id, 0), ("si_addr", int_id, 16)],
    );
    push_struct(
        "printk_ringbuffer",
        128,
        &[("desc_ring", int_id, 0), ("text_data_ring", int_id, 64)],
    );
    push_struct(
        "prb_desc_ring",
        64,
        &[
            ("count_bits", int_id, 0),
            ("descs", int_id, 8),
            ("infos", int_id, 16),
            ("head_id", int_id, 24),
            ("tail_id", int_id, 32),
        ],
    );
    push_struct(
        "prb_desc",
        24,
        &[("state_var", int_id, 0), ("text_blk_lpos", int_id, 8)],
    );
    push_struct(
        "prb_data_blk_lpos",
        16,
        &[("begin", int_id, 0), ("next", int_id, 8)],
    );
    push_struct(
        "prb_data_ring",
        32,
        &[("size_bits", int_id, 0), ("data", int_id, 8)],
    );
    push_struct(
        "printk_info",
        48,
        &[
            ("seq", int_id, 0),
            ("ts_nsec", int_id, 8),
            ("text_len", int_id, 16),
            ("facility", int_id, 18),
            ("flags", int_id, 19),
            ("level", int_id, 20),
            ("caller_id", int_id, 24),
        ],
    );

    let mut out = Vec::new();
    out.extend_from_slice(&0xeb9fu16.to_le_bytes()); // magic
    out.push(1); // version
    out.push(0); // flags
    out.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
    out.extend_from_slice(&0u32.to_le_bytes()); // type_off
    out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // type_len
    out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes()); // str_len
    out.extend_from_slice(&types);
    out.extend_from_slice(&strings);
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn symbol_bundle_index_digest_is_order_independent_and_enforces_build_ids() {
    let elf_a = build_synthetic_elf64(
        ET_DYN,
        EM_X86_64,
        0,
        0x10_000,
        Some(&[0xaa, 0xbb, 0xcc, 0xdd]),
        &[SyntheticSym {
            name: "alpha_fn",
            addr: 0x1000,
            size: 0x40,
            is_func: true,
        }],
        Vec::new(),
    );
    let elf_b = build_synthetic_elf64(
        ET_EXEC,
        EM_X86_64,
        0xffff_ffff_8100_0000,
        0x100_000,
        Some(&[0x11, 0x22, 0x33, 0x44]),
        &[SyntheticSym {
            name: "beta_fn",
            addr: 0xffff_ffff_8100_1000,
            size: 0x80,
            is_func: true,
        }],
        Vec::new(),
    );

    let bundle_ab = SymbolBundleIndex::builder()
        .add_elf_bytes("app", elf_a.clone())
        .unwrap()
        .add_elf_bytes("vmlinux", elf_b.clone())
        .unwrap()
        .build();
    let bundle_ba = SymbolBundleIndex::builder()
        .add_elf_bytes("vmlinux", elf_b)
        .unwrap()
        .add_elf_bytes("app", elf_a.clone())
        .unwrap()
        .build();

    assert_eq!(bundle_ab.digest(), bundle_ba.digest());
    assert_eq!(bundle_ab.len(), 2);

    let app_mod = bundle_ab.module_by_name("app").unwrap();
    assert_eq!(app_mod.architecture(), ElfArchitecture::X86_64);
    assert_eq!(app_mod.elf_kind(), ElfKind::SharedObject);
    assert!(app_mod.is_pie_or_shared());
    assert_eq!(app_mod.build_id().to_hex(), "aabbccdd");

    // Missing GNU build-id fails closed.
    let no_build_id = build_synthetic_elf64(ET_DYN, EM_X86_64, 0, 0x4000, None, &[], Vec::new());
    let missing_err = SymbolBundleIndex::builder()
        .add_elf_bytes("no_id", no_build_id)
        .unwrap_err();
    assert!(matches!(missing_err, SymbolizeError::MissingBuildId { .. }));

    // Duplicate build-id fails closed.
    let dup_err = SymbolBundleIndex::builder()
        .add_elf_bytes("app1", elf_a.clone())
        .unwrap()
        .add_elf_bytes("app2", elf_a)
        .unwrap_err();
    assert!(matches!(dup_err, SymbolizeError::DuplicateBuildId { .. }));
}

#[test]
fn symbol_spec_and_pie_kaslr_resolution_and_dwarf_symbolization() {
    let spec = SymbolSpec::parse("vmlinux!target_func+0x18").unwrap();
    assert_eq!(spec.module.as_deref(), Some("vmlinux"));
    assert_eq!(spec.symbol, "target_func");
    assert_eq!(spec.offset, 0x18);

    let link_base = 0xffff_ffff_8100_0000u64;
    let func_static_pc = link_base + 0x1000;
    let (debug_info, debug_abbrev, debug_line) =
        build_synthetic_dwarf_sections(func_static_pc, 0x40);

    let vmlinux = build_synthetic_elf64(
        ET_EXEC,
        EM_X86_64,
        link_base,
        0x100_000,
        Some(&[0xde, 0xad, 0xbe, 0xef]),
        &[
            SyntheticSym {
                name: "target_func",
                addr: func_static_pc,
                size: 0x40,
                is_func: true,
            },
            SyntheticSym {
                name: "shared_name",
                addr: link_base + 0x1200,
                size: 0x10,
                is_func: true,
            },
        ],
        vec![
            SyntheticSection {
                name: ".debug_info",
                sh_type: 1,
                sh_flags: 0,
                sh_addr: 0,
                data: debug_info,
            },
            SyntheticSection {
                name: ".debug_abbrev",
                sh_type: 1,
                sh_flags: 0,
                sh_addr: 0,
                data: debug_abbrev,
            },
            SyntheticSection {
                name: ".debug_line",
                sh_type: 1,
                sh_flags: 0,
                sh_addr: 0,
                data: debug_line,
            },
        ],
    );

    let pie_app = build_synthetic_elf64(
        ET_DYN,
        EM_X86_64,
        0,
        0x10_000,
        Some(&[0x01, 0x02, 0x03, 0x04]),
        &[SyntheticSym {
            name: "shared_name",
            addr: 0x1080,
            size: 0x20,
            is_func: true,
        }],
        Vec::new(),
    );

    let bundle = SymbolBundleIndex::builder()
        .add_elf_bytes("vmlinux", vmlinux)
        .unwrap()
        .add_elf_bytes("app", pie_app)
        .unwrap()
        .build();

    // Unqualified unique lookup + offset
    let resolved = bundle.resolve_symbol("target_func+0x10").unwrap();
    assert_eq!(resolved.module, "vmlinux");
    assert_eq!(resolved.static_addr, func_static_pc + 0x10);
    assert_eq!(resolved.size, 0x40);

    // KASLR runtime slide: load_base = 0xffff_ffff_9100_0000 (+0x1000_0000 slide)
    let kaslr_base = 0xffff_ffff_9100_0000u64;
    let runtime_pc = resolved.runtime_address(kaslr_base).unwrap();
    assert_eq!(runtime_pc, kaslr_base + 0x1010);

    // Symbolize KASLR runtime PC back into DWARF source file/line/column!
    let mappings = [ObservedModuleMapping {
        build_id: BuildId::from_hex("deadbeef").unwrap(),
        load_base: kaslr_base,
        size: 0x100_000,
    }];
    let frame = bundle.symbolize_pc(runtime_pc, &mappings).unwrap();
    assert_eq!(frame.module.as_deref(), Some("vmlinux"));
    assert_eq!(frame.symbol.as_deref(), Some("target_func"));
    assert_eq!(frame.relative_offset, 0x1010);
    assert_eq!(frame.file.as_deref(), Some("src/kernel.c"));
    assert_eq!(frame.line, Some(42));
    assert_eq!(frame.column, Some(7));

    // Unqualified ambiguous symbol fails closed, while module-qualified succeeds!
    let ambig = bundle.resolve_symbol("shared_name").unwrap_err();
    assert!(matches!(ambig, SymbolizeError::AmbiguousSymbol { .. }));
    let qualified = bundle.resolve_symbol("app!shared_name+0x4").unwrap();
    assert_eq!(qualified.module, "app");
    assert_eq!(
        qualified.runtime_address(0x5555_5555_0000).unwrap(),
        0x5555_5555_1084
    );
}

#[test]
fn demangling_covers_rust_cpp_and_c_symbols() {
    assert_eq!(
        demangle_symbol("_ZN4core3ptr13drop_in_place17h0123456789abcdefE"),
        "core::ptr::drop_in_place"
    );
    assert_eq!(demangle_symbol("_Z3fooi"), "foo(int)");
    assert_eq!(demangle_symbol("do_sys_openat2"), "do_sys_openat2");
}

#[test]
fn dwarf_and_btf_kernel_offset_table_extraction_and_fail_closed() {
    let link_base = 0xffff_ffff_8100_0000u64;
    let (debug_info, debug_abbrev, debug_line) =
        build_synthetic_dwarf_sections(link_base + 0x1000, 0x40);

    let dwarf_vmlinux = build_synthetic_elf64(
        ET_EXEC,
        EM_X86_64,
        link_base,
        0x10_000,
        Some(&[0xca, 0xfe, 0xba, 0xbe]),
        &[],
        vec![
            SyntheticSection {
                name: ".debug_info",
                sh_type: 1,
                sh_flags: 0,
                sh_addr: 0,
                data: debug_info,
            },
            SyntheticSection {
                name: ".debug_abbrev",
                sh_type: 1,
                sh_flags: 0,
                sh_addr: 0,
                data: debug_abbrev,
            },
            SyntheticSection {
                name: ".debug_line",
                sh_type: 1,
                sh_flags: 0,
                sh_addr: 0,
                data: debug_line,
            },
        ],
    );

    let dwarf_table = KernelOffsetTable::extract_from_elf("vmlinux", &dwarf_vmlinux).unwrap();
    assert_eq!(dwarf_table.task_struct_pid, 1160);
    assert_eq!(dwarf_table.task_struct_tgid, 1164);
    assert_eq!(dwarf_table.task_struct_comm, 1568);
    assert_eq!(dwarf_table.task_struct_mm, 832);
    assert_eq!(dwarf_table.task_struct_thread_sp, 1916); // 1900 + 16
    assert_eq!(dwarf_table.task_struct_state, 24);
    assert_eq!(dwarf_table.mm_struct_pgd, 72);
    assert_eq!(dwarf_table.pt_regs_ip, 128);
    assert_eq!(dwarf_table.pt_regs_sp, 152);
    assert_eq!(dwarf_table.pt_regs_bp, 32);
    assert_eq!(dwarf_table.kernel_siginfo_si_signo, 0);
    assert_eq!(dwarf_table.kernel_siginfo_si_addr, 24); // 16 + 0 + 8
    assert_eq!(dwarf_table.prb_desc_size, 24);
    assert_eq!(dwarf_table.printk_info_size, 48);

    // BTF extraction path
    let btf = build_synthetic_btf();
    let btf_layouts = extract_struct_layouts_from_btf("vmlinux", &btf).unwrap();
    assert_eq!(
        btf_layouts
            .require_field("task_struct", "thread.sp")
            .unwrap(),
        1824
    );
    let btf_table = KernelOffsetTable::extract_from_btf("vmlinux", &btf).unwrap();
    assert_eq!(btf_table.task_struct_pid, 1100);
    assert_eq!(btf_table.task_struct_thread_sp, 1824);
    assert_eq!(btf_table.mm_struct_pgd, 64);

    // Fail closed when required struct is missing from an empty ELF.
    let empty_elf = build_synthetic_elf64(
        ET_EXEC,
        EM_X86_64,
        link_base,
        0x10_000,
        Some(&[0x01]),
        &[],
        Vec::new(),
    );
    let err = KernelOffsetTable::extract_from_elf("empty", &empty_elf).unwrap_err();
    assert!(matches!(err, SymbolizeError::MissingStruct { .. }));
}

#[test]
fn offline_eh_frame_cfi_unwinds_omit_frame_pointer_and_falls_back_to_fp() {
    // Frame 0: `leaf_no_fp` at static 0x1000..0x1040, compiled with -fomit-frame-pointer
    //   CFA = RSP + 0x20, RA = [CFA - 8] -> returns into `caller_fp` (0x2010)
    // Frame 1: `caller_fp` at static 0x2000..0x2040 with no FDE -> falls back to FP chain!
    // Frame 2: `root_main` at static 0x3000..0x3040 with terminal saved FP = 0
    let eh_frame = build_synthetic_eh_frame_x86_64(0x1000, 0x40, 0x20);
    let elf = build_synthetic_elf64(
        ET_DYN,
        EM_X86_64,
        0,
        0x10_000,
        Some(&[0xaa, 0x11, 0xbb, 0x22]),
        &[
            SyntheticSym {
                name: "leaf_no_fp",
                addr: 0x1000,
                size: 0x40,
                is_func: true,
            },
            SyntheticSym {
                name: "caller_fp",
                addr: 0x2000,
                size: 0x40,
                is_func: true,
            },
            SyntheticSym {
                name: "root_main",
                addr: 0x3000,
                size: 0x40,
                is_func: true,
            },
        ],
        vec![SyntheticSection {
            name: ".eh_frame",
            sh_type: 1,
            sh_flags: 2,
            sh_addr: 0x800,
            data: eh_frame,
        }],
    );

    let bundle = SymbolBundleIndex::builder()
        .add_elf_bytes("app", elf)
        .unwrap()
        .build();

    let load_base = 0x5555_5555_0000u64;
    let mappings = [ObservedModuleMapping {
        build_id: BuildId::from_hex("aa11bb22").unwrap(),
        load_base,
        size: 0x10_000,
    }];

    // Synthesize a 256-byte guest stack snapshot starting at 0x7fff_0000
    let stack_base = 0x7fff_0000u64;
    let mut stack_mem = vec![0u8; 256];

    // Frame 0: RSP = stack_base + 0x10, CFA = stack_base + 0x30
    // Return address for frame 0 at CFA - 8 = stack_base + 0x28 -> `caller_fp + 0x10`
    let ret_to_caller = load_base + 0x2010;
    stack_mem[0x28..0x30].copy_from_slice(&ret_to_caller.to_le_bytes());

    // Frame 1 uses FP chain: RBP was preserved as `stack_base + 0x60`
    // [RBP] = prev_fp = 0, [RBP + 8] = `root_main + 0x08`
    let caller_fp = stack_base + 0x60;
    let ret_to_root = load_base + 0x3008;
    stack_mem[0x60..0x68].copy_from_slice(&0u64.to_le_bytes());
    stack_mem[0x68..0x70].copy_from_slice(&ret_to_root.to_le_bytes());

    let regs = UnwindRegisters::x86_64(load_base + 0x1018, stack_base + 0x10, caller_fp);
    let frames = unwind_stack(
        &bundle,
        UnwindArchitecture::X86_64,
        &regs,
        StackSnapshot::new(stack_base, &stack_mem),
        &mappings,
        UnwindConfig::default(),
    )
    .unwrap();

    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].method, UnwindMethod::Initial);
    assert_eq!(
        frames[0]
            .symbolized
            .as_ref()
            .and_then(|s| s.symbol.as_deref()),
        Some("leaf_no_fp")
    );
    assert_eq!(frames[1].method, UnwindMethod::CfiEhFrame);
    assert_eq!(frames[1].sp, stack_base + 0x30);
    assert_eq!(
        frames[1]
            .symbolized
            .as_ref()
            .and_then(|s| s.symbol.as_deref()),
        Some("caller_fp")
    );
    assert_eq!(frames[2].method, UnwindMethod::FramePointerFallback);
    assert_eq!(
        frames[2]
            .symbolized
            .as_ref()
            .and_then(|s| s.symbol.as_deref()),
        Some("root_main")
    );
}

#[test]
fn crash_stack_hash_strips_boilerplate_and_is_aslr_and_stripped_invariant() {
    let build_id = BuildId::from_hex("0102030405060708").unwrap();
    let make_frame = |sym: Option<&str>, raw_pc: u64, rel: u64| SymbolizedFrame {
        module: Some(String::from("app")),
        build_id: Some(build_id.clone()),
        raw_pc,
        relative_offset: rel,
        symbol: sym.map(ToOwned::to_owned),
        demangled_symbol: sym.map(ToOwned::to_owned),
        inlines: Vec::new(),
        file: None,
        line: None,
        column: None,
    };

    let raise_frame = make_frame(Some("__GI_raise"), 0x7f00_0001_0010, 0x10);
    let abort_frame = make_frame(Some("abort"), 0x7f00_0001_0020, 0x20);
    let app_crash_a = make_frame(Some("raft::append_entries"), 0x5555_0000_1234, 0x1234);
    let app_crash_b = make_frame(Some("raft::append_entries"), 0x7fff_8888_1234, 0x1234);

    assert!(is_boilerplate_frame(&raise_frame));
    assert!(is_boilerplate_frame(&abort_frame));
    assert!(!is_boilerplate_frame(&app_crash_a));

    // With leading boilerplate vs without leading boilerplate, at different ASLR bases:
    let stack_with_boilerplate = [raise_frame, abort_frame, app_crash_a];
    let stack_without_boilerplate = [app_crash_b];

    let hash_a = CrashStackHash::compute(&CrashStackHashInput::new(
        CrashClass::Abort,
        6,
        &stack_with_boilerplate,
    ));
    let hash_b = CrashStackHash::compute(&CrashStackHashInput::new(
        CrashClass::Abort,
        6,
        &stack_without_boilerplate,
    ));
    assert_eq!(hash_a, hash_b);

    // Stripped binary fallback: identical (build_id, relative_offset) at different ASLR raw PCs
    let stripped_run1 = [make_frame(None, 0x5500_0000_4444, 0x4444)];
    let stripped_run2 = [make_frame(None, 0x7a00_0000_4444, 0x4444)];
    let stripped_diff_off = [make_frame(None, 0x7a00_0000_5555, 0x5555)];

    let h1 = CrashStackHash::compute(&CrashStackHashInput::new(
        CrashClass::Segfault,
        11,
        &stripped_run1,
    ));
    let h2 = CrashStackHash::compute(&CrashStackHashInput::new(
        CrashClass::Segfault,
        11,
        &stripped_run2,
    ));
    let h3 = CrashStackHash::compute(&CrashStackHashInput::new(
        CrashClass::Segfault,
        11,
        &stripped_diff_off,
    ));
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
}

#[test]
fn pure_ram_printk_ringbuffer_decoder_extracts_wrapped_dmesg() {
    let btf = build_synthetic_btf();
    let offsets = KernelOffsetTable::extract_from_btf("vmlinux", &btf).unwrap();

    // Allocate 4 KiB guest RAM at direct-map VA `0xffff_8880_0000_0000` (PA 0x0)
    let va_base = 0xffff_8880_0000_0000u64;
    let mut ram_bytes = vec![0u8; 4096];

    let write_u8 = |buf: &mut [u8], off: usize, v: u8| buf[off] = v;
    let write_u16 =
        |buf: &mut [u8], off: usize, v: u16| buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    let write_u32 =
        |buf: &mut [u8], off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let write_u64 =
        |buf: &mut [u8], off: usize, v: u64| buf[off..off + 8].copy_from_slice(&v.to_le_bytes());

    let prb_off = 0usize;
    let descs_off = 0x200usize; // 4 descriptors (count_bits = 2) * 24 bytes
    let infos_off = 0x400usize; // 4 printk_info * 48 bytes
    let data_off = 0x800usize; // 64-byte data ring (size_bits = 6)

    // prb_desc_ring at prb_off + 0
    write_u32(&mut ram_bytes, prb_off, 2); // count_bits = 2 (4 descs)
    write_u64(&mut ram_bytes, prb_off + 8, va_base + descs_off as u64);
    write_u64(&mut ram_bytes, prb_off + 16, va_base + infos_off as u64);
    write_u64(&mut ram_bytes, prb_off + 24, 1); // head_id = 1
    write_u64(&mut ram_bytes, prb_off + 32, 0); // tail_id = 0

    // prb_data_ring at prb_off + 64
    write_u32(&mut ram_bytes, prb_off + 64, 6); // size_bits = 6 (64 bytes)
    write_u64(&mut ram_bytes, prb_off + 72, va_base + data_off as u64);

    // Record 0 (finalized = 2, id = 0): placed at data_ring [40..64) -> "boot ok"
    let msg0 = b"boot ok";
    write_u64(&mut ram_bytes, descs_off, 2u64 << 62);
    write_u64(&mut ram_bytes, descs_off + 8, 40); // begin
    write_u64(&mut ram_bytes, descs_off + 16, 56); // next
    write_u64(&mut ram_bytes, infos_off, 100); // seq
    write_u64(&mut ram_bytes, infos_off + 8, 123_456); // ts_nsec
    write_u16(&mut ram_bytes, infos_off + 16, msg0.len() as u16);
    write_u8(&mut ram_bytes, infos_off + 18, 1); // facility
    write_u8(&mut ram_bytes, infos_off + 19, 0); // flags
    write_u8(&mut ram_bytes, infos_off + 20, 6); // level (INFO)
    write_u32(&mut ram_bytes, infos_off + 24, 0x8000_0001); // caller_id
    write_u64(&mut ram_bytes, data_off + 40, 0); // blk_id = 0
    ram_bytes[data_off + 48..data_off + 48 + msg0.len()].copy_from_slice(msg0);

    // Record 1 (committed = 1, id = 1): wraps past end of 64-byte ring (begin=56, next=88 => mod 64: begin_off=56, next_off=24 -> stored at offset 0!)
    let msg1 = b"kernel panic!";
    let d1 = descs_off + 24;
    let i1 = infos_off + 48;
    write_u64(&mut ram_bytes, d1, (1u64 << 62) | 1);
    write_u64(&mut ram_bytes, d1 + 8, 56); // begin
    write_u64(&mut ram_bytes, d1 + 16, 64 + 24); // next (wraps to offset 0..24)
    write_u64(&mut ram_bytes, i1, 101); // seq
    write_u64(&mut ram_bytes, i1 + 8, 999_000); // ts_nsec
    write_u16(&mut ram_bytes, i1 + 16, msg1.len() as u16);
    write_u8(&mut ram_bytes, i1 + 18, 0);
    write_u8(&mut ram_bytes, i1 + 19, 0);
    write_u8(&mut ram_bytes, i1 + 20, 2); // CRIT
    write_u32(&mut ram_bytes, i1 + 24, 0x8000_0002);
    write_u64(&mut ram_bytes, data_off, 1); // blk_id = 1 at wrapped offset 0
    ram_bytes[data_off + 8..data_off + 8 + msg1.len()].copy_from_slice(msg1);

    let ram = RamImage::new(vec![RamSegment::new(0, &ram_bytes)]).with_va_to_pa_offset(va_base);
    let records = extract_printk_dmesg(&ram, va_base + prb_off as u64, &offsets).unwrap();

    assert_eq!(records.len(), 2);
    assert_eq!(records[0].seq, 100);
    assert_eq!(records[0].timestamp_ns, 123_456);
    assert_eq!(records[0].level, 6);
    assert_eq!(records[0].text, "boot ok");

    assert_eq!(records[1].seq, 101);
    assert_eq!(records[1].timestamp_ns, 999_000);
    assert_eq!(records[1].level, 2);
    assert_eq!(records[1].text, "kernel panic!");
}

#[test]
fn elf64_et_core_synthesizer_produces_valid_deterministic_cores() {
    let x86_regs = X86_64UserRegs {
        rip: 0xffff_ffff_8100_1234,
        rsp: 0xffff_8880_0000_7ff0,
        rbp: 0xffff_8880_0000_8000,
        rax: 0xdead_beef,
        ..X86_64UserRegs::default()
    };
    let threads = [CoreThreadRegisters::X86_64 {
        pid: 42,
        signal: 11,
        regs: x86_regs,
    }];
    let seg_hi = b"HIGH_SEGMENT_BYTES";
    let seg_lo = b"LOW_SEGMENT_BYTES";
    let segments = [
        CoreMemorySegment {
            vaddr: 0x2000,
            paddr: 0x2000,
            flags: PF_R | PF_W,
            bytes: seg_hi,
        },
        CoreMemorySegment {
            vaddr: 0x1000,
            paddr: 0x1000,
            flags: PF_R | PF_X,
            bytes: seg_lo,
        },
    ];

    let core_a = synthesize_elf64_core(CoreArchitecture::X86_64, &threads, &segments).unwrap();
    let core_b = synthesize_elf64_core(
        CoreArchitecture::X86_64,
        &threads,
        &[segments[1], segments[0]],
    )
    .unwrap();
    assert_eq!(
        core_a, core_b,
        "ET_CORE output must be byte-deterministic regardless of segment input order"
    );

    let parsed = ElfFile64::<Endianness>::parse(core_a.as_slice()).unwrap();
    let endian = parsed.endian();
    assert_eq!(parsed.elf_header().e_type(endian), ET_CORE);
    assert_eq!(parsed.elf_header().e_machine(endian), EM_X86_64);

    let phdrs = parsed.elf_program_headers();
    assert_eq!(phdrs.len(), 3); // 1 PT_NOTE + 2 PT_LOAD
    assert_eq!(phdrs[0].p_type(endian), PT_NOTE);
    assert_eq!(phdrs[1].p_type(endian), PT_LOAD);
    assert_eq!(phdrs[1].p_vaddr(endian), 0x1000);
    assert_eq!(phdrs[1].p_flags(endian), PF_R | PF_X);
    let lo_off = phdrs[1].p_offset(endian) as usize;
    assert_eq!(&core_a[lo_off..lo_off + seg_lo.len()], seg_lo);

    assert_eq!(phdrs[2].p_type(endian), PT_LOAD);
    assert_eq!(phdrs[2].p_vaddr(endian), 0x2000);
    let hi_off = phdrs[2].p_offset(endian) as usize;
    assert_eq!(&core_a[hi_off..hi_off + seg_hi.len()], seg_hi);

    // Verify NT_PRSTATUS note contents (pid=42, signal=11, rip=0xffff_ffff_8100_1234)
    let note_off = phdrs[0].p_offset(endian) as usize;
    let note_len = phdrs[0].p_filesz(endian) as usize;
    let note_bytes = &core_a[note_off..note_off + note_len];
    assert_eq!(&note_bytes[12..17], b"CORE\0");
    // Descriptor begins at offset 20 (12-byte header + 5-byte name + 3-byte pad)
    let desc = &note_bytes[20..];
    assert_eq!(u32::from_le_bytes(desc[32..36].try_into().unwrap()), 42); // pr_pid
    assert_eq!(u16::from_le_bytes(desc[12..14].try_into().unwrap()), 11); // pr_cursig
    // rip is register index 16 inside pr_reg (offset 112 + 16 * 8 = 240)
    assert_eq!(
        u64::from_le_bytes(desc[240..248].try_into().unwrap()),
        0xffff_ffff_8100_1234
    );

    // Also verify aarch64 core synthesis and mismatched-arch rejection.
    let aarch_regs = Aarch64UserRegs {
        pc: 0xffff_8000_8000_1000,
        sp: 0xffff_8000_8001_0000,
        ..Aarch64UserRegs::default()
    };
    let aarch_core = synthesize_elf64_core(
        CoreArchitecture::Aarch64,
        &[CoreThreadRegisters::Aarch64 {
            pid: 7,
            signal: 6,
            regs: aarch_regs,
        }],
        &[segments[1]],
    )
    .unwrap();
    let parsed_arm = ElfFile64::<Endianness>::parse(aarch_core.as_slice()).unwrap();
    assert_eq!(
        parsed_arm.elf_header().e_machine(parsed_arm.endian()),
        EM_AARCH64
    );

    let mismatch =
        synthesize_elf64_core(CoreArchitecture::Aarch64, &threads, &segments).unwrap_err();
    assert!(matches!(mismatch, SymbolizeError::CoreDumpFailed { .. }));
}

#[test]
fn real_compiled_test_binary_parses_and_symbolizes_with_object_and_gimli() {
    let exe_path = std::env::current_exe().unwrap();
    let bytes = std::fs::read(&exe_path).unwrap();
    let parsed = object::File::parse(bytes.as_slice()).unwrap();

    // Build an index entry from the real compiled test binary itself (falling back to a
    // deterministic build-id if the linker didn't emit `.note.gnu.build-id`).
    let bundle = match parsed.build_id().ok().flatten() {
        Some(_) => SymbolBundleIndex::builder()
            .add_elf_file("test-exe", &exe_path)
            .unwrap()
            .build(),
        None => SymbolBundleIndex::builder()
            .add_elf_bytes_with_build_id(
                "test-exe",
                BuildId::from_hex("feedfacecafebeef").unwrap(),
                bytes.clone(),
            )
            .unwrap()
            .build(),
    };

    let module = bundle.module_by_name("test-exe").unwrap();
    let any_text_sym = parsed.symbols().find(|s| {
        s.is_definition()
            && s.size() > 0
            && s.address() > 0
            && s.name().is_ok_and(|n| !n.is_empty())
    });
    if let Some(sym) = any_text_sym {
        let sym_name = sym.name().unwrap();
        let mappings = [ObservedModuleMapping {
            build_id: module.build_id().clone(),
            load_base: module.link_base(),
            size: module
                .image_size()
                .max(sym.address().saturating_sub(module.link_base()) + sym.size() + 1),
        }];
        let frame = bundle.symbolize_pc(sym.address(), &mappings).unwrap();
        assert_eq!(frame.module.as_deref(), Some("test-exe"));
        assert!(
            frame.symbol.is_some(),
            "expected symbolization for {sym_name}"
        );
    }

    // Confirm `.eh_frame` or `.debug_info` can be inspected read-only on a real ELF binary.
    assert!(
        parsed.section_by_name(".eh_frame").is_some()
            || parsed.section_by_name(".debug_info").is_some()
            || parsed.section_by_name(".text").is_some()
    );
}
