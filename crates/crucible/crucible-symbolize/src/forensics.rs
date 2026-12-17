//! Pure-RAM read-only forensic extractors (Linux `printk_ringbuffer` `dmesg` & ELF64 `ET_CORE`).
//!
//! Both extractors operate strictly on host-captured guest RAM byte slices and
//! architectural register snapshots with zero additional guest execution:
//!
//! - [`extract_printk_dmesg`] decodes Linux's lockless `printk_ringbuffer` (`prb`)
//!   directly from captured RAM using a DWARF/BTF-extracted [`KernelOffsetTable`].
//! - [`synthesize_elf64_core`] builds a deterministic, valid ELF64 `ET_CORE` (`core` /
//!   `vmcore`) with `PT_NOTE` (`NT_PRSTATUS`) register notes and `PT_LOAD` RAM segments.

use serde::{Deserialize, Serialize};

use crate::error::SymbolizeError;
use crate::offsets::KernelOffsetTable;

/// ELF segment read permission flag (`PF_R`).
pub const PF_R: u32 = 0x4;
/// ELF segment write permission flag (`PF_W`).
pub const PF_W: u32 = 0x2;
/// ELF segment execute permission flag (`PF_X`).
pub const PF_X: u32 = 0x1;

const EI_MAG0: u8 = 0x7f;
const EI_MAG1: u8 = b'E';
const EI_MAG2: u8 = b'L';
const EI_MAG3: u8 = b'F';
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_CORE: u16 = 4;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const NT_PRSTATUS: u32 = 1;
const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;

/// Linux `printk_ringbuffer` descriptor states encoded in the top 2 bits of `state_var`.
const DESC_COMMITTED: u64 = 1;
const DESC_FINALIZED: u64 = 2;

/// Maximum `count_bits` admitted when decoding `prb_desc_ring` (bounds work to 1M descriptors).
const MAX_PRB_COUNT_BITS: u32 = 20;
/// Maximum `size_bits` admitted when decoding `prb_data_ring` (bounds work to 256 MiB).
const MAX_PRB_DATA_SIZE_BITS: u32 = 28;

/// One contiguous slice of captured guest memory.
#[derive(Clone, Copy, Debug)]
pub struct RamSegment<'a> {
    /// Guest address (virtual or physical, matching the lookup domain) of `bytes[0]`.
    pub base_addr: u64,
    /// Captured read-only RAM bytes.
    pub bytes: &'a [u8],
}

impl<'a> RamSegment<'a> {
    /// Creates a new read-only RAM segment.
    #[must_use]
    pub const fn new(base_addr: u64, bytes: &'a [u8]) -> Self {
        Self { base_addr, bytes }
    }
}

/// Read-only view over one or more captured guest RAM segments.
#[derive(Clone, Debug)]
pub struct RamImage<'a> {
    segments: Vec<RamSegment<'a>>,
    va_to_pa_offset: Option<u64>,
}

impl<'a> RamImage<'a> {
    /// Constructs a [`RamImage`] from captured memory segments.
    ///
    /// Segments are sorted deterministically by `base_addr`.
    #[must_use]
    pub fn new(mut segments: Vec<RamSegment<'a>>) -> Self {
        segments.sort_by_key(|seg| seg.base_addr);
        Self {
            segments,
            va_to_pa_offset: None,
        }
    }

    /// Configures a linear direct-map virtual-to-physical subtraction offset (`pa = va - offset`)
    /// for translating kernel direct-map pointers against physical RAM segments.
    #[must_use]
    pub const fn with_va_to_pa_offset(mut self, offset: u64) -> Self {
        self.va_to_pa_offset = Some(offset);
        self
    }

    /// Reads an exact byte slice of length `len` at guest address `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::RamBoundsExceeded`] if `[addr, addr + len)` is not fully
    /// contained within any captured segment.
    pub fn read_bytes(&self, addr: u64, len: usize) -> Result<&'a [u8], SymbolizeError> {
        let translated = match self.va_to_pa_offset {
            Some(offset) if addr >= offset => addr - offset,
            _ => addr,
        };
        for seg in &self.segments {
            if translated < seg.base_addr {
                continue;
            }
            let rel = translated - seg.base_addr;
            let Ok(start) = usize::try_from(rel) else {
                continue;
            };
            let Some(end) = start.checked_add(len) else {
                continue;
            };
            if let Some(slice) = seg.bytes.get(start..end) {
                return Ok(slice);
            }
        }
        Err(SymbolizeError::RamBoundsExceeded {
            address: addr,
            len,
            reason: String::from("address range is not covered by any captured RAM segment"),
        })
    }

    /// Reads a single byte at `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::RamBoundsExceeded`] when out of bounds.
    pub fn read_u8(&self, addr: u64) -> Result<u8, SymbolizeError> {
        Ok(self.read_bytes(addr, 1)?[0])
    }

    /// Reads a little-endian `u16` at `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::RamBoundsExceeded`] when out of bounds.
    pub fn read_u16_le(&self, addr: u64) -> Result<u16, SymbolizeError> {
        let bytes = self.read_bytes(addr, 2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// Reads a little-endian `u32` at `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::RamBoundsExceeded`] when out of bounds.
    pub fn read_u32_le(&self, addr: u64) -> Result<u32, SymbolizeError> {
        let bytes = self.read_bytes(addr, 4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Reads a little-endian `u64` at `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolizeError::RamBoundsExceeded`] when out of bounds.
    pub fn read_u64_le(&self, addr: u64) -> Result<u64, SymbolizeError> {
        let bytes = self.read_bytes(addr, 8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

/// One decoded Linux kernel `dmesg` log record extracted directly from `printk_ringbuffer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmesgRecord {
    /// Monotonic kernel printk sequence number.
    pub seq: u64,
    /// Monotonic kernel timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Syslog facility code.
    pub facility: u8,
    /// Syslog severity level (0 = EMERG .. 7 = DEBUG).
    pub level: u8,
    /// Kernel printk record flags.
    pub flags: u8,
    /// Kernel caller identifier (CPU or thread id encoded by printk).
    pub caller_id: u32,
    /// Decoded UTF-8 log message text.
    pub text: String,
}

/// Extracts Linux kernel `dmesg` records directly from a captured guest [`RamImage`]
/// starting at `prb_addr` (`struct printk_ringbuffer`) using `offsets`.
///
/// Performs strictly read-only inspection of captured RAM with zero guest execution.
///
/// # Errors
///
/// Returns [`SymbolizeError::RamBoundsExceeded`] if any ring structure falls outside the
/// captured RAM image, or [`SymbolizeError::InvalidPrintkRingBuffer`] if ring metadata
/// (such as `count_bits`, `size_bits`, or struct sizes) is invalid.
pub fn extract_printk_dmesg(
    ram: &RamImage<'_>,
    prb_addr: u64,
    offsets: &KernelOffsetTable,
) -> Result<Vec<DmesgRecord>, SymbolizeError> {
    if offsets.prb_desc_size == 0 || offsets.printk_info_size == 0 {
        return Err(SymbolizeError::InvalidPrintkRingBuffer {
            reason: String::from("prb_desc_size and printk_info_size must be non-zero"),
        });
    }

    let desc_ring_addr = checked_add(prb_addr, u64::from(offsets.printk_ringbuffer_desc_ring))?;
    let text_ring_addr = checked_add(
        prb_addr,
        u64::from(offsets.printk_ringbuffer_text_data_ring),
    )?;

    let count_bits = ram.read_u32_le(checked_add(
        desc_ring_addr,
        u64::from(offsets.prb_desc_ring_count_bits),
    )?)?;
    if count_bits == 0 || count_bits > MAX_PRB_COUNT_BITS {
        return Err(SymbolizeError::InvalidPrintkRingBuffer {
            reason: format!(
                "prb_desc_ring.count_bits={count_bits} out of valid range 1..={MAX_PRB_COUNT_BITS}"
            ),
        });
    }

    let descs_ptr = ram.read_u64_le(checked_add(
        desc_ring_addr,
        u64::from(offsets.prb_desc_ring_descs),
    )?)?;
    let infos_ptr = ram.read_u64_le(checked_add(
        desc_ring_addr,
        u64::from(offsets.prb_desc_ring_infos),
    )?)?;
    let head_id = ram.read_u64_le(checked_add(
        desc_ring_addr,
        u64::from(offsets.prb_desc_ring_head_id),
    )?)?;
    let tail_id = ram.read_u64_le(checked_add(
        desc_ring_addr,
        u64::from(offsets.prb_desc_ring_tail_id),
    )?)?;

    let data_size_bits = ram.read_u32_le(checked_add(
        text_ring_addr,
        u64::from(offsets.prb_data_ring_size_bits),
    )?)?;
    if data_size_bits == 0 || data_size_bits > MAX_PRB_DATA_SIZE_BITS {
        return Err(SymbolizeError::InvalidPrintkRingBuffer {
            reason: format!(
                "prb_data_ring.size_bits={data_size_bits} out of valid range 1..={MAX_PRB_DATA_SIZE_BITS}"
            ),
        });
    }
    let data_ptr = ram.read_u64_le(checked_add(
        text_ring_addr,
        u64::from(offsets.prb_data_ring_data),
    )?)?;

    let desc_count = 1u64 << count_bits;
    let desc_mask = desc_count - 1;
    let data_size = 1u64 << data_size_bits;
    let data_mask = data_size - 1;

    // Linux encodes the 2-bit descriptor state in bits 63..62 of 64-bit `state_var`,
    // with the remaining 62 bits holding the descriptor id.
    let id_mask = (1u64 << 62) - 1;

    let mut records = Vec::new();
    let mut id = tail_id & id_mask;
    let target_head = head_id & id_mask;

    for _ in 0..desc_count {
        let slot = id & desc_mask;
        let desc_addr = checked_add(
            descs_ptr,
            slot.saturating_mul(u64::from(offsets.prb_desc_size)),
        )?;
        let state_var = ram.read_u64_le(checked_add(
            desc_addr,
            u64::from(offsets.prb_desc_state_var),
        )?)?;

        let state = state_var >> 62;
        let stored_id = state_var & id_mask;

        if stored_id == id && (state == DESC_COMMITTED || state == DESC_FINALIZED) {
            let info_addr = checked_add(
                infos_ptr,
                slot.saturating_mul(u64::from(offsets.printk_info_size)),
            )?;
            let seq =
                ram.read_u64_le(checked_add(info_addr, u64::from(offsets.printk_info_seq))?)?;
            let timestamp_ns = ram.read_u64_le(checked_add(
                info_addr,
                u64::from(offsets.printk_info_ts_nsec),
            )?)?;
            let text_len = usize::from(ram.read_u16_le(checked_add(
                info_addr,
                u64::from(offsets.printk_info_text_len),
            )?)?);
            let facility = ram.read_u8(checked_add(
                info_addr,
                u64::from(offsets.printk_info_facility),
            )?)?;
            let flags = ram.read_u8(checked_add(
                info_addr,
                u64::from(offsets.printk_info_flags),
            )?)?;
            let level = ram.read_u8(checked_add(
                info_addr,
                u64::from(offsets.printk_info_level),
            )?)?;
            let caller_id = ram.read_u32_le(checked_add(
                info_addr,
                u64::from(offsets.printk_info_caller_id),
            )?)?;

            let lpos_addr = checked_add(desc_addr, u64::from(offsets.prb_desc_text_blk_lpos))?;
            let begin = ram.read_u64_le(checked_add(
                lpos_addr,
                u64::from(offsets.prb_data_blk_lpos_begin),
            )?)?;
            let next = ram.read_u64_le(checked_add(
                lpos_addr,
                u64::from(offsets.prb_data_blk_lpos_next),
            )?)?;

            let text = read_prb_data_block(
                ram, data_ptr, data_mask, data_size, begin, next, id, text_len,
            )?;

            records.push(DmesgRecord {
                seq,
                timestamp_ns,
                facility,
                level,
                flags,
                caller_id,
                text,
            });
        }

        if id == target_head {
            break;
        }
        id = (id.wrapping_add(1)) & id_mask;
    }

    Ok(records)
}

#[allow(clippy::too_many_arguments)]
fn read_prb_data_block(
    ram: &RamImage<'_>,
    data_ptr: u64,
    data_mask: u64,
    data_size: u64,
    begin: u64,
    next: u64,
    expected_id: u64,
    text_len: usize,
) -> Result<String, SymbolizeError> {
    // Data-less records use `begin == next` (for example empty lines or dropped payloads).
    if begin == next || text_len == 0 {
        return Ok(String::new());
    }

    let begin_off = begin & data_mask;
    let next_off = next & data_mask;

    // When a block wraps around the end of the ring buffer, Linux places a padding tail
    // and stores the actual `prb_data_block` starting at offset 0 of the data ring.
    let blk_off = if begin_off >= next_off && next_off != 0 {
        0u64
    } else {
        begin_off
    };

    let blk_end = if next_off == 0 { data_size } else { next_off };
    let header_end = blk_off.saturating_add(8);
    if header_end > blk_end || header_end > data_size {
        return Err(SymbolizeError::InvalidPrintkRingBuffer {
            reason: format!(
                "corrupt prb data block offsets begin=0x{begin:x} next=0x{next:x} data_size=0x{data_size:x}"
            ),
        });
    }

    let blk_addr = checked_add(data_ptr, blk_off)?;
    let stored_blk_id = ram.read_u64_le(blk_addr)?;
    if stored_blk_id != expected_id {
        return Err(SymbolizeError::InvalidPrintkRingBuffer {
            reason: format!(
                "prb data block id mismatch: expected {expected_id}, found {stored_blk_id}"
            ),
        });
    }

    let avail = usize::try_from(blk_end - header_end).unwrap_or(0);
    let read_len = text_len.min(avail);
    let text_addr = checked_add(blk_addr, 8)?;
    let text_bytes = ram.read_bytes(text_addr, read_len)?;
    Ok(String::from_utf8_lossy(text_bytes).into_owned())
}

/// Target architecture for synthesized ELF64 `ET_CORE` dumps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CoreArchitecture {
    /// 64-bit x86 (`EM_X86_64`).
    X86_64,
    /// 64-bit Arm (`EM_AARCH64`).
    Aarch64,
}

impl CoreArchitecture {
    const fn e_machine(self) -> u16 {
        match self {
            Self::X86_64 => EM_X86_64,
            Self::Aarch64 => EM_AARCH64,
        }
    }
}

/// Standard Linux x86_64 `struct user_regs_struct` register set (27 x `u64` = 216 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct X86_64UserRegs {
    /// `r15`
    pub r15: u64,
    /// `r14`
    pub r14: u64,
    /// `r13`
    pub r13: u64,
    /// `r12`
    pub r12: u64,
    /// `rbp`
    pub rbp: u64,
    /// `rbx`
    pub rbx: u64,
    /// `r11`
    pub r11: u64,
    /// `r10`
    pub r10: u64,
    /// `r9`
    pub r9: u64,
    /// `r8`
    pub r8: u64,
    /// `rax`
    pub rax: u64,
    /// `rcx`
    pub rcx: u64,
    /// `rdx`
    pub rdx: u64,
    /// `rsi`
    pub rsi: u64,
    /// `rdi`
    pub rdi: u64,
    /// `orig_rax`
    pub orig_rax: u64,
    /// `rip`
    pub rip: u64,
    /// `cs`
    pub cs: u64,
    /// `eflags`
    pub eflags: u64,
    /// `rsp`
    pub rsp: u64,
    /// `ss`
    pub ss: u64,
    /// `fs_base`
    pub fs_base: u64,
    /// `gs_base`
    pub gs_base: u64,
    /// `ds`
    pub ds: u64,
    /// `es`
    pub es: u64,
    /// `fs`
    pub fs: u64,
    /// `gs`
    pub gs: u64,
}

impl X86_64UserRegs {
    fn encode_le(&self, out: &mut Vec<u8>) {
        for reg in [
            self.r15,
            self.r14,
            self.r13,
            self.r12,
            self.rbp,
            self.rbx,
            self.r11,
            self.r10,
            self.r9,
            self.r8,
            self.rax,
            self.rcx,
            self.rdx,
            self.rsi,
            self.rdi,
            self.orig_rax,
            self.rip,
            self.cs,
            self.eflags,
            self.rsp,
            self.ss,
            self.fs_base,
            self.gs_base,
            self.ds,
            self.es,
            self.fs,
            self.gs,
        ] {
            out.extend_from_slice(&reg.to_le_bytes());
        }
    }
}

/// Standard Linux aarch64 `struct user_pt_regs` register set (34 x `u64` = 272 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aarch64UserRegs {
    /// General-purpose registers `x0..=x30`.
    pub regs: [u64; 31],
    /// Stack pointer `sp`.
    pub sp: u64,
    /// Program counter `pc`.
    pub pc: u64,
    /// Processor state `pstate`.
    pub pstate: u64,
}

impl Aarch64UserRegs {
    fn encode_le(&self, out: &mut Vec<u8>) {
        for reg in self.regs {
            out.extend_from_slice(&reg.to_le_bytes());
        }
        out.extend_from_slice(&self.sp.to_le_bytes());
        out.extend_from_slice(&self.pc.to_le_bytes());
        out.extend_from_slice(&self.pstate.to_le_bytes());
    }
}

/// Per-vCPU or per-thread register note written as an ELF `NT_PRSTATUS` note.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoreThreadRegisters {
    /// x86_64 thread state.
    X86_64 {
        /// Thread or vCPU identifier written to `pr_pid`.
        pid: u32,
        /// Fatal signal number written to `pr_info.si_signo` and `pr_cursig`.
        signal: u16,
        /// Architectural general-purpose registers.
        regs: X86_64UserRegs,
    },
    /// aarch64 thread state.
    Aarch64 {
        /// Thread or vCPU identifier written to `pr_pid`.
        pid: u32,
        /// Fatal signal number written to `pr_info.si_signo` and `pr_cursig`.
        signal: u16,
        /// Architectural general-purpose registers.
        regs: Aarch64UserRegs,
    },
}

/// One memory region serialized as a `PT_LOAD` segment in an ELF64 `ET_CORE` file.
#[derive(Clone, Copy, Debug)]
pub struct CoreMemorySegment<'a> {
    /// Guest virtual address (`p_vaddr`).
    pub vaddr: u64,
    /// Guest physical address (`p_paddr`).
    pub paddr: u64,
    /// ELF segment flags (`PF_R | PF_W | PF_X`).
    pub flags: u32,
    /// Raw segment bytes.
    pub bytes: &'a [u8],
}

/// Synthesizes a minimal, deterministic, valid ELF64 `ET_CORE` (`core` / `vmcore`) binary
/// from saved guest RAM segments and architectural register snapshots (`NT_PRSTATUS`).
///
/// Output bytes are strictly deterministic: `PT_LOAD` segments are sorted by `(vaddr, paddr)`
/// and all padding bytes are zeroed.
///
/// # Errors
///
/// Returns [`SymbolizeError::CoreDumpFailed`] if any thread's architecture disagrees with
/// `arch`, if program header count exceeds `u16::MAX`, or if segment offsets overflow.
pub fn synthesize_elf64_core(
    arch: CoreArchitecture,
    threads: &[CoreThreadRegisters],
    segments: &[CoreMemorySegment<'_>],
) -> Result<Vec<u8>, SymbolizeError> {
    for thread in threads {
        let matches = matches!(
            (arch, thread),
            (CoreArchitecture::X86_64, CoreThreadRegisters::X86_64 { .. })
                | (
                    CoreArchitecture::Aarch64,
                    CoreThreadRegisters::Aarch64 { .. }
                )
        );
        if !matches {
            return Err(SymbolizeError::CoreDumpFailed {
                reason: String::from(
                    "thread register architecture does not match core architecture",
                ),
            });
        }
    }

    let mut sorted_segments: Vec<CoreMemorySegment<'_>> = segments.to_vec();
    sorted_segments.sort_by_key(|seg| (seg.vaddr, seg.paddr));

    let note_payload = encode_prstatus_notes(threads);
    let has_notes = !note_payload.is_empty();
    let phnum_usize = usize::from(has_notes)
        .checked_add(sorted_segments.len())
        .ok_or_else(|| SymbolizeError::CoreDumpFailed {
            reason: String::from("program header count overflow"),
        })?;
    let phnum = u16::try_from(phnum_usize).map_err(|_| SymbolizeError::CoreDumpFailed {
        reason: format!("program header count {phnum_usize} exceeds ELF64 u16::MAX"),
    })?;

    let phdr_table_size =
        phnum_usize
            .checked_mul(ELF64_PHDR_SIZE)
            .ok_or_else(|| SymbolizeError::CoreDumpFailed {
                reason: String::from("program header table size overflow"),
            })?;
    let note_offset = ELF64_EHDR_SIZE
        .checked_add(phdr_table_size)
        .ok_or_else(|| SymbolizeError::CoreDumpFailed {
            reason: String::from("note offset overflow"),
        })?;

    let mut cursor = align_up(
        note_offset.checked_add(note_payload.len()).ok_or_else(|| {
            SymbolizeError::CoreDumpFailed {
                reason: String::from("note segment end overflow"),
            }
        })?,
        8,
    )?;

    let mut segment_offsets = Vec::with_capacity(sorted_segments.len());
    for seg in &sorted_segments {
        segment_offsets.push(cursor);
        let seg_end =
            cursor
                .checked_add(seg.bytes.len())
                .ok_or_else(|| SymbolizeError::CoreDumpFailed {
                    reason: String::from("core file size overflow"),
                })?;
        cursor = align_up(seg_end, 8)?;
    }

    let mut out = Vec::with_capacity(cursor);

    // ELF64 Header (64 bytes).
    out.extend_from_slice(&[
        EI_MAG0,
        EI_MAG1,
        EI_MAG2,
        EI_MAG3,
        ELFCLASS64,
        ELFDATA2LSB,
        EV_CURRENT,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    out.extend_from_slice(&ET_CORE.to_le_bytes());
    out.extend_from_slice(&arch.e_machine().to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // e_version
    out.extend_from_slice(&0u64.to_le_bytes()); // e_entry
    out.extend_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes()); // e_phoff
    out.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    out.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    out.extend_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes()); // e_ehsize
    out.extend_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes()); // e_phentsize
    out.extend_from_slice(&phnum.to_le_bytes()); // e_phnum
    out.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
    out.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    out.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx

    // PT_NOTE header (if any thread register notes are supplied).
    if has_notes {
        write_phdr64(
            &mut out,
            PT_NOTE,
            0,
            note_offset as u64,
            0,
            0,
            note_payload.len() as u64,
            0,
            4,
        );
    }

    // PT_LOAD headers.
    for (seg, &file_off) in sorted_segments.iter().zip(segment_offsets.iter()) {
        write_phdr64(
            &mut out,
            PT_LOAD,
            seg.flags,
            file_off as u64,
            seg.vaddr,
            seg.paddr,
            seg.bytes.len() as u64,
            seg.bytes.len() as u64,
            8,
        );
    }

    // PT_NOTE payload.
    if has_notes {
        out.extend_from_slice(&note_payload);
    }

    // PT_LOAD payloads.
    for (seg, &file_off) in sorted_segments.iter().zip(segment_offsets.iter()) {
        if out.len() < file_off {
            out.resize(file_off, 0);
        }
        out.extend_from_slice(seg.bytes);
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn write_phdr64(
    out: &mut Vec<u8>,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    out.extend_from_slice(&p_type.to_le_bytes());
    out.extend_from_slice(&p_flags.to_le_bytes());
    out.extend_from_slice(&p_offset.to_le_bytes());
    out.extend_from_slice(&p_vaddr.to_le_bytes());
    out.extend_from_slice(&p_paddr.to_le_bytes());
    out.extend_from_slice(&p_filesz.to_le_bytes());
    out.extend_from_slice(&p_memsz.to_le_bytes());
    out.extend_from_slice(&p_align.to_le_bytes());
}

fn encode_prstatus_notes(threads: &[CoreThreadRegisters]) -> Vec<u8> {
    let mut notes = Vec::new();
    for thread in threads {
        let mut desc = Vec::new();
        match thread {
            CoreThreadRegisters::X86_64 { pid, signal, regs } => {
                // Linux x86_64 `struct elf_prstatus` layout (336 bytes total):
                //   offset   0..12: pr_info (si_signo, si_code, si_errno)
                //   offset  12..14: pr_cursig
                //   offset  14..16: padding
                //   offset  16..32: pr_sigpend, pr_sighold
                //   offset  32..36: pr_pid
                //   offset  36..112: ppid/pgrp/sid + utime/stime/cutime/cstime
                //   offset 112..328: pr_reg (struct user_regs_struct, 216 bytes)
                //   offset 328..336: pr_fpvalid + padding
                write_prstatus_prefix(&mut desc, *pid, *signal);
                regs.encode_le(&mut desc);
                desc.resize(336, 0);
            }
            CoreThreadRegisters::Aarch64 { pid, signal, regs } => {
                // Linux aarch64 `struct elf_prstatus` layout (392 bytes total):
                //   offset   0..112: common prefix (same LP64 field offsets)
                //   offset 112..384: pr_reg (struct user_pt_regs, 272 bytes)
                //   offset 384..392: pr_fpvalid + padding
                write_prstatus_prefix(&mut desc, *pid, *signal);
                regs.encode_le(&mut desc);
                desc.resize(392, 0);
            }
        }
        write_elf64_note(&mut notes, b"CORE\0", NT_PRSTATUS, &desc);
    }
    notes
}

fn write_prstatus_prefix(desc: &mut Vec<u8>, pid: u32, signal: u16) {
    desc.extend_from_slice(&i32::from(signal).to_le_bytes()); // pr_info.si_signo
    desc.extend_from_slice(&0i32.to_le_bytes()); // pr_info.si_code
    desc.extend_from_slice(&0i32.to_le_bytes()); // pr_info.si_errno
    desc.extend_from_slice(&signal.to_le_bytes()); // pr_cursig
    desc.extend_from_slice(&0u16.to_le_bytes()); // padding
    desc.extend_from_slice(&0u64.to_le_bytes()); // pr_sigpend
    desc.extend_from_slice(&0u64.to_le_bytes()); // pr_sighold
    desc.extend_from_slice(&pid.to_le_bytes()); // pr_pid
    desc.resize(112, 0); // ppid/pgrp/sid + 4 x timeval (64 bytes)
}

fn write_elf64_note(out: &mut Vec<u8>, name: &[u8], note_type: u32, desc: &[u8]) {
    let namesz = u32::try_from(name.len()).unwrap_or(0);
    let descsz = u32::try_from(desc.len()).unwrap_or(0);
    out.extend_from_slice(&namesz.to_le_bytes());
    out.extend_from_slice(&descsz.to_le_bytes());
    out.extend_from_slice(&note_type.to_le_bytes());
    out.extend_from_slice(name);
    pad_to_4(out);
    out.extend_from_slice(desc);
    pad_to_4(out);
}

fn pad_to_4(buf: &mut Vec<u8>) {
    let rem = buf.len() % 4;
    if rem != 0 {
        buf.resize(buf.len() + (4 - rem), 0);
    }
}

fn align_up(value: usize, align: usize) -> Result<usize, SymbolizeError> {
    let mask = align - 1;
    value
        .checked_add(mask)
        .map(|v| v & !mask)
        .ok_or_else(|| SymbolizeError::CoreDumpFailed {
            reason: String::from("alignment overflow while building ELF64 core"),
        })
}

fn checked_add(base: u64, offset: u64) -> Result<u64, SymbolizeError> {
    base.checked_add(offset)
        .ok_or(SymbolizeError::AddressOverflow { base, offset })
}
