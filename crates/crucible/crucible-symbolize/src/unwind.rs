//! Offline `.eh_frame` and `.debug_frame` CFI stack unwinder with frame-pointer fallback.
//!
//! Unwinds bounded guest stack snapshots (for example, a 2 KiB stack slice captured at
//! a crash or assertion failure) completely offline on the host using `gimli::EhFrame`
//! and `gimli::DebugFrame`. This handles `-fomit-frame-pointer` production binaries
//! without injecting anything into the guest or perturbing execution.

use std::collections::BTreeMap;

use gimli::{
    BaseAddresses, CfaRule, DebugFrame, EhFrame, EndianSlice, Register, RegisterRule,
    UnwindContext, UnwindSection,
};
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::bundle::{SymbolBundleIndex, SymbolModule};
use crate::dwarf::{ObservedModuleMapping, SymbolizedFrame, to_gimli_endian};
use crate::error::SymbolizeError;

/// Target architecture register mapping for DWARF CFI unwinding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnwindArchitecture {
    /// 64-bit x86 (DWARF `RBP = 6`, `RSP = 7`, `RA = 16`).
    X86_64,
    /// 64-bit Arm (DWARF `X29 = 29`, `X30 = 30`, `SP = 31`).
    Aarch64,
}

impl UnwindArchitecture {
    const fn sp_reg(self) -> Register {
        match self {
            Self::X86_64 => Register(7),
            Self::Aarch64 => Register(31),
        }
    }

    const fn fp_reg(self) -> Register {
        match self {
            Self::X86_64 => Register(6),
            Self::Aarch64 => Register(29),
        }
    }

    const fn default_ra_reg(self) -> Register {
        match self {
            Self::X86_64 => Register(16),
            Self::Aarch64 => Register(30),
        }
    }

    const fn address_size(self) -> u8 {
        8
    }
}

/// Architectural registers captured at the point where unwinding begins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindRegisters {
    /// Current instruction pointer (`RIP` on x86_64, `PC` on aarch64).
    pub pc: u64,
    /// Current stack pointer (`RSP` on x86_64, `SP` on aarch64).
    pub sp: u64,
    /// Current frame pointer (`RBP` on x86_64, `X29` on aarch64).
    pub fp: u64,
    /// Link register (`X30` on aarch64; unused on x86_64).
    pub lr: Option<u64>,
    /// Optional additional DWARF registers keyed by DWARF register number.
    pub extra: BTreeMap<u16, u64>,
}

impl UnwindRegisters {
    /// Builds initial register state for x86_64 (`rip`, `rsp`, `rbp`).
    #[must_use]
    pub fn x86_64(rip: u64, rsp: u64, rbp: u64) -> Self {
        Self {
            pc: rip,
            sp: rsp,
            fp: rbp,
            lr: None,
            extra: BTreeMap::new(),
        }
    }

    /// Builds initial register state for aarch64 (`pc`, `sp`, `x29`, `x30`).
    #[must_use]
    pub fn aarch64(pc: u64, sp: u64, fp: u64, lr: u64) -> Self {
        Self {
            pc,
            sp,
            fp,
            lr: Some(lr),
            extra: BTreeMap::new(),
        }
    }

    fn read_dwarf_reg(&self, arch: UnwindArchitecture, reg: Register) -> Option<u64> {
        if reg == arch.sp_reg() {
            return Some(self.sp);
        }
        if reg == arch.fp_reg() {
            return Some(self.fp);
        }
        if arch == UnwindArchitecture::Aarch64 && reg == Register(30) {
            return self.lr;
        }
        self.extra.get(&reg.0).copied()
    }
}

/// Bounded read-only snapshot of guest stack memory.
#[derive(Clone, Copy, Debug)]
pub struct StackSnapshot<'a> {
    /// Guest virtual address corresponding to `bytes[0]`.
    pub base_addr: u64,
    /// Captured stack memory bytes.
    pub bytes: &'a [u8],
}

impl<'a> StackSnapshot<'a> {
    /// Creates a new bounded stack snapshot starting at `base_addr`.
    #[must_use]
    pub const fn new(base_addr: u64, bytes: &'a [u8]) -> Self {
        Self { base_addr, bytes }
    }

    /// Reads a little-endian `u64` from guest virtual address `addr`, returning `None` if
    /// `[addr, addr + 8)` lies outside the captured stack slice.
    #[must_use]
    pub fn read_u64_le(&self, addr: u64) -> Option<u64> {
        let rel = addr.checked_sub(self.base_addr)?;
        let start = usize::try_from(rel).ok()?;
        let end = start.checked_add(8)?;
        let slice = self.bytes.get(start..end)?;
        Some(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }
}

/// Method used to recover an unwound stack frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnwindMethod {
    /// Initial architectural PC/SP/FP captured directly at stop time.
    Initial,
    /// Unwound via DWARF `.eh_frame` Call Frame Information (CFI).
    CfiEhFrame,
    /// Unwound via DWARF `.debug_frame` Call Frame Information (CFI).
    CfiDebugFrame,
    /// Unwound via classic `[fp] -> prev_fp`, `[fp + 8] -> return_pc` fallback.
    FramePointerFallback,
}

/// One unwound stack frame with optional host-side symbolization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwoundFrame {
    /// Guest program counter for this frame.
    pub pc: u64,
    /// Guest stack pointer for this frame.
    pub sp: u64,
    /// Guest frame pointer for this frame.
    pub fp: u64,
    /// Mechanism used to recover this frame from its callee.
    pub method: UnwindMethod,
    /// Symbolized metadata for this frame when resolved against a [`SymbolBundleIndex`].
    pub symbolized: Option<SymbolizedFrame>,
}

/// Configuration bounding offline CFI/FP stack unwinding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UnwindConfig {
    /// Maximum number of frames (including frame 0) to unwind before stopping.
    pub max_frames: usize,
}

impl Default for UnwindConfig {
    fn default() -> Self {
        Self { max_frames: 64 }
    }
}

/// Unwinds a bounded guest stack snapshot using `.eh_frame` / `.debug_frame` CFI rules
/// from `bundle`, falling back to frame-pointer chains when CFI metadata is unavailable.
///
/// # Errors
///
/// Returns [`SymbolizeError`] if symbolization of an unwound PC fails due to corrupt
/// DWARF debug sections in the bundle. Out-of-bounds stack reads and missing FDEs stop
/// unwinding cleanly without failing.
pub fn unwind_stack(
    bundle: &SymbolBundleIndex,
    arch: UnwindArchitecture,
    initial_regs: &UnwindRegisters,
    stack: StackSnapshot<'_>,
    mappings: &[ObservedModuleMapping],
    config: UnwindConfig,
) -> Result<Vec<UnwoundFrame>, SymbolizeError> {
    if config.max_frames == 0 || initial_regs.pc == 0 {
        return Ok(Vec::new());
    }

    let mut frames = Vec::with_capacity(config.max_frames.min(32));
    let mut regs = initial_regs.clone();
    let mut method = UnwindMethod::Initial;

    for depth in 0..config.max_frames {
        let lookup_pc = if depth == 0 {
            regs.pc
        } else {
            regs.pc.saturating_sub(1)
        };
        let symbolized = Some(bundle.symbolize_pc(lookup_pc, mappings)?);

        frames.push(UnwoundFrame {
            pc: regs.pc,
            sp: regs.sp,
            fp: regs.fp,
            method,
            symbolized,
        });

        if depth + 1 >= config.max_frames {
            break;
        }

        let next = step_cfi(bundle, arch, &regs, lookup_pc, stack, mappings)
            .or_else(|| step_frame_pointer(&regs, stack));

        let Some((next_regs, next_method)) = next else {
            break;
        };
        if next_regs.pc == 0 || next_regs.sp < regs.sp {
            break;
        }
        if next_regs.sp == regs.sp && next_regs.pc == regs.pc && next_regs.fp == regs.fp {
            break;
        }

        regs = next_regs;
        method = next_method;
    }

    Ok(frames)
}

fn step_cfi(
    bundle: &SymbolBundleIndex,
    arch: UnwindArchitecture,
    regs: &UnwindRegisters,
    lookup_pc: u64,
    stack: StackSnapshot<'_>,
    mappings: &[ObservedModuleMapping],
) -> Option<(UnwindRegisters, UnwindMethod)> {
    let mapping = mappings.iter().find(|entry| entry.contains(lookup_pc))?;
    let module = bundle.module_by_build_id(&mapping.build_id)?;
    let static_pc = module
        .runtime_to_static_addr(lookup_pc, mapping.load_base)
        .ok()?;

    if let Some(next_regs) = step_eh_frame(module, arch, regs, static_pc, stack) {
        return Some((next_regs, UnwindMethod::CfiEhFrame));
    }
    if let Some(next_regs) = step_debug_frame(module, arch, regs, static_pc, stack) {
        return Some((next_regs, UnwindMethod::CfiDebugFrame));
    }
    None
}

fn step_eh_frame(
    module: &SymbolModule,
    arch: UnwindArchitecture,
    regs: &UnwindRegisters,
    static_pc: u64,
    stack: StackSnapshot<'_>,
) -> Option<UnwindRegisters> {
    let parsed = object::File::parse(module.elf_bytes()).ok()?;
    let eh_section = parsed.section_by_name(".eh_frame")?;
    let eh_data = eh_section.uncompressed_data().ok()?;

    let mut bases = BaseAddresses::default().set_eh_frame(eh_section.address());
    if let Some(text) = parsed.section_by_name(".text") {
        bases = bases.set_text(text.address());
    }
    if let Some(got) = parsed.section_by_name(".got") {
        bases = bases.set_got(got.address());
    }

    let endian = to_gimli_endian(module.endianness());
    let eh_frame = EhFrame::new(&eh_data, endian);
    let mut ctx = UnwindContext::new();
    let fde = eh_frame
        .fde_for_address(&bases, static_pc, EhFrame::cie_from_offset)
        .ok()?;
    let row = fde
        .unwind_info_for_address(&eh_frame, &bases, &mut ctx, static_pc)
        .ok()?;
    let ra_reg = fde.cie().return_address_register();

    apply_cfi_row(arch, regs, row, ra_reg, stack)
}

fn step_debug_frame(
    module: &SymbolModule,
    arch: UnwindArchitecture,
    regs: &UnwindRegisters,
    static_pc: u64,
    stack: StackSnapshot<'_>,
) -> Option<UnwindRegisters> {
    let parsed = object::File::parse(module.debug_elf_bytes()).ok()?;
    let df_section = parsed.section_by_name(".debug_frame")?;
    let df_data = df_section.uncompressed_data().ok()?;

    let mut bases = BaseAddresses::default();
    if let Some(text) = parsed.section_by_name(".text") {
        bases = bases.set_text(text.address());
    }

    let endian = to_gimli_endian(module.endianness());
    let mut debug_frame = DebugFrame::new(&df_data, endian);
    debug_frame.set_address_size(arch.address_size());

    let mut ctx = UnwindContext::new();
    let fde = debug_frame
        .fde_for_address(&bases, static_pc, DebugFrame::cie_from_offset)
        .ok()?;
    let row = fde
        .unwind_info_for_address(&debug_frame, &bases, &mut ctx, static_pc)
        .ok()?;
    let ra_reg = fde.cie().return_address_register();

    apply_cfi_row(arch, regs, row, ra_reg, stack)
}

fn apply_cfi_row(
    arch: UnwindArchitecture,
    regs: &UnwindRegisters,
    row: &gimli::UnwindTableRow<usize, gimli::StoreOnHeap>,
    ra_reg: Register,
    stack: StackSnapshot<'_>,
) -> Option<UnwindRegisters> {
    let cfa = match row.cfa() {
        CfaRule::RegisterAndOffset { register, offset } => {
            let base = regs.read_dwarf_reg(arch, *register)?;
            add_signed_offset(base, *offset)?
        }
        CfaRule::Expression(_) => return None,
    };

    let ra_register = if ra_reg == Register(0) {
        arch.default_ra_reg()
    } else {
        ra_reg
    };
    let next_pc = eval_register_rule(
        arch,
        regs,
        cfa,
        ra_register,
        row.register(ra_register),
        stack,
    )?;

    let fp_reg = arch.fp_reg();
    let next_fp = match row.register(fp_reg) {
        RegisterRule::Undefined => regs.fp,
        rule => eval_register_rule(arch, regs, cfa, fp_reg, rule, stack).unwrap_or(regs.fp),
    };

    let next_lr = if arch == UnwindArchitecture::Aarch64 {
        let lr_reg = Register(30);
        match row.register(lr_reg) {
            RegisterRule::Undefined => None,
            rule => eval_register_rule(arch, regs, cfa, lr_reg, rule, stack),
        }
    } else {
        None
    };

    Some(UnwindRegisters {
        pc: next_pc,
        sp: cfa,
        fp: next_fp,
        lr: next_lr,
        extra: regs.extra.clone(),
    })
}

fn eval_register_rule(
    arch: UnwindArchitecture,
    regs: &UnwindRegisters,
    cfa: u64,
    reg: Register,
    rule: RegisterRule<usize>,
    stack: StackSnapshot<'_>,
) -> Option<u64> {
    match rule {
        RegisterRule::Undefined => None,
        RegisterRule::SameValue => regs.read_dwarf_reg(arch, reg),
        RegisterRule::Offset(offset) => {
            let addr = add_signed_offset(cfa, offset)?;
            stack.read_u64_le(addr)
        }
        RegisterRule::ValOffset(offset) => add_signed_offset(cfa, offset),
        RegisterRule::Register(other) => regs.read_dwarf_reg(arch, other),
        RegisterRule::Constant(val) => Some(val),
        RegisterRule::Expression(_)
        | RegisterRule::ValExpression(_)
        | RegisterRule::Architectural
        | _ => None,
    }
}

fn step_frame_pointer(
    regs: &UnwindRegisters,
    stack: StackSnapshot<'_>,
) -> Option<(UnwindRegisters, UnwindMethod)> {
    if regs.fp == 0 || !regs.fp.is_multiple_of(8) {
        return None;
    }
    let next_fp = stack.read_u64_le(regs.fp)?;
    let ret_addr_slot = regs.fp.checked_add(8)?;
    let next_pc = stack.read_u64_le(ret_addr_slot)?;
    let next_sp = regs.fp.checked_add(16)?;

    // Require strictly increasing frame pointer (or terminal null frame pointer) to prevent cycles.
    if next_fp != 0 && next_fp <= regs.fp {
        return None;
    }

    Some((
        UnwindRegisters {
            pc: next_pc,
            sp: next_sp,
            fp: next_fp,
            lr: None,
            extra: BTreeMap::new(),
        },
        UnwindMethod::FramePointerFallback,
    ))
}

fn add_signed_offset(base: u64, offset: i64) -> Option<u64> {
    if offset >= 0 {
        base.checked_add(offset.unsigned_abs())
    } else {
        base.checked_sub(offset.unsigned_abs())
    }
}

#[allow(dead_code)]
fn _ensure_endian_slice_used(_: EndianSlice<'_, gimli::RunTimeEndian>) {}
