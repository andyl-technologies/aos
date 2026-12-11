/*
 * Bare-metal AArch64 guest for Crucible M9 Probe 4:
 * - Verifies ID_AA64ISAR0_EL1.RNDR == 0 and ID_AA64PFR1_EL1.RNDR_TRAP == 0
 *   under -accel sim, and that `mrs x0, s3_3_c2_c4_0` triggers an EL1
 *   synchronous trap (with -accel tcg negative control confirming RNDR != 0).
 * - Boots vCPU 1 via PSCI CPU_ON (HVC) and sends multiple GICv2 SGIs via
 *   GICD_SGIR; vCPU 1 ACKs via GICC_IAR, updates shared counters in RAM, and
 *   EOIs via GICC_EOIR, with an exact mid-SGI marker for checkpoint/restore.
 *
 * Copyright (c) Andyl, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

.equ GICD_BASE,         0x08000000
.equ GICD_CTLR,         0x000
.equ GICD_ISENABLER0,   0x100
.equ GICD_IPRIORITYR0,  0x400
.equ GICD_SGIR,         0xf00

.equ GICC_BASE,         0x08010000
.equ GICC_CTLR,         0x000
.equ GICC_PMR,          0x004
.equ GICC_IAR,          0x00c
.equ GICC_EOIR,         0x010

.equ UART0_BASE,        0x09000000
.equ PSCI_CPU_ON_64,    0xc4000003
.equ PSCI_SYSTEM_OFF,   0x84000008

.section .text.boot, "ax"
.global _start
_start:
    msr spsel, #1
    adrp x0, stack_cpu0_top
    add x0, x0, :lo12:stack_cpu0_top
    mov sp, x0

    adrp x0, vector_table
    add x0, x0, :lo12:vector_table
    msr vbar_el1, x0
    isb

    /* Read ID_AA64ISAR0_EL1 (s3_0_c0_c6_0) and ID_AA64PFR1_EL1 (s3_0_c0_c4_1). */
    mrs x20, s3_0_c0_c6_0
    mrs x21, s3_0_c0_c4_1
    ubfx x22, x20, #60, #4   /* ID_AA64ISAR0_EL1.RNDR */
    ubfx x23, x21, #28, #4   /* ID_AA64PFR1_EL1.RNDR_TRAP */

    adrp x1, rndr_trap_count
    add x1, x1, :lo12:rndr_trap_count
    str xzr, [x1]
    adrp x1, rndr_trap_esr
    add x1, x1, :lo12:rndr_trap_esr
    str xzr, [x1]
    dmb ish

    /* Probe RNDR instruction: must trap synchronously at EL1 under -accel sim. */
    mrs x0, s3_3_c2_c4_0
    isb

    adrp x0, msg_isar0
    add x0, x0, :lo12:msg_isar0
    mov x1, x20
    bl uart_print_kv_hex

    adrp x0, msg_pfr1
    add x0, x0, :lo12:msg_pfr1
    mov x1, x21
    bl uart_print_kv_hex

    adrp x0, msg_rndr_field
    add x0, x0, :lo12:msg_rndr_field
    mov x1, x22
    bl uart_print_kv_hex

    adrp x0, msg_rndr_trap_field
    add x0, x0, :lo12:msg_rndr_trap_field
    mov x1, x23
    bl uart_print_kv_hex

    adrp x1, rndr_trap_count
    add x1, x1, :lo12:rndr_trap_count
    ldr x1, [x1]
    adrp x0, msg_rndr_trapped
    add x0, x0, :lo12:msg_rndr_trapped
    bl uart_print_kv_hex

    adrp x1, rndr_trap_esr
    add x1, x1, :lo12:rndr_trap_esr
    ldr x1, [x1]
    adrp x0, msg_rndr_esr
    add x0, x0, :lo12:msg_rndr_esr
    bl uart_print_kv_hex

    /* Negative control path (-accel tcg): RNDR is advertised; exit cleanly. */
    cbz x22, sim_gic_sgi_test
    adrp x0, msg_tcg_present
    add x0, x0, :lo12:msg_tcg_present
    bl uart_puts
    ldr w0, =PSCI_SYSTEM_OFF
    hvc #0
    b park_forever

sim_gic_sgi_test:
    /* Configure GICv2 distributor and vCPU 0 CPU interface. */
    ldr x19, =GICD_BASE
    ldr x25, =GICC_BASE
    mov w0, #1
    str w0, [x19, #GICD_CTLR]
    mov w0, #0xffff
    str w0, [x19, #GICD_ISENABLER0]
    str wzr, [x19, #(GICD_IPRIORITYR0 + 0)]
    str wzr, [x19, #(GICD_IPRIORITYR0 + 4)]
    str wzr, [x19, #(GICD_IPRIORITYR0 + 8)]
    str wzr, [x19, #(GICD_IPRIORITYR0 + 12)]
    mov w0, #0xf0
    str w0, [x25, #GICC_PMR]
    mov w0, #1
    str w0, [x25, #GICC_CTLR]
    dsb sy
    isb

    /* Bring up vCPU 1 via PSCI CPU_ON (HVC conduit on QEMU virt). */
    ldr x0, =PSCI_CPU_ON_64
    mov x1, #1
    adrp x2, secondary_entry
    add x2, x2, :lo12:secondary_entry
    mov x3, #0
    hvc #0
    cbz x0, wait_cpu1_ready

    adrp x0, msg_psci_fail
    add x0, x0, :lo12:msg_psci_fail
    bl uart_puts
    ldr w0, =PSCI_SYSTEM_OFF
    hvc #0
    b park_forever

wait_cpu1_ready:
    adrp x26, cpu1_ready
    add x26, x26, :lo12:cpu1_ready
1:
    ldr w0, [x26]
    dmb ish
    cbz w0, 1b

    /* Send SGIs 1..8 to vCPU 1 (CPUTargetList = 1 << 1 -> 0x02 << 16). */
    adrp x27, sgi_count
    add x27, x27, :lo12:sgi_count
    mov x24, #1
send_sgi_loop:
    movz w0, #2, lsl #16
    orr w0, w0, w24
    str w0, [x19, #GICD_SGIR]
    dsb sy

wait_sgi_ack:
    ldr x0, [x27]
    dmb ish
    cmp x0, x24
    b.lo wait_sgi_ack

    /* Emit mid-SGI checkpoint marker after SGI #4 completes. */
    cmp x24, #4
    b.ne next_sgi
    movz xzr, #0xc001
    mov x0, #512
    bl deterministic_pad

next_sgi:
    add x24, x24, #1
    cmp x24, #8
    b.ls send_sgi_loop

    /* Signal completion and wake vCPU 1 with SGI #9. */
    adrp x0, done_flag
    add x0, x0, :lo12:done_flag
    mov w1, #1
    str w1, [x0]
    dmb ish

    movz w0, #9
    movk w0, #2, lsl #16
    str w0, [x19, #GICD_SGIR]
    dsb sy

wait_final_sgi:
    ldr x0, [x27]
    dmb ish
    cmp x0, #9
    b.lo wait_final_sgi

    adrp x0, msg_sgi_count
    add x0, x0, :lo12:msg_sgi_count
    ldr x1, [x27]
    bl uart_print_kv_hex

    adrp x1, sgi_accum
    add x1, x1, :lo12:sgi_accum
    ldr x1, [x1]
    adrp x0, msg_sgi_accum
    add x0, x0, :lo12:msg_sgi_accum
    bl uart_print_kv_hex

    adrp x0, msg_sgi_pass
    add x0, x0, :lo12:msg_sgi_pass
    bl uart_puts

    /* Emit final marker and spin deterministically for exact stop capture. */
    movz xzr, #0xc002
    ldr x0, =20000000
    bl deterministic_pad

    ldr w0, =PSCI_SYSTEM_OFF
    hvc #0
park_forever:
    wfi
    b park_forever

secondary_entry:
    msr spsel, #1
    adrp x0, stack_cpu1_top
    add x0, x0, :lo12:stack_cpu1_top
    mov sp, x0

    adrp x0, vector_table
    add x0, x0, :lo12:vector_table
    msr vbar_el1, x0
    isb

    /* Enable banked GICv2 SGI registers and CPU interface for vCPU 1. */
    ldr x1, =GICD_BASE
    ldr x2, =GICC_BASE
    mov w0, #0xffff
    str w0, [x1, #GICD_ISENABLER0]
    str wzr, [x1, #(GICD_IPRIORITYR0 + 0)]
    str wzr, [x1, #(GICD_IPRIORITYR0 + 4)]
    str wzr, [x1, #(GICD_IPRIORITYR0 + 8)]
    str wzr, [x1, #(GICD_IPRIORITYR0 + 12)]
    mov w0, #0xf0
    str w0, [x2, #GICC_PMR]
    mov w0, #1
    str w0, [x2, #GICC_CTLR]
    dsb sy
    isb

    /* Unmask IRQ before publishing cpu1_ready so no SGI is missed. */
    msr daifclr, #2
    isb

    adrp x0, cpu1_ready
    add x0, x0, :lo12:cpu1_ready
    mov w1, #1
    str w1, [x0]
    dmb ish

secondary_wait_loop:
    wfi
    b secondary_wait_loop

/* Deterministic busy loop taking x0 iterations (clobbers x0, x1, x2). */
deterministic_pad:
    ldr x1, =0x51f15eed
    adrp x2, pad_sink
    add x2, x2, :lo12:pad_sink
1:
    cbz x0, 2f
    add x1, x1, #0x9e3
    eor x1, x1, x1, ror #17
    str x1, [x2]
    sub x0, x0, #1
    b 1b
2:
    ret

/* Print NUL-terminated string in x0 to PL011 UART0 (clobbers x0, x1, x2). */
uart_puts:
    ldr x1, =UART0_BASE
1:
    ldrb w2, [x0], #1
    cbz w2, 2f
    str w2, [x1]
    b 1b
2:
    ret

/* Print "KEY=" (x0) followed by 16 lowercase hex digits of x1 and "\n". */
uart_print_kv_hex:
    stp x29, x30, [sp, #-32]!
    stp x19, x20, [sp, #16]
    mov x19, x1
    bl uart_puts

    ldr x1, =UART0_BASE
    mov x20, #16
1:
    lsr x2, x19, #60
    cmp x2, #9
    add x3, x2, #'0'
    add x4, x2, #('a' - 10)
    csel x2, x3, x4, ls
    str w2, [x1]
    lsl x19, x19, #4
    subs x20, x20, #1
    b.ne 1b

    mov w2, #'\n'
    str w2, [x1]

    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #32
    ret

/* EL1 synchronous trap handler: record ESR_EL1, count trap, advance ELR_EL1. */
sync_handler:
    stp x0, x1, [sp, #-32]!
    stp x2, x3, [sp, #16]

    mrs x0, esr_el1
    adrp x1, rndr_trap_esr
    add x1, x1, :lo12:rndr_trap_esr
    str x0, [x1]

    adrp x1, rndr_trap_count
    add x1, x1, :lo12:rndr_trap_count
    ldr x2, [x1]
    add x2, x2, #1
    str x2, [x1]
    dmb ish

    mrs x0, elr_el1
    add x0, x0, #4
    msr elr_el1, x0

    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp], #32
    eret

/* EL1 IRQ handler on vCPU 1: ACK GICC_IAR, update shared counters, EOI. */
irq_handler:
    sub sp, sp, #64
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]

    ldr x0, =GICC_BASE
    ldr w1, [x0, #GICC_IAR]
    and w2, w1, #0x3ff
    cmp w2, #16
    b.hs irq_eoi

    adrp x3, sgi_count
    add x3, x3, :lo12:sgi_count
    ldr x4, [x3]
    and x6, x4, #15
    add x4, x4, #1

    adrp x5, sgi_history
    add x5, x5, :lo12:sgi_history
    str w1, [x5, x6, lsl #2]

    adrp x5, sgi_accum
    add x5, x5, :lo12:sgi_accum
    ldr x6, [x5]
    lsl x7, x6, #7
    add x7, x7, x6, lsl #1
    add x7, x7, x6
    add x7, x7, x1
    add x7, x7, #1
    str x7, [x5]

    dmb ish
    str x4, [x3]
    dmb ish

irq_eoi:
    str w1, [x0, #GICC_EOIR]
    dsb sy

    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #64
    eret

unexpected_trap:
    wfi
    b unexpected_trap

.balign 2048
vector_table:
    /* Current EL with SP0 */
    b sync_handler
.balign 128
    b irq_handler
.balign 128
    b unexpected_trap
.balign 128
    b unexpected_trap

    /* Current EL with SPx */
.balign 128
    b sync_handler
.balign 128
    b irq_handler
.balign 128
    b unexpected_trap
.balign 128
    b unexpected_trap

    /* Lower EL using AArch64 */
.balign 128
    b unexpected_trap
.balign 128
    b unexpected_trap
.balign 128
    b unexpected_trap
.balign 128
    b unexpected_trap

    /* Lower EL using AArch32 */
.balign 128
    b unexpected_trap
.balign 128
    b unexpected_trap
.balign 128
    b unexpected_trap
.balign 128
    b unexpected_trap

.section .rodata, "a"
msg_isar0:           .asciz "AARCH64_ID_AA64ISAR0="
msg_pfr1:            .asciz "AARCH64_ID_AA64PFR1="
msg_rndr_field:      .asciz "AARCH64_RNDR_FIELD="
msg_rndr_trap_field: .asciz "AARCH64_RNDR_TRAP_FIELD="
msg_rndr_trapped:    .asciz "AARCH64_RNDR_TRAPPED="
msg_rndr_esr:        .asciz "AARCH64_RNDR_TRAP_ESR="
msg_tcg_present:     .asciz "AARCH64_TCG_RNDR_PRESENT=1\n"
msg_psci_fail:       .asciz "AARCH64_PSCI_ERROR=1\n"
msg_sgi_count:       .asciz "AARCH64_SGI_COUNT="
msg_sgi_accum:       .asciz "AARCH64_SGI_ACCUM="
msg_sgi_pass:        .asciz "AARCH64_SGI_PASS=1\n"

.section .data, "aw"
.balign 8
rndr_trap_count: .quad 0
rndr_trap_esr:   .quad 0
sgi_count:       .quad 0
sgi_accum:       .quad 0
pad_sink:        .quad 0
cpu1_ready:      .word 0
done_flag:       .word 0
.balign 8
sgi_history:     .fill 16, 4, 0

.section .bss, "aw", @nobits
.balign 16
stack_cpu0:
    .space 4096
stack_cpu0_top:
.balign 16
stack_cpu1:
    .space 4096
stack_cpu1_top:
