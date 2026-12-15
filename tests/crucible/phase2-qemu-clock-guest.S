/* SPDX-License-Identifier: Apache-2.0 */

.section .multiboot, "a"
.align 4
.long 0x1badb002
.long 0x00000003
.long -(0x1badb002 + 0x00000003)

.section .text
.code32
.global _start
_start:
    cli
    mov $page_directory, %eax
    mov %eax, %cr3

    /* Install a #GP (vector 13) handler that skips a faulting 2-byte rdtsc. */
    lea gp_handler, %eax
    movw %ax, clock_idt + 13 * 8
    shr $16, %eax
    movw %ax, clock_idt + 13 * 8 + 6
    mov %cs, %ax
    movw %ax, clock_idt + 13 * 8 + 2
    movb $0, clock_idt + 13 * 8 + 4
    movb $0x8e, clock_idt + 13 * 8 + 5
    lidt clock_idtr

    mov %cr0, %eax
    or $0x80010000, %eax
    mov %eax, %cr0
    mov $stack_top, %esp
    movb $0x5a, paging_ready

1:
    rdtsc
    movl %eax, last_tsc_lo
    movl %edx, last_tsc_hi
    incl clock_loop_count
    jmp 1b

gp_handler:
    add $4, %esp
    addl $2, (%esp)
    incl gp_count
    iret

.section .data
.global mutation_byte
mutation_byte:
    .byte 0x5a
.global paging_ready
paging_ready:
    .byte 0x00
.align 4
.global last_tsc_lo
last_tsc_lo:
    .long 0x00000000
.global last_tsc_hi
last_tsc_hi:
    .long 0x00000000
.global clock_loop_count
clock_loop_count:
    .long 0x00000000
.global gp_count
gp_count:
    .long 0x00000000
clock_idtr:
    .word 256 * 8 - 1
    .long clock_idt

.section .cross, "aw"
.global mutation_cross_page
mutation_cross_page:
    .byte 0x5a, 0x5a

.section .mutation_code, "ax"
.global mutation_code
mutation_code:
    mov $0x5a, %eax
    ret

.section .readonly_data, "a"
.global mutation_readonly_byte
mutation_readonly_byte:
    .byte 0x5a

.section .bss
.align 16
stack_bottom:
    .skip 16384
stack_top:
.align 16
clock_idt:
    .skip 256 * 8

.section .page_tables, "aw"
.align 4096
page_directory:
    .long page_table + 0x3
    .fill 1023, 4, 0
.align 4096
page_table:
.set page_address, 0
.rept 1024
    .long page_address + 0x3
    .set page_address, page_address + 0x1000
.endr

.section .note.GNU-stack, "", @progbits
