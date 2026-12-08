/* SPDX-License-Identifier: Apache-2.0 */

ENTRY(_start)

SECTIONS
{
  . = 0x40200000;
  .text : { *(.text*) }
  .rodata : { *(.rodata*) }
  . = ALIGN(0x1000);
  .data : { *(.data*) }
  . = ALIGN(0x1000);
  .bss (NOLOAD) : { *(.bss*) *(COMMON) }
}
