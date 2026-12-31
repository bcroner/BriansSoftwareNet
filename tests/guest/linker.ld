/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
ENTRY(_start)
SECTIONS {
    . = 0x40080000;
    .text   : { KEEP(*(.text.boot)) *(.text*) }
    .rodata : { *(.rodata*) }
    .data   : { *(.data*) }
    .bss    : { . = ALIGN(16); __bss_start = .; *(.bss*) *(COMMON) . = ALIGN(8); __bss_end = .; }
    . = ALIGN(16);
    . += 0x10000;
    _stack_top = .;
    /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) }
}
