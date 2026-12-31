/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
/*
 * Deliberately hostile environment: FP/SIMD stays trapped (reset state) and
 * SCTLR_EL1.A faults every unaligned access, as Device memory does on hardware.
 */
.section ".text.boot"
.global _start
_start:
    ldr x0, =_stack_top
    mov sp, x0
    ldr x0, =vectors
    msr vbar_el1, x0
    mrs x0, sctlr_el1
    orr x0, x0, #2
    msr sctlr_el1, x0
    isb
    ldr x1, =__bss_start
    ldr x2, =__bss_end
1:  cmp x1, x2
    b.ge 2f
    str xzr, [x1], #8
    b 1b
2:  bl kmain
halt:
    ldr x0, =0x84000008     /* PSCI SYSTEM_OFF */
    hvc #0
    b halt

.text
fault:
    mrs x0, esr_el1
    mrs x1, elr_el1
    bl on_fault
    b halt

.balign 2048
vectors:
.rept 16
    .balign 128
    b fault
.endr
