.section .text.boot, "ax"
.global _start
.global _secondary_start
.global enter_sandbox_el1
.global psci_cpu_on
.global el2_safe_read32
.global clean_dcache_range

.data
.align 4
.global g_probe_active
g_probe_active:
    .word 0

.section .text.boot, "ax"
_start:
    mov x20, x0
    mrs x0, mpidr_el1
    and x0, x0, #0xFF
    cbz x0, 1f
0:
    wfe
    b 0b

1:
    msr spsel, #1
    ldr x0, =__stack_el2_top
    mov sp, x0

    ldr x0, =__bss_start
    ldr x1, =__bss_end
2:
    cmp x0, x1
    b.ge 3f
    str xzr, [x0], #8
    b 2b

3:
    bl el2_common_cpu_setup
    mov x0, x20
    bl hv_main
4:
    wfe
    b 4b

_secondary_start:
    mov x20, x0
    msr spsel, #1
    ldr x1, =__stack_el2_top
    lsl x2, x0, #15
    sub sp, x1, x2

    mov x19, x0
    bl el2_common_cpu_setup
    mov x0, x19
    bl secondary_hv_main
5:
    wfe
    b 5b

el2_common_cpu_setup:
    ldr x0, =el2_vectors
    msr vbar_el2, x0
    isb
    mrs x0, cnthctl_el2
    orr x0, x0, #3
    msr cnthctl_el2, x0
    msr cntvoff_el2, xzr
    mrs x0, mdcr_el2
    orr x0, x0, #(1 << 6)
    msr mdcr_el2, x0
    mov x0, #0x33FF
    msr cptr_el2, x0
    msr hstr_el2, xzr
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    mov x0, #0x0800
    movk x0, #0x30D0, lsl #16
    msr sctlr_el1, x0
    ret

psci_cpu_on:
    mov x3, x2
    mov x2, x1
    mov x1, x0
    ldr w0, =0xC4000003
    smc #0
    ret

el2_safe_read32:
    adrp x1, g_probe_active
    add  x1, x1, :lo12:g_probe_active
    mov  w2, #1
    str  w2, [x1]
    dsb  sy
    ldr  w0, [x0]
    str  wzr, [x1]
    ret

clean_dcache_range:
    add x1, x0, x1
    bic x0, x0, #63
1:
    cmp x0, x1
    b.ge 2f
    dc cvau, x0
    add x0, x0, #64
    b 1b
2:
    dsb ish
    isb
    ret
enter_sandbox_el1:
    stp x19, x20, [x2, #0]
    stp x21, x22, [x2, #16]
    stp x23, x24, [x2, #32]
    stp x25, x26, [x2, #48]
    stp x27, x28, [x2, #64]
    stp x29, x30, [x2, #80]
    mov x3, sp
    str x3, [x2, #96]
    msr tpidr_el2, x2

    msr sp_el1, x1
    msr elr_el2, x0
    mov x3, #0x3C5
    msr spsr_el2, x3

    tlbi vmalle1
    ic iallu
    dsb sy
    isb

    fmov d0, xzr;  fmov d1, xzr;  fmov d2, xzr;  fmov d3, xzr
    fmov d4, xzr;  fmov d5, xzr;  fmov d6, xzr;  fmov d7, xzr
    fmov d8, xzr;  fmov d9, xzr;  fmov d10, xzr; fmov d11, xzr
    fmov d12, xzr; fmov d13, xzr; fmov d14, xzr; fmov d15, xzr
    fmov d16, xzr; fmov d17, xzr; fmov d18, xzr; fmov d19, xzr
    fmov d20, xzr; fmov d21, xzr; fmov d22, xzr; fmov d23, xzr
    fmov d24, xzr; fmov d25, xzr; fmov d26, xzr; fmov d27, xzr
    fmov d28, xzr; fmov d29, xzr; fmov d30, xzr; fmov d31, xzr

    mov x0, xzr;  mov x1, xzr;  mov x2, xzr;  mov x3, xzr
    mov x4, xzr;  mov x5, xzr;  mov x6, xzr;  mov x7, xzr
    mov x8, xzr;  mov x9, xzr;  mov x10, xzr; mov x11, xzr
    mov x12, xzr; mov x13, xzr; mov x14, xzr; mov x15, xzr
    mov x16, xzr; mov x17, xzr; mov x18, xzr; mov x19, xzr
    mov x20, xzr; mov x21, xzr; mov x22, xzr; mov x23, xzr
    mov x24, xzr; mov x25, xzr; mov x26, xzr; mov x27, xzr
    mov x28, xzr; mov x29, xzr; mov x30, xzr
    eret

.balign 2048
el2_vectors:
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_curr_sync_entry
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_lower_sync_entry
    .balign 0x80
    b el2_lower_irq_entry
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled
    .balign 0x80
    b el2_unhandled

el2_curr_sync_entry:
    adrp x1, g_probe_active
    add  x1, x1, :lo12:g_probe_active
    ldr  w2, [x1]
    cbz  w2, el2_unhandled
    str  wzr, [x1]
    mrs  x2, elr_el2
    add  x2, x2, #4
    msr  elr_el2, x2
    movn w0, #0
    eret

.macro SAVE_TRAP_FRAME
    sub sp, sp, #288
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30, [sp, #240]
    mrs x0, elr_el2
    mrs x1, spsr_el2
    stp x0, x1, [sp, #248]
    mrs x0, esr_el2
    mrs x1, far_el2
    stp x0, x1, [sp, #264]
    mrs x0, hpfar_el2
    str x0, [sp, #280]
.endm

el2_lower_sync_entry:
    SAVE_TRAP_FRAME
    mov x0, sp
    bl el2_sync_dispatch
    cbnz x0, .Lterminate_sandbox
    b .Lresume_sandbox

el2_lower_irq_entry:
    SAVE_TRAP_FRAME
    mov x0, sp
    bl el2_irq_dispatch
    cbnz x0, .Lterminate_sandbox

.Lresume_sandbox:
    ldp x0, x1, [sp, #248]
    msr elr_el2, x0
    msr spsr_el2, x1
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30, [sp, #240]
    add sp, sp, #288
    eret

.Lterminate_sandbox:
    mrs x2, tpidr_el2
    ldp x19, x20, [x2, #0]
    ldp x21, x22, [x2, #16]
    ldp x23, x24, [x2, #32]
    ldp x25, x26, [x2, #48]
    ldp x27, x28, [x2, #64]
    ldp x29, x30, [x2, #80]
    ldr x3, [x2, #96]
    mov sp, x3
    ret

el2_unhandled:
    mrs x0, esr_el2
    mrs x1, elr_el2
    mrs x2, far_el2
    bl el2_fatal_panic
    b .
