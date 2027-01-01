// SPDX-License-Identifier: Apache-2.0
// Minimal Cortex-R52 (`armv8r-none-eabihf`) A32 Hyp-mode startup, `.data`/`.bss` init,
// HVBAR exception table, HCPTR VFP trap enforcement, and A32 `hlt #0xf000` semihosting.

#[inline(always)]
pub(crate) fn disable_interrupts() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    // SAFETY: Masking asynchronous aborts, IRQ, and FIQ (`cpsid aif`) in Hyp mode
    // prevents preemption during fault teardown without touching memory or stack.
    unsafe {
        core::arch::asm!("cpsid aif", options(nomem, nostack));
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// # Safety
/// `ptr` must point to a valid, readable, NUL-terminated C string for the
/// duration of the synchronous ARM semihosting `SYS_WRITE0` call.
#[inline(never)]
pub(crate) unsafe fn semi_write0(ptr: *const u8) {
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string for
    // the synchronous A32 semihosting `SYS_WRITE0` (`hlt #0xf000`, `r0 = 4`) trap.
    unsafe {
        core::arch::asm!(
            "mov r0, #4",
            "hlt #0xf000",
            in("r1") ptr,
            out("r0") _,
            options(nostack),
        );
    }
}

#[inline(never)]
pub(crate) fn semi_exit(ok: bool) {
    let reason: usize = if ok { 0x20026 } else { 0x20023 };
    // SAFETY: A32 semihosting `SYS_EXIT` (`hlt #0xf000`, `r0 = 0x18`) passes
    // an immediate status constant in `r1` and terminates the QEMU guest cleanly.
    unsafe {
        core::arch::asm!(
            "mov r0, #0x18",
            "hlt #0xf000",
            in("r1") reason,
            out("r0") _,
            options(nostack),
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn up_arm_fault() -> ! {
    crate::fault_exit(b"fault")
}

core::arch::global_asm!(
    ".syntax unified",
    ".arm",
    ".section .vector_table,\"ax\",%progbits",
    ".balign 32",
    "_up_vector_table:",
    "    b _start",              // 0x00: Reset / Unused
    "    b _up_arm_fault_tramp", // 0x04: Undefined Instruction
    "    b _up_arm_fault_tramp", // 0x08: HVC / SVC
    "    b _up_arm_fault_tramp", // 0x0c: Prefetch Abort
    "    b _up_arm_fault_tramp", // 0x10: Data Abort
    "    b _up_arm_fault_tramp", // 0x14: Hyp Trap (EL2 synchronous)
    "    b _up_arm_fault_tramp", // 0x18: IRQ
    "    b _up_arm_fault_tramp", // 0x1c: FIQ
    ".section .text._start,\"ax\",%progbits",
    ".global _start",
    ".type _start,%function",
    "_start:",
    "    cpsid aif",
    "    ldr r0, =_stack_top",
    "    mov sp, r0",
    "    mrc p15, 4, r0, c1, c0, 0",
    "    bic r0, r0, #(1 << 30)",       // HSCTLR.TE = 0 (A32 exceptions)
    "    mcr p15, 4, r0, c1, c0, 0",
    "    ldr r0, =_up_vector_table",
    "    mcr p15, 4, r0, c12, c0, 0",   // HVBAR = _up_vector_table
    "    mrc p15, 4, r0, c1, c1, 2",
    "    orr r0, r0, #0x0c00",          // HCPTR.TCP10|TCP11 = 1 (trap VFP/SIMD)
    "    mcr p15, 4, r0, c1, c1, 2",
    "    mov r0, #0",
    "    mcr p15, 0, r0, c1, c0, 2",    // CPACR = 0
    "    dsb sy",
    "    isb",
    "    ldr r0, =UP_ELF_IN_FAULT",
    "    mov r1, #0",
    "    str r1, [r0]",
    "    ldr r0, =_sidata",
    "    ldr r1, =_sdata",
    "    ldr r2, =_edata",
    "2:",
    "    cmp r1, r2",
    "    bhs 3f",
    "    ldrb r3, [r0], #1",
    "    strb r3, [r1], #1",
    "    b 2b",
    "3:",
    "    ldr r1, =_sbss",
    "    ldr r2, =_ebss",
    "    mov r3, #0",
    "4:",
    "    cmp r1, r2",
    "    bhs 5f",
    "    strb r3, [r1], #1",
    "    b 4b",
    "5:",
    "    bl up_elf_entry",
    "1:",
    "    b 1b",
    ".size _start, . - _start",
    ".type _up_arm_fault_tramp,%function",
    "_up_arm_fault_tramp:",
    "    cpsid aif",
    "    ldr r0, =_stack_top",
    "    mov sp, r0",
    "    b up_arm_fault",
    ".size _up_arm_fault_tramp, . - _up_arm_fault_tramp",
    ".ltorg",
);
