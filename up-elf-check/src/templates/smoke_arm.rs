// SPDX-License-Identifier: Apache-2.0
// Minimal Cortex-M4 (`thumbv7em-none-eabihf`) startup, `.data`/`.bss` init,
// minimal fault vector, and fixed-immediate semihosting primitives.

#[inline(always)]
pub(crate) fn disable_interrupts() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    // SAFETY: Masking PRIMASK (`cpsid i`) on single-core bare-metal Cortex-M4
    // prevents IRQ preemption during fault teardown without touching memory or stack.
    unsafe {
        core::arch::asm!("cpsid i", options(nomem, nostack));
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// # Safety
/// `ptr` must point to a valid, readable, NUL-terminated C string for the
/// duration of the synchronous ARM semihosting `SYS_WRITE0` call.
#[inline(never)]
pub(crate) unsafe fn semi_write0(ptr: *const u8) {
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string for
    // the synchronous ARM semihosting `SYS_WRITE0` (`bkpt 0xab`, `r0 = 4`) trap.
    unsafe {
        core::arch::asm!(
            "movs r0, #4",
            "bkpt 0xab",
            in("r1") ptr,
            out("r0") _,
            options(nostack),
        );
    }
}

#[inline(never)]
pub(crate) fn semi_exit(ok: bool) {
    let reason: usize = if ok { 0x20026 } else { 0x20023 };
    // SAFETY: ARM semihosting `SYS_EXIT` (`bkpt 0xab`, `r0 = 0x18`) passes an
    // immediate status constant in `r1` and terminates the QEMU guest cleanly.
    unsafe {
        core::arch::asm!(
            "movs r0, #0x18",
            "bkpt 0xab",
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
    ".thumb",
    ".section .vector_table,\"a\",%progbits",
    ".balign 256",
    "_up_vector_table:",
    ".word _stack_top",          // 0: Initial SP (MSP)
    ".word _start",              // 1: Reset
    ".word _up_arm_fault_tramp", // 2: NMI
    ".word _up_arm_fault_tramp", // 3: HardFault
    ".word _up_arm_fault_tramp", // 4: MemManage
    ".word _up_arm_fault_tramp", // 5: BusFault
    ".word _up_arm_fault_tramp", // 6: UsageFault
    ".word 0",                   // 7: Reserved
    ".word 0",                   // 8: Reserved
    ".word 0",                   // 9: Reserved
    ".word 0",                   // 10: Reserved
    ".word _up_arm_fault_tramp", // 11: SVCall
    ".word _up_arm_fault_tramp", // 12: DebugMonitor
    ".word 0",                   // 13: Reserved
    ".word _up_arm_fault_tramp", // 14: PendSV
    ".word _up_arm_fault_tramp", // 15: SysTick
    ".section .text._start,\"ax\",%progbits",
    ".global _start",
    ".type _start,%function",
    ".thumb_func",
    "_start:",
    "    ldr r0, =_stack_top",
    "    mov sp, r0",
    // Point VTOR (0xE000ED08) at the 256-byte-aligned vector table.
    "    ldr r0, =0xE000ED08",
    "    ldr r1, =_up_vector_table",
    "    str r1, [r0]",
    "    dsb",
    "    isb",
    // Clear fault reentrancy guard before .data/.bss init.
    "    ldr r0, =UP_ELF_IN_FAULT",
    "    movs r1, #0",
    "    str r1, [r0]",
    // Copy .data from ROM (_sidata) to RAM (_sdata.._edata).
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
    // Zero .bss (_sbss.._ebss).
    "    ldr r1, =_sbss",
    "    ldr r2, =_ebss",
    "    movs r3, #0",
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
    ".thumb_func",
    "_up_arm_fault_tramp:",
    "    cpsid i",
    "    ldr r0, =_stack_top",
    "    mov sp, r0",
    "    b up_arm_fault",
    ".size _up_arm_fault_tramp, . - _up_arm_fault_tramp",
    ".ltorg",
);
