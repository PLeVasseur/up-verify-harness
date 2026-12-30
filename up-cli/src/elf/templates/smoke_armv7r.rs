// SPDX-License-Identifier: Apache-2.0
// Minimal Cortex-R5F (`armv7r-none-eabihf`) A32 SVC-mode startup, `.data`/`.bss` init,
// low vector table at 0x0000_0000 (`SCTLR.V=0`, Cortex-R5 has no VBAR), CPACR VFP-off,
// and A32 `svc #0x123456` semihosting.

#[inline(never)]
pub(crate) unsafe fn semi_write0(ptr: *const u8) {
    #[allow(unused_unsafe)]
    unsafe {
        core::arch::asm!(
            "mov r0, #4",
            "svc #0x123456",
            in("r1") ptr,
            out("r0") _,
            out("lr") _,
            options(nostack),
        );
    }
}

#[inline(never)]
pub(crate) fn semi_exit(ok: bool) {
    let reason: usize = if ok { 0x20026 } else { 0x20023 };
    unsafe {
        core::arch::asm!(
            "mov r0, #0x18",
            "svc #0x123456",
            in("r1") reason,
            out("r0") _,
            out("lr") _,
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
    "    b _start",              // 0x00: Reset
    "    b _up_arm_fault_tramp", // 0x04: Undefined Instruction
    "    b _up_arm_fault_tramp", // 0x08: Supervisor Call (SVC)
    "    b _up_arm_fault_tramp", // 0x0c: Prefetch Abort
    "    b _up_arm_fault_tramp", // 0x10: Data Abort
    "    b _up_arm_fault_tramp", // 0x14: Reserved
    "    b _up_arm_fault_tramp", // 0x18: IRQ
    "    b _up_arm_fault_tramp", // 0x1c: FIQ
    ".section .text._start,\"ax\",%progbits",
    ".global _start",
    ".type _start,%function",
    "_start:",
    "    cpsid aif, #0x13",
    "    ldr r0, =_stack_top",
    "    mov sp, r0",
    "    mrc p15, 0, r0, c1, c0, 0",
    "    bic r0, r0, #(1 << 13)",       // SCTLR.V = 0 (vectors at 0x0000_0000)
    "    bic r0, r0, #(1 << 30)",       // SCTLR.TE = 0 (A32 exceptions)
    "    mcr p15, 0, r0, c1, c0, 0",
    "    mov r0, #0",
    "    mcr p15, 0, r0, c1, c0, 2",    // CPACR = 0 (VFP disabled)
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
    "    cpsid aif, #0x13",
    "    ldr r0, =_stack_top",
    "    mov sp, r0",
    "    b up_arm_fault",
    ".size _up_arm_fault_tramp, . - _up_arm_fault_tramp",
    ".ltorg",
);
