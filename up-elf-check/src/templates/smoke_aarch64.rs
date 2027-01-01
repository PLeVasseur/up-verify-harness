// SPDX-License-Identifier: Apache-2.0
// Minimal AArch64 (`aarch64-unknown-none-softfloat`) startup, `.data`/`.bss` init,
// minimal EL1 vector table, and fixed-immediate semihosting primitives.

#[inline(always)]
pub(crate) fn disable_interrupts() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    // SAFETY: Setting all DAIF mask bits at EL1 prevents asynchronous exception
    // preemption during fault teardown without touching memory or stack.
    unsafe {
        core::arch::asm!("msr daifset, #0xf", options(nomem, nostack));
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// # Safety
/// `ptr` must point to a valid, readable, NUL-terminated C string for the
/// duration of the synchronous AArch64 semihosting `SYS_WRITE0` call.
#[inline(never)]
pub(crate) unsafe fn semi_write0(ptr: *const u8) {
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string for
    // the synchronous AArch64 semihosting `SYS_WRITE0` (`hlt #0xf000`, `w0 = 4`) trap.
    unsafe {
        core::arch::asm!(
            "mov w0, #4",
            "hlt #0xf000",
            in("x1") ptr,
            out("x0") _,
            options(nostack),
        );
    }
}

#[inline(never)]
pub(crate) fn semi_exit(ok: bool) {
    let blk: [u64; 2] = if ok { [0x20026, 0] } else { [0x20023, 1] };
    // SAFETY: `blk` is a live 16-byte parameter block (`[reason, subcode]`) on
    // the stack, and omitting `nomem` keeps its stores visible before the
    // synchronous AArch64 semihosting `SYS_EXIT` (`hlt #0xf000`, `w0 = 0x18`) trap.
    unsafe {
        core::arch::asm!(
            "mov w0, #0x18",
            "hlt #0xf000",
            in("x1") blk.as_ptr(),
            out("x0") _,
            options(nostack),
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn up_a64_fault() -> ! {
    crate::fault_exit(b"fault")
}

core::arch::global_asm!(
    ".section .text._start,\"ax\",@progbits",
    ".global _start",
    ".type _start,@function",
    "_start:",
    // Mask DAIF exceptions and select SP_EL1.
    "    msr daifset, #0xf",
    "    msr spsel, #1",
    // Clear fault reentrancy guard and initialize SP_EL1.
    "    adrp x0, UP_ELF_IN_FAULT",
    "    add x0, x0, :lo12:UP_ELF_IN_FAULT",
    "    str wzr, [x0]",
    "    adrp x0, _stack_top",
    "    add x0, x0, :lo12:_stack_top",
    "    mov sp, x0",
    // Keep FP/SIMD trapped on integer-only softfloat target.
    "    msr cpacr_el1, xzr",
    "    isb",
    // Install 2048-byte-aligned EL1 exception vector table.
    "    adrp x0, _up_vbar",
    "    add x0, x0, :lo12:_up_vbar",
    "    msr vbar_el1, x0",
    "    isb",
    // Copy .data from ROM (_sidata) to RAM (_sdata.._edata).
    "    adrp x0, _sidata",
    "    add x0, x0, :lo12:_sidata",
    "    adrp x1, _sdata",
    "    add x1, x1, :lo12:_sdata",
    "    adrp x2, _edata",
    "    add x2, x2, :lo12:_edata",
    "2:",
    "    cmp x1, x2",
    "    b.hs 3f",
    "    ldrb w3, [x0], #1",
    "    strb w3, [x1], #1",
    "    b 2b",
    "3:",
    // Zero .bss (_sbss.._ebss).
    "    adrp x1, _sbss",
    "    add x1, x1, :lo12:_sbss",
    "    adrp x2, _ebss",
    "    add x2, x2, :lo12:_ebss",
    "4:",
    "    cmp x1, x2",
    "    b.hs 5f",
    "    strb wzr, [x1], #1",
    "    b 4b",
    "5:",
    "    bl up_elf_entry",
    "1:",
    "    b 1b",
    ".size _start, . - _start",
    ".type _up_a64_fault_tramp,@function",
    "_up_a64_fault_tramp:",
    "    msr daifset, #0xf",
    "    msr spsel, #1",
    "    adrp x0, _stack_top",
    "    add x0, x0, :lo12:_stack_top",
    "    mov sp, x0",
    "    b up_a64_fault",
    ".size _up_a64_fault_tramp, . - _up_a64_fault_tramp",
    ".balign 2048",
    "_up_vbar:",
    "    .rept 16",
    "    b _up_a64_fault_tramp",
    "    .balign 128",
    "    .endr",
);
