// SPDX-License-Identifier: Apache-2.0
// Minimal RV32IMAC (`riscv32imac-unknown-none-elf`) startup, `.data`/`.bss` init,
// minimal trap vector, and 16B-aligned uncompressed fixed-immediate semihosting
// primitives.

// SAFETY: Both symbols are defined in the companion `global_asm!` block below
// with standard RV32 C ABI register arguments (`a0`/`a1`) and no Rust unwind.
unsafe extern "C" {
    fn _up_rv32_semi_write0(_op: usize, ptr: *const u8);
    fn _up_rv32_semi_exit(_op: usize, reason: usize);
}

#[inline(always)]
pub(crate) fn disable_interrupts() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    // SAFETY: Clearing `mstatus.MIE` (bit 3) and `mie` in M-mode masks all RV32
    // machine interrupts during fault teardown without touching memory or stack.
    unsafe {
        core::arch::asm!("csrci mstatus, 8", "csrw mie, zero", options(nomem, nostack));
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// # Safety
/// `ptr` must point to a valid, readable, NUL-terminated C string for the
/// duration of the synchronous RISC-V semihosting `SYS_WRITE0` call.
#[inline(never)]
pub(crate) unsafe fn semi_write0(ptr: *const u8) {
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string;
    // `_up_rv32_semi_write0` executes the aligned uncompressed semihosting sequence.
    unsafe {
        _up_rv32_semi_write0(0, ptr);
    }
}

#[inline(never)]
pub(crate) fn semi_exit(ok: bool) {
    let reason: usize = if ok { 0x20026 } else { 0x20023 };
    // SAFETY: `_up_rv32_semi_exit` takes an immediate semihosting exit reason
    // in `a1` and terminates the QEMU guest cleanly.
    unsafe {
        _up_rv32_semi_exit(0, reason);
    }
}

#[unsafe(no_mangle)]
extern "C" fn up_rv32_trap() -> ! {
    crate::fault_exit(b"fault")
}

core::arch::global_asm!(
    // 16B-aligned `.option norvc` blocks keep (li a0; slli; ebreak; srai)
    // uncompressed and within one 16 B block (never straddling a 4 KiB page).
    ".section .text._up_rv32_semi_write0,\"ax\",@progbits",
    ".global _up_rv32_semi_write0",
    ".option push",
    ".option norvc",
    ".balign 16",
    ".type _up_rv32_semi_write0,@function",
    "_up_rv32_semi_write0:",
    "    li a0, 4",
    "    slli zero, zero, 0x1f",
    "    ebreak",
    "    srai zero, zero, 7",
    ".option pop",
    "    ret",
    ".size _up_rv32_semi_write0, . - _up_rv32_semi_write0",
    ".section .text._up_rv32_semi_exit,\"ax\",@progbits",
    ".global _up_rv32_semi_exit",
    ".option push",
    ".option norvc",
    ".balign 16",
    ".type _up_rv32_semi_exit,@function",
    "_up_rv32_semi_exit:",
    "    li a0, 0x18",
    "    slli zero, zero, 0x1f",
    "    ebreak",
    "    srai zero, zero, 7",
    ".option pop",
    "    ret",
    ".size _up_rv32_semi_exit, . - _up_rv32_semi_exit",
    ".section .text._start,\"ax\",@progbits",
    ".global _start",
    ".type _start,@function",
    "_start:",
    "    .option push",
    "    .option norelax",
    "    csrw mie, zero",
    "    csrw mstatus, zero",
    "    la sp, _stack_top",
    // Clear fault reentrancy guard and install 4B-aligned Direct-mode mtvec.
    "    la t0, UP_ELF_IN_FAULT",
    "    sw zero, 0(t0)",
    "    la t0, _up_rv32_trap",
    "    csrw mtvec, t0",
    // Copy .data from ROM (_sidata) to RAM (_sdata.._edata).
    "    la t0, _sidata",
    "    la t1, _sdata",
    "    la t2, _edata",
    "2:",
    "    bgeu t1, t2, 3f",
    "    lbu t3, 0(t0)",
    "    sb t3, 0(t1)",
    "    addi t0, t0, 1",
    "    addi t1, t1, 1",
    "    j 2b",
    "3:",
    // Zero .bss (_sbss.._ebss).
    "    la t1, _sbss",
    "    la t2, _ebss",
    "4:",
    "    bgeu t1, t2, 5f",
    "    sb zero, 0(t1)",
    "    addi t1, t1, 1",
    "    j 4b",
    "5:",
    "    .option pop",
    "    call up_elf_entry",
    "1:",
    "    j 1b",
    ".size _start, . - _start",
    ".p2align 2",
    ".type _up_rv32_trap,@function",
    "_up_rv32_trap:",
    "    .option push",
    "    .option norelax",
    "    csrci mstatus, 8",
    "    csrw mie, zero",
    "    la sp, _stack_top",
    "    .option pop",
    "    tail up_rv32_trap",
    ".size _up_rv32_trap, . - _up_rv32_trap",
);
