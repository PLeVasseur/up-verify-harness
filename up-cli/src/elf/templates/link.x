/* SPDX-License-Identifier: Apache-2.0 */
/* Minimal bare-metal linker script for `up elf` audit and QEMU smoke images.
 *
 * Canonical 5 bare-metal targets:
 *   thumbv7em-none-eabihf          : __ROM__=0x0        __RAM__=0x20000000 __TEXT_FILL__==0x00bf00bf
 *   armv7r-none-eabihf             : __ROM__=0x0        __RAM__=0x00400000 __TEXT_FILL__==0x00f020e3
 *   armv8r-none-eabihf             : __ROM__=0x08000000 __RAM__=0x20000000 __TEXT_FILL__==0x00f020e3
 *   riscv32imac-unknown-none-elf   : __ROM__=0x80000000 __RAM__=0x80400000 __TEXT_FILL__==0x01000100
 *   aarch64-unknown-none-softfloat : __ROM__=0x40000000 __RAM__=0x40800000 __TEXT_FILL__==0x1f2003d5
 *
 * RAM is strictly non-executable (W^X). Unwind sections are never discarded so
 * any unexpected unwind table surfaces to `up elf` static binary auditing.
 */
ENTRY(_start)

MEMORY {
  ROM (rx) : ORIGIN = __ROM__, LENGTH = 4M
  RAM (rw) : ORIGIN = __RAM__, LENGTH = 1M
}

SECTIONS {
  .vector_table ORIGIN(ROM) : {
    KEEP(*(.vector_table .vector_table.*))
  } > ROM

  .text : {
    KEEP(*(.text._start))
    *(.text .text.*)
  } > ROM __TEXT_FILL__

  .rodata : ALIGN(8) {
    *(.rodata .rodata.* .srodata .srodata.*)
  } > ROM

  .data : ALIGN(8) {
    _sdata = .;
    *(.data .data.* .sdata .sdata.*)
    _edata = .;
  } > RAM AT> ROM
  _sidata = LOADADDR(.data);

  .bss (NOLOAD) : ALIGN(8) {
    _sbss = .;
    *(.bss .bss.* .sbss .sbss.* COMMON)
    _ebss = .;
  } > RAM
}

_stack_top = ORIGIN(RAM) + LENGTH(RAM);
_stack_reserve = DEFINED(__UP_ELF_STACK_BUDGET__) ? __UP_ELF_STACK_BUDGET__ : 4096;

ASSERT((_stack_top & 15) == 0, "UP_ELF: _stack_top not 16-byte aligned");
ASSERT(
  _stack_reserve > 0 && _ebss <= _stack_top && _stack_reserve <= (_stack_top - _ebss),
  "UP_ELF: .bss + stack reserve exceeds RAM"
);
