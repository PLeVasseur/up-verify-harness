// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

// __UP_ELF_USE_CRATE__
mod probe;

#[panic_handler]
fn up_elf_panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    probe::__UP_ELF_PROBE_FN__();
}
