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
    let _: fn() = probe::up_audit_entry;
    probe::up_audit_entry();
}
