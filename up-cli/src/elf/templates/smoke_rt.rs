// SPDX-License-Identifier: Apache-2.0
// Minimal bare-metal QEMU smoke runtime: zero `core::fmt`,
// division-free `decimal()`, non-exclusive volatile fault guard.
#![no_std]
#![no_main]

use core::cell::UnsafeCell;

// __UP_ELF_USE_CRATE__
mod arch;
mod smoke;

// Non-exclusive volatile cell: safe on MMU-off AArch64 Device-nGnRnE memory
// (zero `ldxr`/`stxr` exclusive instructions).
#[repr(transparent)]
struct VolatileU32(UnsafeCell<u32>);

unsafe impl Sync for VolatileU32 {}

impl VolatileU32 {
    const fn new(v: u32) -> Self {
        Self(UnsafeCell::new(v))
    }

    #[inline(always)]
    fn load(&self) -> u32 {
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    #[inline(always)]
    fn store(&self, v: u32) {
        unsafe { core::ptr::write_volatile(self.0.get(), v) }
    }
}

#[unsafe(no_mangle)]
static UP_ELF_IN_FAULT: VolatileU32 = VolatileU32::new(0);

#[panic_handler]
fn up_elf_panic(_: &core::panic::PanicInfo) -> ! {
    fault_exit(b"panic")
}

pub(crate) fn fault_exit(tag: &[u8]) -> ! {
    if UP_ELF_IN_FAULT.load() != 0 {
        arch::semi_exit(false);
        loop {}
    }
    UP_ELF_IN_FAULT.store(1);
    put_raw(b"UP_ELF_SMOKE_FAIL ");
    put_raw(tag);
    put_raw(b"\n");
    arch::semi_exit(false);
    loop {}
}

fn put_bytes(bytes: &[u8], sanitize: bool) {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let mut buf = [0u8; 96];
        let remaining = bytes.len().saturating_sub(offset);
        let chunk_len = if remaining < 95 { remaining } else { 95 };
        let mut idx = 0usize;
        while idx < chunk_len {
            let Some(&b) = bytes.get(offset.saturating_add(idx)) else {
                break;
            };
            let Some(dst) = buf.get_mut(idx) else {
                break;
            };
            *dst = if b == 0 || (sanitize && !(0x20..0x7f).contains(&b)) {
                b'?'
            } else {
                b
            };
            idx = idx.saturating_add(1);
        }
        if let Some(term) = buf.get_mut(idx) {
            *term = 0;
        }
        unsafe {
            arch::semi_write0(buf.as_ptr());
        }
        offset = offset.saturating_add(chunk_len);
    }
}

pub(crate) fn put_raw(bytes: &[u8]) {
    put_bytes(bytes, false);
}

// Repeated subtraction by powers of ten avoids soft-div or hardware divide
// instructions inside the bare-metal smoke runtime.
fn decimal(mut n: u32) -> ([u8; 10], usize) {
    let mut digits = [0u8; 10];
    let mut used = 0usize;
    let places = [
        1_000_000_000,
        100_000_000,
        10_000_000,
        1_000_000,
        100_000,
        10_000,
        1_000,
        100,
        10,
        1,
    ];
    for place in places {
        let mut digit = b'0';
        while n >= place {
            n -= place;
            digit = digit.saturating_add(1);
        }
        if digit != b'0' || used != 0 || place == 1 {
            let Some(slot) = digits.get_mut(used) else {
                return ([0; 10], 0);
            };
            *slot = digit;
            used = used.saturating_add(1);
        }
    }
    (digits, used)
}

fn put_num(n: u32) {
    let (digits, used) = decimal(n);
    if let Some(text) = digits.get(..used) {
        put_raw(text);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn up_elf_entry() -> ! {
    let mut passed = 0u32;
    let mut failed = 0u32;

    let mut check = |name: &'static str, ok: bool| {
        if ok {
            passed = passed.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
            put_raw(b"UP_ELF_SMOKE_FAIL ");
            put_bytes(name.as_bytes(), true);
            put_raw(b"\n");
        }
    };

    smoke::__UP_ELF_SMOKE_FN__(&mut check);

    put_raw(b"UP_ELF_SMOKE target=__UP_ELF_TARGET__ passed=");
    put_num(passed);
    put_raw(b" failed=");
    put_num(failed);
    put_raw(b" evidence=QEMU_EMULATED_ONLY\n");
    arch::semi_exit(failed == 0 && passed > 0);
    loop {}
}
