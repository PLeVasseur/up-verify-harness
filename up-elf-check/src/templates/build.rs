// SPDX-License-Identifier: Apache-2.0
// Harness-only Cargo build script template for bare-metal `up elf` images.
// Emits per-binary linker flags (`cargo:rustc-link-arg-bin=...`) so `-T<link.x>`
// NEVER enters global `RUSTFLAGS` and never busts the persistent
// `-Z build-std=core` `libcore` cache.

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let link_x = env::var_os("UP_ELF_LINK_X")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("link.x"));
    println!("cargo:rerun-if-env-changed=UP_ELF_LINK_X");
    println!("cargo:rerun-if-env-changed=UP_ELF_LINK_BINS");
    println!("cargo:rerun-if-env-changed=UP_ELF_STACK_BUDGET");
    println!("cargo:rerun-if-changed={}", link_x.display());

    let bins_raw = env::var("UP_ELF_LINK_BINS").unwrap_or_else(|_| {
        if manifest_dir.join("src/smoke_rt.rs").exists()
            || manifest_dir.join("src/bin/smoke.rs").exists()
        {
            "audit,smoke".to_owned()
        } else {
            "audit".to_owned()
        }
    });
    let stack_budget = env::var("UP_ELF_STACK_BUDGET").ok();

    for bin in bins_raw.split(',').map(str::trim).filter(|b| !b.is_empty()) {
        println!("cargo:rustc-link-arg-bin={bin}=-T{}", link_x.display());
        println!("cargo:rustc-link-arg-bin={bin}=--gc-sections");
        println!("cargo:rustc-link-arg-bin={bin}=-e_start");
        if let Some(budget) = stack_budget.as_deref() {
            println!("cargo:rustc-link-arg-bin={bin}=--defsym=__UP_ELF_STACK_BUDGET__={budget}");
        }
    }
}
