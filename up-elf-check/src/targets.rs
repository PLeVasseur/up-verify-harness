// SPDX-License-Identifier: Apache-2.0

//! Canonical 5 bare-metal target specifications for `up elf` (ordered LPT QEMU-first).

use std::collections::BTreeSet;

use crate::CliError;

pub const EM_ARM: u16 = 40;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;
pub const DEFAULT_ROM_LEN: u64 = 4 * 1024 * 1024;
pub const DEFAULT_RAM_LEN: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Isa {
    Thumb2,
    Arm,
    Rv32Imac,
    AArch64,
}

impl Isa {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Thumb2 => "thumb2",
            Self::Arm => "arm",
            Self::Rv32Imac => "riscv32",
            Self::AArch64 => "aarch64",
        }
    }
    pub const fn is_arm_family(self) -> bool {
        matches!(self, Self::Thumb2 | Self::Arm)
    }
    pub const fn elf_class(self) -> u8 {
        match self {
            Self::AArch64 => 64,
            _ => 32,
        }
    }
    pub const fn e_machine(self) -> u16 {
        match self {
            Self::Thumb2 | Self::Arm => EM_ARM,
            Self::Rv32Imac => EM_RISCV,
            Self::AArch64 => EM_AARCH64,
        }
    }
    pub const fn abi_align(self) -> u64 {
        if self.is_arm_family() { 8 } else { 16 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QemuMachine {
    CortexM4,
    CortexR5,
    CortexR52,
    Rv32,
    Aarch64,
}

impl QemuMachine {
    pub const fn binary(self) -> &'static str {
        match self {
            Self::CortexM4 | Self::CortexR5 | Self::CortexR52 => "qemu-system-arm",
            Self::Rv32 => "qemu-system-riscv32",
            Self::Aarch64 => "qemu-system-aarch64",
        }
    }
}

/// Canonical bare-metal target specification (zero deprecated target-feature flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetSpec {
    pub triple: &'static str,
    pub isa: Isa,
    pub rom_origin: u64,
    pub ram_origin: u64,
    pub text_fill: &'static str,
    pub irq_reserve: u64,
    pub qemu: Option<QemuMachine>,
}

/// Canonical 5 bare-metal targets ordered LPT QEMU-first for parallel execution.
pub const TARGETS: &[TargetSpec] = &[
    TargetSpec {
        triple: "thumbv7em-none-eabihf",
        isa: Isa::Thumb2,
        rom_origin: 0x0,
        ram_origin: 0x2000_0000,
        text_fill: "=0x00bf00bf",
        irq_reserve: 108,
        qemu: Some(QemuMachine::CortexM4),
    },
    TargetSpec {
        triple: "riscv32imac-unknown-none-elf",
        isa: Isa::Rv32Imac,
        rom_origin: 0x8000_0000,
        ram_origin: 0x8040_0000,
        text_fill: "=0x01000100",
        irq_reserve: 144,
        qemu: Some(QemuMachine::Rv32),
    },
    TargetSpec {
        triple: "aarch64-unknown-none-softfloat",
        isa: Isa::AArch64,
        rom_origin: 0x4000_0000,
        ram_origin: 0x4080_0000,
        text_fill: "=0x1f2003d5",
        irq_reserve: 272,
        qemu: Some(QemuMachine::Aarch64),
    },
    TargetSpec {
        triple: "armv7r-none-eabihf",
        isa: Isa::Arm,
        rom_origin: 0x0,
        ram_origin: 0x0040_0000,
        text_fill: "=0x00f020e3",
        irq_reserve: 160,
        qemu: Some(QemuMachine::CortexR5),
    },
    TargetSpec {
        triple: "armv8r-none-eabihf",
        isa: Isa::Arm,
        rom_origin: 0x0,
        ram_origin: 0x0040_0000,
        text_fill: "=0x00f020e3",
        irq_reserve: 160,
        qemu: Some(QemuMachine::CortexR52),
    },
];

pub fn find_target(triple: &str) -> Option<&'static TargetSpec> {
    TARGETS.iter().find(|t| t.triple == triple)
}

pub fn resolve_targets(requested: &[String]) -> Result<Vec<&'static TargetSpec>, CliError> {
    if requested.is_empty() {
        return Ok(TARGETS.iter().collect());
    }
    let (mut all, mut chosen, mut seen) = (false, Vec::new(), BTreeSet::new());
    for tok in requested.iter().flat_map(|e| e.split(',')).map(str::trim) {
        if tok.is_empty() {
            return Err(CliError::usage(
                "empty `--target`",
                "up-elf-check audit --help",
            ));
        }
        if tok == "all" {
            all = true;
            continue;
        }
        let Some(s) = find_target(tok) else {
            let v: Vec<_> = TARGETS.iter().map(|t| t.triple).collect();
            let msg = format!(
                "unknown target `{tok}` (expected `all` or: {})",
                v.join(", ")
            );
            return Err(CliError::usage(msg, "up-elf-check audit --help"));
        };
        if seen.insert(s.triple) {
            chosen.push(s);
        }
    }
    Ok(if all {
        TARGETS.iter().collect()
    } else {
        chosen
    })
}

pub fn infer_target_for_elf(
    elf_class: u8,
    e_machine: u16,
    arm_profile: Option<char>,
    arm_cpu_arch: Option<u64>,
) -> Option<&'static TargetSpec> {
    match (elf_class, e_machine) {
        (32, EM_ARM) if arm_profile == Some('R') && arm_cpu_arch == Some(15) => {
            find_target("armv8r-none-eabihf")
        }
        (32, EM_ARM) if arm_profile == Some('R') => find_target("armv7r-none-eabihf"),
        (32, EM_ARM) => find_target("thumbv7em-none-eabihf"),
        (32, EM_RISCV) => find_target("riscv32imac-unknown-none-elf"),
        (64, EM_AARCH64) => find_target("aarch64-unknown-none-softfloat"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_targets_match_irq_reserves_and_lpt_order() {
        assert_eq!(TARGETS.len(), 5);
        assert_eq!(
            find_target("thumbv7em-none-eabihf").unwrap().irq_reserve,
            108
        );
        assert_eq!(find_target("armv7r-none-eabihf").unwrap().irq_reserve, 160);
        assert_eq!(find_target("armv8r-none-eabihf").unwrap().irq_reserve, 160);
        assert_eq!(
            find_target("riscv32imac-unknown-none-elf")
                .unwrap()
                .irq_reserve,
            144
        );
        assert_eq!(
            find_target("aarch64-unknown-none-softfloat")
                .unwrap()
                .irq_reserve,
            272
        );
        assert!(TARGETS.iter().all(|t| t.qemu.is_some()));
        let r5 = find_target("armv7r-none-eabihf").unwrap();
        assert_eq!((r5.rom_origin, r5.ram_origin), (0x0, 0x0040_0000));
        assert_eq!(r5.qemu, Some(QemuMachine::CortexR5));
        assert_eq!(QemuMachine::CortexR5.binary(), "qemu-system-arm");
        let r52 = find_target("armv8r-none-eabihf").unwrap();
        assert_eq!((r52.rom_origin, r52.ram_origin), (0x0, 0x0040_0000));
        assert_eq!(r52.qemu, Some(QemuMachine::CortexR52));
        assert_eq!(QemuMachine::CortexR52.binary(), "qemu-system-arm");
    }

    #[test]
    fn resolve_targets_handles_default_all_subset_and_rejects_unknown() {
        assert_eq!(resolve_targets(&[]).unwrap().len(), 5);
        assert_eq!(resolve_targets(&["all".to_string()]).unwrap().len(), 5);
        let sub = resolve_targets(&[
            "thumbv7em-none-eabihf".into(),
            "aarch64-unknown-none-softfloat,thumbv7em-none-eabihf".into(),
        ])
        .unwrap();
        let names: Vec<&str> = sub.iter().map(|t| t.triple).collect();
        assert_eq!(
            names,
            vec!["thumbv7em-none-eabihf", "aarch64-unknown-none-softfloat"]
        );
        let err = resolve_targets(&["x86_64-unknown-linux-gnu".into()]).unwrap_err();
        assert_eq!((err.exit_code, err.failure.code.as_str()), (2, "CLI_USAGE"));
        assert_eq!(
            err.failure.next_cmd.as_deref(),
            Some("up-elf-check audit --help")
        );
        assert_eq!(
            resolve_targets(&["all".into(), "bogus".into()])
                .unwrap_err()
                .exit_code,
            2
        );
    }

    #[test]
    fn infer_target_maps_elf_headers_cleanly() {
        assert_eq!(
            infer_target_for_elf(32, EM_ARM, Some('M'), Some(13)).map(|t| t.triple),
            Some("thumbv7em-none-eabihf")
        );
        assert_eq!(
            infer_target_for_elf(32, EM_ARM, Some('R'), Some(10)).map(|t| t.triple),
            Some("armv7r-none-eabihf")
        );
        assert_eq!(
            infer_target_for_elf(32, EM_ARM, Some('R'), Some(15)).map(|t| t.triple),
            Some("armv8r-none-eabihf")
        );
        assert_eq!(
            infer_target_for_elf(32, EM_RISCV, None, None).map(|t| t.triple),
            Some("riscv32imac-unknown-none-elf")
        );
        assert_eq!(
            infer_target_for_elf(64, EM_AARCH64, None, None).map(|t| t.triple),
            Some("aarch64-unknown-none-softfloat")
        );
        assert!(infer_target_for_elf(64, 62, None, None).is_none());
    }
}
