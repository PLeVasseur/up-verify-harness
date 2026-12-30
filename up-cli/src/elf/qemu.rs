// SPDX-License-Identifier: Apache-2.0

//! Minimal 5-ISA QEMU semihosting smoke runner (`--qemu`, `QEMU_EMULATED_ONLY`).

use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::common::{
    CliError, Failure, exit_status_code, find_tool, format_cmd_failure, run_cmd_capture,
    spawn_io_err,
};
use crate::elf::targets::{QemuMachine, TargetSpec};

pub const QEMU_EVIDENCE_TAG: &str = "QEMU_EMULATED_ONLY";
pub const QEMU_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;
const RV32_CPU_PRIMARY: &str = "rv32i,m=true,a=true,c=true,zicsr=true,sv32=false";
const RV32_CPU_LEGACY: &str = "sifive-e31";
const COMMON_ARGS: &str = "-nic none -no-reboot -nodefaults -no-user-config \
    -accel tcg,thread=single -smp 1 -display none -monitor none -serial null \
    -chardev stdio,id=semi0,signal=off -semihosting-config enable=on,target=native,chardev=semi0";

#[derive(Debug, Clone)]
pub struct QemuOutcome {
    pub qemu_bin: String,
    pub passed: u32,
    pub duration_ms: u64,
    pub evidence: &'static str,
}

fn qerr(t: &str, code: &str, msg: String) -> Failure {
    Failure::new(code, msg)
        .at(t)
        .with_next(format!("up elf audit --target {t} --qemu"))
}

pub fn parse_qemu_version(output: &str) -> Option<(u32, u32)> {
    const PFX: &str = "QEMU emulator version ";
    let rest = &output[output.find(PFX)? + PFX.len()..];
    let ver = rest
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | '+' | ',' | '-'))
        .next()?;
    let mut p = ver.split('.');
    Some((p.next()?.parse().ok()?, p.next()?.parse().ok()?))
}

fn escape_qemu_opt(value: &str) -> String {
    value.replace(',', ",,")
}

/// Build deterministic QEMU argv for all 5 canonical ISAs (`mps2-an386`, `none`/Cortex-R5F,
/// `none`/Cortex-R52, `virt`/RV32, `virt`/AArch64).
pub fn build_qemu_argv(machine: QemuMachine, smoke_elf: &Path, rv32_legacy: bool) -> Vec<String> {
    let cpu = if rv32_legacy {
        RV32_CPU_LEGACY
    } else {
        RV32_CPU_PRIMARY
    };
    let head = match machine {
        QemuMachine::CortexM4 => "-machine mps2-an386 -cpu cortex-m4".into(),
        QemuMachine::CortexR5 => "-machine none -cpu cortex-r5f -m 16M".into(),
        QemuMachine::CortexR52 => "-machine none -cpu cortex-r52 -m 16M".into(),
        QemuMachine::Rv32 => format!("-machine virt -m 16M -bios none -cpu {cpu}"),
        QemuMachine::Aarch64 => {
            "-machine virt,virtualization=off,secure=off,gic-version=2 -m 16M -cpu cortex-a53"
                .into()
        }
    };
    let mut args: Vec<String> = head
        .split_whitespace()
        .chain(COMMON_ARGS.split_whitespace())
        .map(str::to_string)
        .collect();
    let elf_path = smoke_elf.display().to_string();
    match machine {
        QemuMachine::CortexR5 | QemuMachine::CortexR52 => {
            args.push("-device".into());
            args.push(format!(
                "loader,file={},cpu-num=0",
                escape_qemu_opt(&elf_path)
            ));
        }
        _ => {
            args.push("-kernel".into());
            args.push(elf_path);
        }
    }
    args
}

/// Validate `UP_ELF_SMOKE target=<t> passed=<p> failed=<f> evidence=QEMU_EMULATED_ONLY`.
pub fn parse_smoke_output(
    expected: &str,
    rc: i32,
    stdout: &str,
    stderr: &str,
) -> Result<(u32, u32), Failure> {
    let (mut fails, mut summary) = (Vec::new(), None);
    for line in stdout.lines().map(str::trim) {
        if let Some(tag) = line.strip_prefix("UP_ELF_SMOKE_FAIL ") {
            fails.push(tag.trim());
        } else if let Some(rest) = line.strip_prefix("UP_ELF_SMOKE ") {
            let kv = |k: &str| rest.split_whitespace().find_map(|p| p.strip_prefix(k));
            let p = kv("passed=").and_then(|v| v.parse::<u32>().ok());
            let f = kv("failed=").and_then(|v| v.parse::<u32>().ok());
            if let (Some(t), Some(p), Some(f), Some(e)) = (kv("target="), p, f, kv("evidence=")) {
                summary = Some((t, p, f, e));
            }
        }
    }
    if !fails.is_empty() {
        let preview = fails.iter().take(6).copied().collect::<Vec<_>>().join(", ");
        let msg = format!("QEMU {expected}: {} fail(s): {preview}", fails.len());
        return Err(qerr(expected, "QEMU_SMOKE_FAILED", msg));
    }
    let Some((tgt, passed, failed, ev)) = summary else {
        let (_, diag) = format_cmd_failure(stderr, stdout, "no output");
        let sep = if diag.contains('\n') { "\n" } else { " " };
        return Err(qerr(
            expected,
            "QEMU_SMOKE_NO_VERDICT",
            format!("QEMU {expected} rc={rc} missing summary:{sep}{diag}"),
        ));
    };
    if tgt != expected {
        let msg = format!("target `{tgt}` != `{expected}`");
        return Err(qerr(expected, "QEMU_SMOKE_TARGET_MISMATCH", msg));
    }
    if ev != QEMU_EVIDENCE_TAG {
        let msg = format!("evidence `{ev}` != `{QEMU_EVIDENCE_TAG}`");
        return Err(qerr(expected, "QEMU_SMOKE_EVIDENCE_MISMATCH", msg));
    }
    if failed != 0 || passed == 0 || rc != 0 {
        let mut msg = format!("QEMU {expected} failed (rc={rc}, passed={passed}, failed={failed})");
        if !stderr.trim().is_empty() {
            let (_, diag) = format_cmd_failure(stderr, "", "");
            if !diag.is_empty() {
                let sep = if diag.contains('\n') { "\n" } else { " " };
                msg.push_str(&format!(":{sep}{diag}"));
            }
        }
        return Err(qerr(expected, "QEMU_SMOKE_FAILED", msg));
    }
    Ok((passed, failed))
}

fn read_capped<R: Read>(mut reader: R) -> (String, bool) {
    let (mut buf, mut chunk, mut capped) = (Vec::new(), [0u8; 4096], false);
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = MAX_STREAM_BYTES.saturating_sub(buf.len()).min(n);
                buf.extend_from_slice(&chunk[..take]);
                capped |= take < n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (String::from_utf8_lossy(&buf).into_owned(), capped)
}

fn kill_child_group(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(raw) = i32::try_from(child.id())
        && let Some(pgid) = rustix::process::Pid::from_raw(raw)
    {
        let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run one timeout-bounded QEMU semihosting smoke test with `Stdio::null()` stdin.
pub fn run_qemu_smoke(
    target: &TargetSpec,
    smoke_elf: &Path,
    timeout: Duration,
) -> Result<Result<QemuOutcome, Failure>, CliError> {
    let Some(machine) = target.qemu else {
        let msg = format!("`{}` has no QEMU machine", target.triple);
        return Err(CliError::config("QEMU_UNSUPPORTED_TARGET", msg));
    };
    let bin = machine.binary();
    let hint = format!("install `{bin}` or omit `--qemu`");
    let qpath = find_tool(bin).ok_or_else(|| CliError::missing_tool(bin, hint))?;
    let rv32_legacy = machine == QemuMachine::Rv32 && {
        let mut vc = Command::new(&qpath);
        vc.arg("--version").stdin(Stdio::null());
        run_cmd_capture(&mut vc)
            .is_ok_and(|o| o.success() && parse_qemu_version(&o.stdout).is_some_and(|(m, _)| m < 9))
    };

    let started = Instant::now();
    let mut cmd = Command::new(&qpath);
    // Always bind stdin to null so `-chardev stdio` never blocks on stdin.
    cmd.args(build_qemu_argv(machine, smoke_elf, rv32_legacy))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("MIMALLOC_PURGE_DELAY");
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|e| spawn_io_err(&cmd, e))?;
    let (out_p, err_p) = (child.stdout.take(), child.stderr.take());
    let out_t = thread::spawn(move || out_p.map(read_capped));
    let err_t = thread::spawn(move || err_p.map(read_capped));
    let deadline = started + timeout.max(Duration::from_millis(100));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() >= deadline => {
                timed_out = true;
                kill_child_group(&mut child);
                break None;
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                kill_child_group(&mut child);
                break None;
            }
        }
    };
    let (stdout, out_capped) = out_t.join().ok().flatten().unwrap_or_default();
    let (stderr, err_capped) = err_t.join().ok().flatten().unwrap_or_default();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if timed_out {
        let msg = format!("QEMU timed out after {}s ({bin})", timeout.as_secs());
        return Ok(Err(
            qerr(target.triple, "QEMU_TIMEOUT", msg).with_exit_code(124)
        ));
    }
    if out_capped || err_capped {
        let stream = if out_capped { "stdout" } else { "stderr" };
        let msg = format!("QEMU exceeded {} MiB {stream} cap", MAX_STREAM_BYTES >> 20);
        return Ok(Err(qerr(target.triple, "QEMU_OUTPUT_CAPPED", msg)));
    }
    let rc = status.map_or(1, exit_status_code);
    let (passed, _) = match parse_smoke_output(target.triple, rc, &stdout, &stderr) {
        Ok(ok) => ok,
        Err(f) => return Ok(Err(f)),
    };
    Ok(Ok(QemuOutcome {
        qemu_bin: bin.into(),
        passed,
        duration_ms,
        evidence: QEMU_EVIDENCE_TAG,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_qemu_version_strings() {
        assert_eq!(
            parse_qemu_version("QEMU emulator version 10.2.1 (Debian)\n"),
            Some((10, 2))
        );
        assert_eq!(
            parse_qemu_version("QEMU emulator version 8.2.2\n"),
            Some((8, 2))
        );
        assert_eq!(parse_qemu_version("unrelated text"), None);
    }

    #[test]
    fn builds_expected_semihosting_argv_for_all_five_machines() {
        let elf = Path::new("smoke.elf");
        let arm = build_qemu_argv(QemuMachine::CortexM4, elf, false);
        assert!(arm.windows(2).any(|w| w == ["-machine", "mps2-an386"]));
        assert!(!arm.iter().any(|a| a.contains("lm3s6965evb")));
        assert!(arm.windows(2).any(|w| w == ["-cpu", "cortex-m4"]));
        assert!(arm.iter().any(|a| a.contains("enable=on,target=native")));
        assert!(arm.windows(2).any(|w| w == ["-kernel", "smoke.elf"]));

        let r5_elf = Path::new("dir,comma/smoke.elf");
        let r5 = build_qemu_argv(QemuMachine::CortexR5, r5_elf, false);
        assert!(r5.windows(2).any(|w| w == ["-machine", "none"]));
        assert!(r5.windows(2).any(|w| w == ["-cpu", "cortex-r5f"]));
        assert!(r5.windows(2).any(|w| w == ["-m", "16M"]));
        assert!(
            r5.windows(2)
                .any(|w| { w == ["-device", "loader,file=dir,,comma/smoke.elf,cpu-num=0"] })
        );
        assert!(!r5.iter().any(|a| a == "-kernel"));

        let r52 = build_qemu_argv(QemuMachine::CortexR52, r5_elf, false);
        assert!(r52.windows(2).any(|w| w == ["-machine", "none"]));
        assert!(!r52.iter().any(|a| a.contains("mps3-an536")));
        assert!(r52.windows(2).any(|w| w == ["-cpu", "cortex-r52"]));
        assert!(r52.windows(2).any(|w| w == ["-m", "16M"]));
        assert!(
            r52.windows(2)
                .any(|w| { w == ["-device", "loader,file=dir,,comma/smoke.elf,cpu-num=0"] })
        );
        assert!(!r52.iter().any(|a| a == "-kernel"));

        let rv_new = build_qemu_argv(QemuMachine::Rv32, elf, false);
        assert!(rv_new.windows(2).any(|w| w == ["-machine", "virt"]));
        assert!(rv_new.windows(2).any(|w| w == ["-cpu", RV32_CPU_PRIMARY]));
        let rv_old = build_qemu_argv(QemuMachine::Rv32, elf, true);
        assert!(rv_old.windows(2).any(|w| w == ["-cpu", RV32_CPU_LEGACY]));

        let a64 = build_qemu_argv(QemuMachine::Aarch64, elf, false);
        assert!(a64.windows(2).any(|w| w
            == [
                "-machine",
                "virt,virtualization=off,secure=off,gic-version=2"
            ]));
        assert!(a64.windows(2).any(|w| w == ["-cpu", "cortex-a53"]));
        assert!(a64.windows(2).any(|w| w == ["-kernel", "smoke.elf"]));
    }

    #[test]
    fn smoke_output_parser_accepts_clean_pass_and_rejects_failures() {
        let ok = "UP_ELF_SMOKE target=thumbv7em-none-eabihf passed=42 failed=0 evidence=QEMU_EMULATED_ONLY\n";
        assert_eq!(
            parse_smoke_output("thumbv7em-none-eabihf", 0, ok, "").unwrap(),
            (42, 0)
        );
        let zero = "UP_ELF_SMOKE target=thumbv7em-none-eabihf passed=0 failed=0 evidence=QEMU_EMULATED_ONLY\n";
        let z_err = parse_smoke_output("thumbv7em-none-eabihf", 0, zero, "").unwrap_err();
        assert_eq!(z_err.code, "QEMU_SMOKE_FAILED");
        assert_eq!(
            z_err.next_cmd.as_deref(),
            Some("up elf audit --target thumbv7em-none-eabihf --qemu")
        );
        let fail = "UP_ELF_SMOKE_FAIL uuid_parse\nUP_ELF_SMOKE target=thumbv7em-none-eabihf passed=41 failed=1 evidence=QEMU_EMULATED_ONLY\n";
        let err = parse_smoke_output("thumbv7em-none-eabihf", 1, fail, "").unwrap_err();
        assert_eq!(err.code, "QEMU_SMOKE_FAILED");
        assert!(err.message.contains("uuid_parse"));
        assert_eq!(
            parse_smoke_output("aarch64-unknown-none-softfloat", 0, ok, "")
                .unwrap_err()
                .code,
            "QEMU_SMOKE_TARGET_MISMATCH"
        );
        let no_verdict = parse_smoke_output(
            "thumbv7em-none-eabihf",
            1,
            "PANIC at guest.rs:7\nhard fault\n",
            "qemu: minor warning\n",
        )
        .unwrap_err();
        assert_eq!(no_verdict.code, "QEMU_SMOKE_NO_VERDICT");
        assert!(no_verdict.message.contains("PANIC at guest.rs:7"));
        assert!(no_verdict.message.contains("hard fault"));

        let nonzero = parse_smoke_output(
            "thumbv7em-none-eabihf",
            139,
            ok,
            "qemu: segfault in semihosting exit\n",
        )
        .unwrap_err();
        assert_eq!(nonzero.code, "QEMU_SMOKE_FAILED");
        assert!(nonzero.message.contains("rc=139"));
        assert!(
            nonzero
                .message
                .contains("qemu: segfault in semihosting exit")
        );
    }
}
