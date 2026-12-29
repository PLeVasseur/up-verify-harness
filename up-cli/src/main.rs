// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! Thin binary entrypoint for the `up` CLI.

use std::process::ExitCode;

fn main() -> ExitCode {
    let code = up_cli::run_from_args(std::env::args_os());
    let byte = u8::try_from(code).unwrap_or(1);
    ExitCode::from(byte)
}
