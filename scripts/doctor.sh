#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fast read-only workstation readiness probe for uProtocol Rust + Lean 4.
set -eu

export RUSTUP_AUTO_INSTALL=0
export ELAN_AUTO_INSTALL=0
export GIT_TERMINAL_PROMPT=0
export CARGO_NET_OFFLINE=true
export MISE_OFFLINE=1

SCRIPT_PATH="$(readlink -f -- "$0")"
SCRIPT_DIR="${SCRIPT_PATH%/*}"
HARNESS_DIR="${SCRIPT_DIR%/*}"
BOOT="${SCRIPT_DIR}/bootstrap.sh"
FULL=0
REQ_KANI=0
PRE_INSTALL=0
OK_COUNT=0
WARN=0
MISS=0
NL='
'

usage() {
  cat <<'EOF'
Usage: doctor.sh [--full] [--with-kani] [--pre-install] [--harness-dir DIR] [-h|--help]
  --full             Require Tier 2 Lean 4, Charon/Aeneas, spec cache, and QEMU tools
  --with-kani        Require kani-driver (Tier 3)
  --pre-install      Check only base host prerequisites before running bootstrap.sh
  --harness-dir DIR  Path to up-verify-harness checkout
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --full)
      FULL=1
      ;;
    --with-kani)
      REQ_KANI=1
      ;;
    --pre-install)
      PRE_INSTALL=1
      ;;
    --harness-dir)
      if [ "$#" -lt 2 ]; then
        printf 'doctor.sh: --harness-dir requires dir\n' >&2
        exit 2
      fi
      HARNESS_DIR="$2"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      printf 'doctor.sh: unknown option: %s\n' "$1" >&2
      exit 2
      ;;
  esac
  shift
done

if [ -z "${HOME:-}" ]; then
  printf 'doctor.sh: ERROR: HOME must be set\n' >&2
  exit 2
fi
if [ -d "${HARNESS_DIR}" ]; then
  HARNESS_DIR="$(readlink -f -- "${HARNESS_DIR}")"
fi

case "$(uname -m)" in
  x86_64)
    HOST=x86_64-unknown-linux-gnu
    MUSL=x86_64-unknown-linux-musl
    ;;
  aarch64 | arm64)
    HOST=aarch64-unknown-linux-gnu
    MUSL=aarch64-unknown-linux-musl
    ;;
  *)
    HOST=unknown
    MUSL=unknown
    ;;
esac

XDG_DATA="${XDG_DATA_HOME:-${HOME}/.local/share}"
XDG_CONFIG="${XDG_CONFIG_HOME:-${HOME}/.config}"
LOCAL_BIN="${XDG_BIN_HOME:-${HOME}/.local/bin}"
RUSTUP_DIR="${RUSTUP_HOME:-${HOME}/.rustup}"
CARGO_BIN="${CARGO_HOME:-${HOME}/.cargo}/bin"
UP_DATA="${XDG_DATA}/up"

LEAN_TC="leanprover/lean4:v4.36.0"
SPEC_PIN="${HARNESS_DIR}/registry/SPEC_PIN.json"
if [ -f "${SPEC_PIN}" ] && command -v jq >/dev/null 2>&1; then
  pin_tc="$(jq -r '.lean_toolchain // empty' "${SPEC_PIN}" 2>/dev/null)" || pin_tc=""
  if [ -n "${pin_tc}" ]; then
    LEAN_TC="${pin_tc}"
  fi
fi
LEAN_VER="${LEAN_TC##*:}"
LEAN_KEY="$(printf '%s' "${LEAN_TC}" | sed 's|/|--|g; s|:|---|g')"
LEAN_BIN="${ELAN_HOME:-${HOME}/.elan}/toolchains/${LEAN_KEY}/bin"
KANI_BIN="${KANI_HOME:-${HOME}/.kani}/kani-0.69.0/bin"

ORIG_PATH="${PATH:-}"
PATH="${UP_DATA}/bin:${LOCAL_BIN}:${UP_DATA}/toolchains/up/bin:${CARGO_BIN}:${LEAN_BIN}:${KANI_BIN}:${PATH}"
export PATH

ok() {
  OK_COUNT=$((OK_COUNT + 1))
  printf '[OK]   %-22s %s\n' "$1" "$2"
}

info() {
  printf '[INFO] %-22s %s\n' "$1" "$2"
}

miss() {
  if [ "$3" -eq 1 ]; then
    MISS=$((MISS + 1))
    tag=MISS
  else
    WARN=$((WARN + 1))
    tag=WARN
  fi
  printf '[%-4s] %-22s %s | fix: %s\n' "${tag}" "$1" "$2" "$4"
}

chk() {
  if found="$(command -v "$1" 2>/dev/null)" && [ -f "${found}" ] && [ -x "${found}" ]; then
    ok "$1" "${found}"
  else
    miss "$1" "not found" "$2" "$3"
  fi
}

if [ "${PRE_INSTALL}" -eq 1 ]; then
  for bin in git cc jq tar zstd sha256sum; do
    chk "${bin}" 1 "install ${bin}"
  done
  chk curl 0 "install curl (needed for online bootstrap; optional with --mirror)"
  printf 'doctor: OK=%d WARN=%d MISS=%d\n' "${OK_COUNT}" "${WARN}" "${MISS}"
  [ "${MISS}" -eq 0 ]
  exit $?
fi

check_opt_toml() {
  label="$1"
  cfg="$2"
  kind="$3"
  hint="$4"
  if [ -L "${cfg}" ] && [ ! -e "${cfg}" ]; then
    miss "${label}" "dangling symlink: ${cfg}" 1 "rm -f ${cfg} or fix target"
  elif [ ! -e "${cfg}" ]; then
    info "${label}" "optional (not configured; to enable: ${hint})"
  elif [ ! -f "${cfg}" ] || [ ! -r "${cfg}" ]; then
    miss "${label}" "unreadable config: ${cfg}" 1 "check permissions on ${cfg}"
  elif command -v taplo >/dev/null 2>&1; then
    if taplo check -- "${cfg}" >/dev/null 2>&1; then
      ok "${label}" "${cfg}"
    else
      miss "${label}" "invalid TOML syntax: ${cfg}" 1 "fix TOML syntax in ${cfg}"
    fi
  elif command -v up >/dev/null 2>&1 && [ "${kind}" = "pool" ]; then
    exit_code=0
    up slot --config "${cfg}" -- true >/dev/null 2>&1 || exit_code=$?
    if [ "${exit_code}" -eq 0 ] || [ "${exit_code}" -eq 75 ]; then
      ok "${label}" "${cfg}"
    else
      miss "${label}" "invalid pool.toml: ${cfg}" 1 \
        "fix ${cfg} (see ${HARNESS_DIR}/config/pool.example.toml)"
    fi
  elif command -v up >/dev/null 2>&1 && [ "${kind}" = "guard" ]; then
    exit_code=0
    up git-hook --config "${cfg}" commit-msg /dev/null >/dev/null 2>&1 || exit_code=$?
    if [ "${exit_code}" -ne 2 ]; then
      ok "${label}" "${cfg}"
    else
      miss "${label}" "invalid git-guard.toml: ${cfg}" 1 \
        "fix ${cfg} (see ${HARNESS_DIR}/config/git-guard.example.toml)"
    fi
  else
    miss "${label}" "cannot validate TOML without taplo or up: ${cfg}" 0 "${BOOT} --tier 1"
  fi
}

check_rust() {
  toolchain="$1"
  req="$2"
  fix_tier="$3"
  shift 3
  cfile="${RUSTUP_DIR}/toolchains/${toolchain}-${HOST}/lib/rustlib/components"
  if [ ! -r "${cfile}" ]; then
    cfile="${RUSTUP_DIR}/toolchains/${toolchain}/lib/rustlib/components"
  fi
  if [ ! -r "${cfile}" ]; then
    msg="rustup not found"
    if command -v rustup >/dev/null 2>&1; then
      msg="toolchain not installed"
    fi
    miss "rust +${toolchain}" "${msg}" "${req}" "${BOOT} --tier ${fix_tier}"
    return 0
  fi
  data="${NL}"
  while IFS= read -r line || [ -n "${line}" ]; do
    data="${data}${line}${NL}"
  done <"${cfile}"
  missing_targets=""
  missing_comps=""
  for item in "$@"; do
    case "${item}" in
      c:*)
        comp="${item#c:}"
        case "${data}" in
          *"${NL}${comp}${NL}"* | *"${NL}${comp}-"*)
            ;;
          *)
            missing_comps="${missing_comps:+${missing_comps} }${comp}"
            ;;
        esac
        ;;
      *)
        case "${data}" in
          *"${NL}rust-std-${item}${NL}"*)
            ;;
          *)
            missing_targets="${missing_targets:+${missing_targets} }${item}"
            ;;
        esac
        ;;
    esac
  done
  if [ -n "${missing_targets}" ] || [ -n "${missing_comps}" ]; then
    detail=""
    if [ -n "${missing_targets}" ]; then
      detail="missing targets: ${missing_targets}"
    fi
    if [ -n "${missing_comps}" ]; then
      detail="${detail:+${detail}; }missing components: ${missing_comps}"
    fi
    miss "rust +${toolchain}" "${detail}" "${req}" "${BOOT} --tier ${fix_tier}"
  else
    ok "rust +${toolchain}" "${cfile%/lib/rustlib/components}"
  fi
}

up_bin_dir="${UP_DATA}/bin"
up_bin_real="$(readlink -f -- "${up_bin_dir}" 2>/dev/null || printf '%s' "${up_bin_dir}")"
case ":${ORIG_PATH}:" in
  *":${up_bin_dir}:"* | *":${up_bin_real}:"*)
    ok "PATH" "${up_bin_dir}"
    ;;
  *)
    miss "PATH" "${up_bin_dir} not on PATH" 0 "export PATH=\"${up_bin_dir}:\$PATH\""
    ;;
esac

check_rust 1.100.1 1 0 c:rustfmt c:clippy c:llvm-tools c:rust-src \
  "${MUSL}" i686-unknown-linux-gnu powerpc-unknown-linux-gnu
check_rust 1.88.0 1 0 c:rustfmt c:clippy
check_rust nightly-2026-12-01 "${FULL}" 0 c:miri c:rust-src
check_rust nightly-2026-11-25 "${FULL}" 2 c:rustc-dev c:llvm-tools c:rust-src

for bin in git cc jq tar zstd sha256sum; do
  chk "${bin}" 1 "install ${bin}"
done
chk curl 0 "install curl (needed for online bootstrap; optional with --mirror)"
chk up 1 "${BOOT} --tier 0"

if [ -n "${UP_CONFIG_DIR:-}" ] && [ ! -d "${UP_CONFIG_DIR}" ]; then
  miss "UP_CONFIG_DIR" "directory not found: ${UP_CONFIG_DIR}" 1 \
    "unset UP_CONFIG_DIR or create ${UP_CONFIG_DIR}"
else
  cfg_found=""
  for cfg_dir in "${UP_CONFIG_DIR:-}" "${UP_DATA}/config" "${HARNESS_DIR}/config"; do
    if [ -n "${cfg_dir}" ] && [ -f "${cfg_dir}/deny-safety.toml" ]; then
      cfg_found="${cfg_dir}/deny-safety.toml"
      break
    fi
  done
  if [ -n "${cfg_found}" ]; then
    ok "deny-safety.toml" "${cfg_found}"
  else
    miss "deny-safety.toml" "missing deny-safety.toml in XDG/harness config" 1 "${BOOT} --tier 0"
  fi
fi

guard_cfg="${UP_GIT_GUARD_CONFIG:-${XDG_CONFIG}/up/git-guard.toml}"
check_opt_toml "git-guard.toml" "${guard_cfg}" guard \
  "mkdir -p ${guard_cfg%/*} && cp ${HARNESS_DIR}/config/git-guard.example.toml ${guard_cfg}"
pool_cfg="${UP_POOL_CONFIG:-${XDG_CONFIG}/up/pool.toml}"
check_opt_toml "pool.toml" "${pool_cfg}" pool \
  "mkdir -p ${pool_cfg%/*} && cp ${HARNESS_DIR}/config/pool.example.toml ${pool_cfg}"

for bin in mise just shellcheck taplo cargo-nextest cargo-hack cargo-deny cargo-machete; do
  chk "${bin}" 1 "${BOOT} --tier 1"
done

if [ -x "${LEAN_BIN}/lean" ] && [ -x "${LEAN_BIN}/lake" ]; then
  ok "lean ${LEAN_VER}" "${LEAN_BIN}"
else
  miss "lean ${LEAN_VER}" "missing ${LEAN_BIN}/{lean,lake}" "${FULL}" "${BOOT} --tier 2"
fi
for bin in leanexport up-lean-check charon aeneas nanoda_bin; do
  chk "${bin}" "${FULL}" "${BOOT} --tier 2"
done

pkgs_dir="${UP_LAKE_PACKAGES_DIR:-${UP_DATA}/lean-packages-${LEAN_VER}}"
if [ -d "${pkgs_dir}/mathlib" ]; then
  ok "lean-packages-${LEAN_VER}" "${pkgs_dir}"
else
  miss "lean-packages-${LEAN_VER}" "missing ${pkgs_dir}/mathlib" "${FULL}" "${BOOT} --tier 2"
fi

spec_dir="${UP_SPEC_DIR:-${UP_DATA}/current/spec}"
if [ -f "${spec_dir}/.lake/build/lib/lean/UPProtocol.olean" ] ||
  [ -f "${spec_dir}/.lake/build/lib/lean/UPProtocol/Spec/Prelude.olean" ]; then
  ok "spec-cache" "${spec_dir}"
else
  miss "spec-cache" "missing prebuilt .olean cache (${spec_dir})" "${FULL}" "${BOOT} --tier 2"
fi

chk kani-driver "${REQ_KANI}" "${BOOT} --with-kani"
for qbin in qemu-system-arm qemu-system-riscv32 qemu-system-aarch64; do
  chk "${qbin}" "${FULL}" "install ${qbin}"
done

printf 'doctor: OK=%d WARN=%d MISS=%d\n' "${OK_COUNT}" "${WARN}" "${MISS}"
if [ "${MISS}" -gt 0 ]; then
  next_tier=1
  if [ "${FULL}" -eq 1 ]; then
    next_tier=2
  fi
  next_cmd="${BOOT} --tier ${next_tier}"
  if [ "${REQ_KANI}" -eq 1 ]; then
    next_cmd="${next_cmd} --with-kani"
  fi
  printf 'next: %s\n' "${next_cmd}"
fi
[ "${MISS}" -eq 0 ]
