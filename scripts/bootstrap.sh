#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# POSIX bootstrap for uProtocol Rust + Lean 4 verification workstations.
set -eu

RUST_ED2024=1.100.1
RUST_MSRV=1.88.0
RUST_NIGHTLY=nightly-2026-12-01
RUST_CHARON=nightly-2026-11-25
KANI_VER=0.69.0
UP_VER=v2.0.0
MISE_MIN_VER=2026.12.18
AENEAS_UPSTREAM_BASE="https://github.com/AeneasVerif/aeneas/releases/download/nightly-2026.12.21-6aaefc2"
DEFAULT_RELEASE_BASE="https://github.com/eclipse-uprotocol/up-verify-harness/releases/download/${UP_VER}"

TIER=1
MIRROR=""
WITH_KANI=0
DRY_RUN=0
SKIP_TIER0=0
SKIP_TIER1=0
SET_DEFAULTS=0
LINK_LOCAL_BIN=0
TMP_DIR=""
STAGE=""
ARC=""

UP_RELEASE_BASE="${UP_RELEASE_BASE:-${DEFAULT_RELEASE_BASE}}"
UP_RELEASE_BASE="${UP_RELEASE_BASE%/}"
UP_SPEC_RELEASE_BASE="${UP_SPEC_RELEASE_BASE:-}"
UP_SPEC_RELEASE_BASE="${UP_SPEC_RELEASE_BASE%/}"
UP_SPEC_DIR="${UP_SPEC_DIR:-}"
UP_SPEC_DIR="${UP_SPEC_DIR%/}"
UP_LAKE_PACKAGES_DIR="${UP_LAKE_PACKAGES_DIR:-}"
UP_LAKE_PACKAGES_DIR="${UP_LAKE_PACKAGES_DIR%/}"

REL_VER="${UP_RELEASE_BASE##*/}"
case "${REL_VER}" in
  v[0-9]*[!A-Za-z0-9._-]*)
    REL_VER="${UP_VER}"
    ;;
  v[0-9]*)
    ;;
  *)
    REL_VER="${UP_VER}"
    ;;
esac

SCRIPT_PATH="$(readlink -f -- "$0")"
SCRIPT_DIR="${SCRIPT_PATH%/*}"
HARNESS_DIR="${SCRIPT_DIR%/*}"

die() {
  printf 'bootstrap.sh: ERROR: %s\n' "$1" >&2
  exit "${2:-1}"
}

usage() {
  cat <<EOF
Usage: bootstrap.sh [--tier 0|1|2|3|all] [--mirror|--offline-mirror DIR]
                    [--with-kani] [--skip-tier0] [--skip-tier1]
                    [--set-defaults] [--link-local-bin]
                    [--harness-dir DIR] [--dry-run] [-h|--help]
Tiers (default: 1): 0=configs+Rust+up  1=+mise/CLI tools  2|all=+Lean/Aeneas/spec  3=+Kani (${KANI_VER})
Options: --mirror/--offline-mirror DIR (strict offline), --with-kani, --skip-tier0, --skip-tier1,
  --set-defaults (overwrite rustup/elan defaults), --link-local-bin (also link shims to ~/.local/bin),
  --harness-dir DIR (default: ${HARNESS_DIR}), --dry-run (validate without writing \$HOME).
Env: UP_RELEASE_BASE, UP_SPEC_RELEASE_BASE, UP_SPEC_PIN, UP_SPEC_DIR, UP_LAKE_PACKAGES_DIR.
EOF
}

rm_rw() {
  [ -n "$1" ] || return 0
  if [ -d "$1" ] && [ ! -L "$1" ]; then
    chmod -R u+w -- "$1" 2>/dev/null || :
  fi
  rm -rf -- "$1"
}

cleanup() {
  rm_rw "${STAGE}"
  rm_rw "${TMP_DIR}"
}

trap cleanup EXIT INT TERM

while [ "$#" -gt 0 ]; do
  case "$1" in
    --tier)
      [ "$#" -ge 2 ] || die "--tier requires value" 2
      TIER="$2"
      shift
      ;;
    --mirror | --offline-mirror)
      [ "$#" -ge 2 ] || die "$1 requires dir" 2
      MIRROR="$2"
      shift
      ;;
    --harness-dir)
      [ "$#" -ge 2 ] || die "--harness-dir requires dir" 2
      HARNESS_DIR="$2"
      shift
      ;;
    --with-kani)
      WITH_KANI=1
      ;;
    --skip-tier0)
      SKIP_TIER0=1
      ;;
    --skip-tier1)
      SKIP_TIER1=1
      ;;
    --set-defaults)
      SET_DEFAULTS=1
      ;;
    --link-local-bin)
      LINK_LOCAL_BIN=1
      ;;
    --dry-run)
      DRY_RUN=1
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1" 2
      ;;
  esac
  shift
done

[ -n "${HOME:-}" ] || die "HOME must be set" 2

NEED_TIER1=0
NEED_TIER2=0
case "${TIER}" in
  0)
    ;;
  1)
    NEED_TIER1=1
    ;;
  2 | all)
    NEED_TIER1=1
    NEED_TIER2=1
    ;;
  3)
    NEED_TIER1=1
    NEED_TIER2=1
    WITH_KANI=1
    ;;
  *)
    die "bad --tier: ${TIER}" 2
    ;;
esac

[ -d "${HARNESS_DIR}" ] || die "harness dir not found: ${HARNESS_DIR}" 2
HARNESS_DIR="$(readlink -f -- "${HARNESS_DIR}")"
[ "$(uname -s)" = "Linux" ] || die "Linux only (use a Linux container on macOS/Windows)" 2

case "$(uname -m)" in
  x86_64)
    TRIPLE=x86_64-unknown-linux-gnu
    MUSL=x86_64-unknown-linux-musl
    MARCH=x64
    AARCH=x86_64
    RSHA=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
    MSHA=fb85ca19c97b380c478f422ae12cdcfa2d3e9eab474f77d680f1fb45969a8ce2
    ESHA=797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4
    ASHA=95f26748677273e24d451bc9e2e02367343121b0a6011b6f842f9f166b40ee97
    ;;
  aarch64 | arm64)
    TRIPLE=aarch64-unknown-linux-gnu
    MUSL=aarch64-unknown-linux-musl
    MARCH=arm64
    AARCH=aarch64
    RSHA=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125
    MSHA=1e267ea95f1f0e93cf4f6680ab571056137983e46086ad7ead94c2e4fa191c15
    ESHA=bcbd317af7c5b6a14c55cbaa601045f4bd2513ec36ae38cc0764bd894e270695
    ASHA=aef707d18c55927b5fc3f9bcf9b5f4d996827d8fbc97d18e3f446af4c4c7db77
    ;;
  *)
    die "unsupported arch: $(uname -m)" 2
    ;;
esac

for req in git cc jq tar zstd sha256sum sed grep; do
  command -v "${req}" >/dev/null 2>&1 || die "missing prereq: ${req}" 1
done

if [ -z "${MIRROR}" ]; then
  command -v curl >/dev/null 2>&1 || die "missing prereq: curl" 1
else
  [ -d "${MIRROR}" ] || die "mirror dir not found: ${MIRROR}" 2
  MIRROR="$(readlink -f -- "${MIRROR}")"
  [ -f "${MIRROR}/SHA256SUMS" ] || die "missing ${MIRROR}/SHA256SUMS" 1
  if ! (cd "${MIRROR}" && sha256sum -c --strict --quiet SHA256SUMS); then
    die "mirror SHA256SUMS verification failed: ${MIRROR}/SHA256SUMS" 1
  fi
  export MISE_OFFLINE=1
  export CARGO_NET_OFFLINE=true
  export RUSTUP_AUTO_INSTALL=0
  export ELAN_AUTO_INSTALL=0
fi

SPEC_PIN=""
SPEC_SHA12=""
LEAN_TC=""
LEAN_VER=""
LEAN_KEY=""
SPEC_UPSTREAM_BASE=""
SPEC_RELEASE_BASE=""
if [ "${NEED_TIER2}" -eq 1 ]; then
  if [ -n "${UP_SPEC_PIN:-}" ]; then
    SPEC_PIN="${UP_SPEC_PIN}"
  elif [ -n "${REPO_DIR:-}" ] && [ -f "${REPO_DIR}/proofs/SPEC_PIN.json" ]; then
    SPEC_PIN="${REPO_DIR}/proofs/SPEC_PIN.json"
  else
    SPEC_PIN="${HARNESS_DIR}/registry/SPEC_PIN.json"
  fi
  [ -f "${SPEC_PIN}" ] || die "missing ${SPEC_PIN}" 1
  pin_info="$(jq -er '[(.commit[0:12] | select(type == "string" and test("^[0-9a-fA-F]{12}$"))),
    (.lean_toolchain // "leanprover/lean4:v4.36.0"),
    (.repo // "https://github.com/eclipse-uprotocol/up-spec-lean4"),
    (.tag // "")] | @tsv' "${SPEC_PIN}")" || die "invalid SPEC_PIN.json: ${SPEC_PIN}" 1
  IFS="$(printf '\t')" read -r SPEC_SHA12 LEAN_TC SPEC_REPO SPEC_TAG <<EOF
${pin_info}
EOF
  SPEC_REPO="${SPEC_REPO%/}"
  SPEC_REPO="${SPEC_REPO%.git}"
  case "${SPEC_REPO}" in
    https://*/*)
      ;;
    *)
      die "invalid SPEC_PIN.json repo: ${SPEC_REPO}" 1
      ;;
  esac
  if [ -n "${SPEC_TAG}" ]; then
    SPEC_UPSTREAM_BASE="${SPEC_REPO}/releases/download/${SPEC_TAG}"
  fi
  if [ -n "${UP_SPEC_RELEASE_BASE}" ]; then
    SPEC_RELEASE_BASE="${UP_SPEC_RELEASE_BASE}"
  elif [ -n "${SPEC_TAG}" ]; then
    case "${UP_RELEASE_BASE}" in
      https://github.com/*/up-verify-harness/releases/download/*)
        spec_org="${UP_RELEASE_BASE#https://github.com/}"
        spec_org="${spec_org%%/up-verify-harness/releases/download/*}"
        SPEC_RELEASE_BASE="https://github.com/${spec_org}/up-spec-lean4/releases/download/${SPEC_TAG}"
        ;;
      *)
        SPEC_RELEASE_BASE="${SPEC_UPSTREAM_BASE}"
        ;;
    esac
  fi
  LEAN_VER="${LEAN_TC##*:}"
  LEAN_KEY="$(printf '%s' "${LEAN_TC}" | sed 's|/|--|g; s|:|---|g')"
fi

XDG_DATA="${XDG_DATA_HOME:-${HOME}/.local/share}"
XDG_CACHE="${XDG_CACHE_HOME:-${HOME}/.cache}"
LOCAL_BIN="${XDG_BIN_HOME:-${HOME}/.local/bin}"
RUSTUP_DIR="${RUSTUP_HOME:-${HOME}/.rustup}"
CARGO_DIR="${CARGO_HOME:-${HOME}/.cargo}"
ELAN_DIR="${ELAN_HOME:-${HOME}/.elan}"
UP_DATA="${XDG_DATA}/up"

if [ "${DRY_RUN}" -eq 1 ]; then
  printf '[DRY-RUN] tier=%s arch=%s (%s) mirror=%s harness=%s release_base=%s\n' \
    "${TIER}" "${TRIPLE}" "${MUSL}" "${MIRROR:-none}" "${HARNESS_DIR}" "${UP_RELEASE_BASE}"
  if [ "${SKIP_TIER0}" -eq 0 ]; then
    printf '[DRY-RUN] tier-0: config -> %s/config, SPEC_PIN.json -> %s/registry, ' \
      "${UP_DATA}" "${UP_DATA}"
    printf 'Rust (%s, %s, %s), up -> %s/bin/up\n' \
      "${RUST_ED2024}" "${RUST_MSRV}" "${RUST_NIGHTLY}" "${UP_DATA}"
  fi
  if [ "${NEED_TIER1}" -eq 1 ] && [ "${SKIP_TIER1}" -eq 0 ]; then
    printf '[DRY-RUN] tier-1: mise + locked CLI tools -> %s/bin (link-local-bin=%s)\n' \
      "${UP_DATA}" "${LINK_LOCAL_BIN}"
  fi
  if [ "${NEED_TIER2}" -eq 1 ]; then
    printf '[DRY-RUN] tier-2: Charon %s, Lean %s (pin=%s, spec_base=%s), ' \
      "${RUST_CHARON}" "${LEAN_TC}" "${SPEC_PIN}" "${SPEC_RELEASE_BASE:-none}"
    printf 'nanoda_bin, up-lean-check, aeneas, pkgs=%s, spec=%s\n' \
      "${UP_LAKE_PACKAGES_DIR:-${UP_DATA}/lean-packages-${LEAN_VER}}" \
      "${UP_SPEC_DIR:-${XDG_CACHE}/up/spec-${SPEC_SHA12}}"
  fi
  if [ "${WITH_KANI}" -eq 1 ]; then
    printf '[DRY-RUN] tier-3: kani-driver %s -> %s/kani-%s\n' \
      "${KANI_VER}" "${KANI_HOME:-${HOME}/.kani}" "${KANI_VER}"
  fi
  exit 0
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/up-bootstrap.XXXXXXXX")"
export PATH="${UP_DATA}/bin:${LOCAL_BIN}:${UP_DATA}/toolchains/up/bin:${CARGO_DIR}/bin:${ELAN_DIR}/bin:${PATH}"
UP_DATA_REAL="${UP_DATA}"

expose() {
  [ -x "$1" ] || die "expected binary missing: $1" 1
  ex_shim="${UP_DATA}/bin/$2"
  if [ "$1" != "${ex_shim}" ]; then
    ln -sfn -- "$1" "${ex_shim}"
  fi
  if [ "${LINK_LOCAL_BIN}" -eq 1 ]; then
    mkdir -p -- "${LOCAL_BIN}"
    if [ "${ex_shim}" != "${LOCAL_BIN}/$2" ]; then
      ln -sfn -- "${ex_shim}" "${LOCAL_BIN}/$2"
    fi
  elif [ "$2" = "up" ]; then
    ex_dst="${LOCAL_BIN}/up"
    ex_ours=0
    if [ ! -e "${ex_dst}" ] && [ ! -L "${ex_dst}" ]; then
      ex_ours=1
    elif [ -L "${ex_dst}" ]; then
      ex_links="$(readlink -- "${ex_dst}" 2>/dev/null):$(readlink -f -- "${ex_dst}" 2>/dev/null)"
      case "${ex_links}" in
        "${UP_DATA}/"* | "${UP_DATA_REAL}/"* | *":${UP_DATA}/"* | *":${UP_DATA_REAL}/"*)
          ex_ours=1
          ;;
      esac
    fi
    if [ "${ex_ours}" -eq 1 ]; then
      mkdir -p -- "${LOCAL_BIN}"
      ln -sfn -- "${ex_shim}" "${ex_dst}"
    else
      printf 'bootstrap.sh: NOTE: leaving existing %s untouched (use %s/bin/up or --link-local-bin)\n' \
        "${ex_dst}" "${UP_DATA}" >&2
    fi
  fi
}

has_elan_default() {
  if [ -n "$(elan default 2>/dev/null || :)" ]; then
    return 0
  fi
  [ -f "${ELAN_DIR}/settings.toml" ] &&
    grep -Eq '^[[:space:]]*default_toolchain[[:space:]]*=[[:space:]]*["'\''][^"'\'']+["'\'']' \
      "${ELAN_DIR}/settings.toml"
}

ulc_stamp() {
  [ -f "${HARNESS_DIR}/UpLeanCheck/lakefile.toml" ] || return 1
  uss_h="$(
    cd "${HARNESS_DIR}/UpLeanCheck" &&
      find . \( -path './.lake' -o -path './tests' \) -prune \
        -o -type f \( -name 'lakefile.toml' -o -name '*.lean' \) -print |
      LC_ALL=C sort |
      xargs sha256sum |
      sha256sum
  )"
  printf '%s %s\n' "${LEAN_TC}" "${uss_h%% *}"
}

ulc_needs_install() {
  uni_dir="${UP_DATA}/toolchains/up-lean-check"
  if [ ! -x "${uni_dir}/up-lean-check" ] || [ ! -f "${uni_dir}/.stamp" ]; then
    return 0
  fi
  uni_have="$(cat -- "${uni_dir}/.stamp" 2>/dev/null)" || return 0
  if [ "${uni_have}" = "prebuilt ${LEAN_TC}" ]; then
    return 1
  fi
  uni_want="$(ulc_stamp 2>/dev/null)" || return 1
  [ "${uni_have}" != "${uni_want}" ]
}

dl_url() {
  if [ -f "$2" ]; then
    return 0
  fi
  if ! curl --proto '=https' --tlsv1.2 --proto-redir '=https' \
    --connect-timeout 30 --max-time 300 --retry 2 \
    -fsSL -o "$2.tmp" "$1" 2>/dev/null; then
    rm -f -- "$2.tmp"
    return 1
  fi
  mv -- "$2.tmp" "$2"
}

dl_pin() {
  dl_url "$1" "$2" || die "download failed: $1 (if offline, pass --offline-mirror <DIR>)" 1
  printf '%s  %s\n' "$3" "$2" | sha256sum -c --strict --quiet - ||
    die "checksum mismatch for $2" 1
}

fetch_from() {
  ARC=""
  ff_base="$1"
  ff_sub="$2"
  shift 2
  if [ -n "${MIRROR}" ]; then
    ff_dir="${MIRROR}"
  else
    ff_dir="${TMP_DIR}/${ff_sub}"
    mkdir -p -- "${ff_dir}"
    if [ -z "${ff_base}" ] || [ -f "${ff_dir}/.no-rel" ]; then
      return 1
    fi
    if [ ! -f "${ff_dir}/SHA256SUMS" ]; then
      if ! dl_url "${ff_base}/SHA256SUMS" "${ff_dir}/SHA256SUMS"; then
        : >"${ff_dir}/.no-rel"
        return 1
      fi
    fi
  fi
  for ff_name in "$@"; do
    ff_pat="$(printf '%s' "${ff_name}" | sed 's/[.[\*^()+?{|$]/\\&/g')"
    ff_line="$(
      grep -E "^[0-9a-fA-F]{64} [ *](\./)?${ff_pat}$" "${ff_dir}/SHA256SUMS" |
        head -n 1 || true
    )"
    [ -n "${ff_line}" ] || continue
    if [ -n "${MIRROR}" ]; then
      [ -f "${ff_dir}/${ff_name}" ] || continue
    else
      dl_url "${ff_base}/${ff_name}" "${ff_dir}/${ff_name}" || continue
      if ! printf '%s\n' "${ff_line}" | (cd "${ff_dir}" && sha256sum -c --strict --quiet -); then
        die "checksum failed for ${ff_dir}/${ff_name}" 1
      fi
    fi
    ARC="${ff_dir}/${ff_name}"
    return 0
  done
  return 1
}

fetch_any() {
  fetch_from "${UP_RELEASE_BASE}" dl "$@"
}

need_zst() {
  fetch_any "$@" || die "archive missing: $1 (pass --mirror DIR or set UP_RELEASE_BASE)" 1
}

extract_arc() {
  mkdir -p -- "$2"
  case "$1" in
    *.tar.gz | *.tgz)
      tar -xzf "$1" -C "$2" --no-same-owner --no-same-permissions
      ;;
    *)
      zstd -tq -- "$1" || die "corrupt zstd archive: $1" 1
      tar -I 'zstd -d' -xf "$1" -C "$2" --no-same-owner --no-same-permissions
      ;;
  esac
}

stage_init() {
  mkdir -p -- "${1%/*}"
  STAGE="${1%/*}/.${1##*/}.tmp.$$"
  rm_rw "${STAGE}"
}

stage_commit() {
  if [ "${2:-1}" -eq 1 ]; then
    chmod -R a-w -- "${STAGE}"
  fi
  sc_old=""
  if [ -e "$1" ] || [ -L "$1" ]; then
    sc_old="${1%/*}/.${1##*/}.old.$$"
    rm_rw "${sc_old}"
    mv -- "$1" "${sc_old}"
  fi
  mv -- "${STAGE}" "$1"
  STAGE=""
  rm_rw "${sc_old}"
}

unpack_atomic() {
  stage_init "$1"
  extract_arc "$3" "${STAGE}"
  if [ -n "$2" ] && [ ! -e "${STAGE}/$2" ]; then
    die "archive missing $2: $3" 1
  fi
  stage_commit "$1" "${4:-1}"
}

unpack_aeneas() {
  stage_init "$1"
  extract_arc "$2" "${STAGE}"
  chmod -R u+w -- "${STAGE}"
  for bin in aeneas charon charon-driver; do
    [ -f "${STAGE}/${bin}" ] || die "archive missing ${bin}: $2" 1
  done
  rm -rf -- "${STAGE}/backends/coq" "${STAGE}/backends/fstar" "${STAGE}/backends/hol4"
  find "${STAGE}" -type f -name '*.tar.gz' -exec rm -f -- {} +
  chmod -R a+rX -- "${STAGE}"
  chmod 0755 -- "${STAGE}/aeneas" "${STAGE}/charon" "${STAGE}/charon-driver"
  stage_commit "$1" 1
}

mise_ok() {
  mo_v="$(mise --version 2>/dev/null | grep -oE '[0-9]{4}\.[0-9]+\.[0-9]+' | head -n 1 || true)"
  [ -n "${mo_v}" ] &&
    [ "$(printf '%s\n%s\n' "${MISE_MIN_VER}" "${mo_v}" | sort -V | head -n 1)" = "${MISE_MIN_VER}" ]
}

rust_tc() {
  toolchain="$1"
  shift
  rustup toolchain install "${toolchain}" --profile minimal "$@"
}

# Fail closed before mutating $HOME if --mirror lacks required `up` archive.
UP_ARC=""
if [ "${SKIP_TIER0}" -eq 0 ] && [ -n "${MIRROR}" ] &&
  [ ! -x "${UP_DATA}/bin/up" ] && [ ! -x "${UP_DATA}/toolchains/up/bin/up" ]; then
  if ! fetch_any \
    "up-${REL_VER}-${MUSL}.tar.zst" "up-${MUSL}.tar.zst" \
    "up-${REL_VER}-${TRIPLE}.tar.zst" "up-${TRIPLE}.tar.zst"; then
    die "missing up-${REL_VER}-${MUSL}.tar.zst / up-${MUSL}.tar.zst in mirror: ${MIRROR}" 1
  fi
  UP_ARC="${ARC}"
fi

mkdir -p -- "${UP_DATA}/bin" "${UP_DATA}/toolchains" "${UP_DATA}/current" \
  "${UP_DATA}/config" "${UP_DATA}/registry" "${XDG_CACHE}/up"
UP_DATA_REAL="$(readlink -f -- "${UP_DATA}")"
if [ -f "${HARNESS_DIR}/registry/SPEC_PIN.json" ]; then
  install -m 0644 -- "${HARNESS_DIR}/registry/SPEC_PIN.json" "${UP_DATA}/registry/SPEC_PIN.json"
fi

# Tier 0: Harness configs, pinned Rust toolchains, and `up` CLI
if [ "${SKIP_TIER0}" -eq 0 ]; then
  if [ -d "${HARNESS_DIR}/config" ]; then
    for cfg in "${HARNESS_DIR}"/config/*.toml; do
      if [ -f "${cfg}" ]; then
        install -m 0644 -- "${cfg}" "${UP_DATA}/config/${cfg##*/}"
      fi
    done
  fi
  if [ -n "${MIRROR}" ]; then
    if ! command -v rustup >/dev/null 2>&1; then
      need_zst "rustup-${TRIPLE}.tar.zst"
      extract_arc "${ARC}" "${CARGO_DIR}/bin"
    fi
    for toolchain in "${RUST_ED2024}" "${RUST_MSRV}" "${RUST_NIGHTLY}" "${RUST_CHARON}"; do
      if [ "${toolchain}" = "${RUST_CHARON}" ] && [ "${NEED_TIER2}" -ne 1 ]; then
        continue
      fi
      if [ -d "${RUSTUP_DIR}/toolchains/${toolchain}-${TRIPLE}" ]; then
        continue
      fi
      need_zst "rust-${toolchain}-${TRIPLE}.tar.zst"
      extract_arc "${ARC}" "${RUSTUP_DIR}/toolchains"
    done
  else
    if ! command -v rustup >/dev/null 2>&1; then
      dl_pin \
        "https://static.rust-lang.org/rustup/archive/1.29.4/${TRIPLE}/rustup-init" \
        "${TMP_DIR}/rustup-init" "${RSHA}"
      chmod 0755 -- "${TMP_DIR}/rustup-init"
      "${TMP_DIR}/rustup-init" -y --no-modify-path --default-toolchain none
    fi
    rust_tc "${RUST_ED2024}" -c rustfmt -c clippy -c llvm-tools -c rust-src \
      -t "${MUSL}" -t i686-unknown-linux-gnu -t powerpc-unknown-linux-gnu
    rust_tc "${RUST_MSRV}" -c rustfmt -c clippy
    rust_tc "${RUST_NIGHTLY}" -c miri -c rust-src
    if [ "${NEED_TIER2}" -eq 1 ]; then
      rust_tc "${RUST_CHARON}" -c rustc-dev -c llvm-tools -c rust-src
    fi
  fi
  if [ -w "${RUSTUP_DIR}" ] &&
    { [ "${SET_DEFAULTS}" -eq 1 ] || [ -z "$(rustup default 2>/dev/null || :)" ]; }; then
    rustup default "${RUST_ED2024}"
  fi

  up_bin="${UP_DATA}/bin/up"
  if [ ! -x "${up_bin}" ]; then
    if [ -x "${UP_DATA}/toolchains/up/bin/up" ]; then
      ln -sfn -- "${UP_DATA}/toolchains/up/bin/up" "${up_bin}"
    elif [ -n "${UP_ARC}" ] || fetch_any \
      "up-${REL_VER}-${MUSL}.tar.zst" "up-${MUSL}.tar.zst" \
      "up-${REL_VER}-${TRIPLE}.tar.zst" "up-${TRIPLE}.tar.zst"; then
      unpack_atomic "${UP_DATA}/toolchains/up" "bin/up" "${UP_ARC:-${ARC}}" 1
      ln -sfn -- "${UP_DATA}/toolchains/up/bin/up" "${up_bin}"
    elif [ -f "${HARNESS_DIR}/up-cli/Cargo.toml" ]; then
      target_dir="${CARGO_TARGET_DIR:-${TMP_DIR}/up-cli-target}"
      build_jobs="${CARGO_BUILD_JOBS:-$(nproc 2>/dev/null || printf 2)}"
      remap="${RUSTFLAGS:+${RUSTFLAGS} }--remap-path-prefix=${HOME}=/build-home"
      remap="${remap} --remap-path-prefix=${CARGO_DIR}=/build-cargo"
      remap="${remap} --remap-path-prefix=${HARNESS_DIR}=/build-src"
      up_mf="${HARNESS_DIR}/up-cli/Cargo.toml"
      musl_lib="${RUSTUP_DIR}/toolchains/${RUST_ED2024}-${TRIPLE}/lib/rustlib/${MUSL}"
      if [ -d "${musl_lib}" ] &&
        CARGO_TARGET_DIR="${target_dir}" CARGO_BUILD_JOBS="${build_jobs}" RUSTFLAGS="${remap}" \
          cargo "+${RUST_ED2024}" build --release --locked --target "${MUSL}" \
          --manifest-path "${up_mf}"; then
        built_up="${target_dir}/${MUSL}/release/up"
      else
        CARGO_TARGET_DIR="${target_dir}" CARGO_BUILD_JOBS="${build_jobs}" RUSTFLAGS="${remap}" \
          cargo "+${RUST_ED2024}" build --release --locked --manifest-path "${up_mf}"
        built_up="${target_dir}/release/up"
      fi
      install -m 0755 -- "${built_up}" "${up_bin}"
    else
      die "missing up-${MUSL}.tar.zst / up-${TRIPLE}.tar.zst and ${HARNESS_DIR}/up-cli/Cargo.toml" 1
    fi
  fi
  expose "${up_bin}" up
elif [ "${NEED_TIER2}" -eq 1 ] && [ ! -d "${RUSTUP_DIR}/toolchains/${RUST_CHARON}-${TRIPLE}" ]; then
  if [ -n "${MIRROR}" ]; then
    need_zst "rust-${RUST_CHARON}-${TRIPLE}.tar.zst"
    extract_arc "${ARC}" "${RUSTUP_DIR}/toolchains"
  elif command -v rustup >/dev/null 2>&1; then
    rust_tc "${RUST_CHARON}" -c rustc-dev -c llvm-tools -c rust-src
  fi
fi
export RUSTUP_AUTO_INSTALL=0

# Tier 1: Pinned mise CLI tools
if [ "${NEED_TIER1}" -eq 1 ] && [ "${SKIP_TIER1}" -eq 0 ]; then
  if [ ! -f "${HARNESS_DIR}/.mise.toml" ] && [ ! -f "${HARNESS_DIR}/mise.toml" ]; then
    die "missing .mise.toml in ${HARNESS_DIR}" 1
  fi
  if ! mise_ok; then
    if [ -n "${MIRROR}" ]; then
      need_zst "mise-v${MISE_MIN_VER}-linux-${MARCH}-musl.tar.zst"
      extract_arc "${ARC}" "${TMP_DIR}/mise"
    else
      mise_url="https://github.com/jdx/mise/releases/download/v${MISE_MIN_VER}/mise-v${MISE_MIN_VER}-linux-${MARCH}-musl.tar.gz"
      dl_pin "${mise_url}" "${TMP_DIR}/m.tgz" "${MSHA}"
      extract_arc "${TMP_DIR}/m.tgz" "${TMP_DIR}/mise"
    fi
    mkdir -p -- "${UP_DATA}/toolchains/mise/bin"
    install -m 0755 -- "${TMP_DIR}/mise/mise/bin/mise" "${UP_DATA}/toolchains/mise/bin/mise"
    mise_bin="${UP_DATA}/toolchains/mise/bin/mise"
  else
    mise_bin="$(command -v mise)"
  fi
  expose "${mise_bin}" mise
  mise_data="${MISE_DATA_DIR:-${XDG_DATA}/mise}"
  if [ -n "${MIRROR}" ] && [ ! -d "${mise_data}/installs" ]; then
    need_zst "mise-installs-${TRIPLE}.tar.zst"
    extract_arc "${ARC}" "${mise_data}"
  fi
  mise_lock=""
  if [ -f "${HARNESS_DIR}/mise.lock" ] || [ -f "${HARNESS_DIR}/.mise.lock" ]; then
    mise_lock="--locked"
  fi
  RUSTUP_TOOLCHAIN="${RUST_ED2024}" MISE_TRUSTED_CONFIG_PATHS="${HARNESS_DIR}" \
    "${mise_bin}" -C "${HARNESS_DIR}" install ${mise_lock:+"${mise_lock}"}
  mpaths="$(
    MISE_TRUSTED_CONFIG_PATHS="${HARNESS_DIR}" \
      "${mise_bin}" -C "${HARNESS_DIR}" bin-paths | tr '\n' ':'
  )"
  mpaths="${mpaths%:}"
  [ -n "${mpaths}" ] || die "mise bin-paths returned empty PATH" 1
  for tool in just shellcheck taplo cargo-deny cargo-nextest cargo-hack cargo-machete; do
    tool_path="$(PATH="${mpaths}" command -v "${tool}")" || die "mise tool missing: ${tool}" 1
    expose "${tool_path}" "${tool}"
  done
fi

# Tier 2: Lean (SPEC_PIN), nanoda, up-lean-check, Charon/Aeneas, Mathlib, RO spec store
if [ "${NEED_TIER2}" -eq 1 ]; then
  if [ -n "${MIRROR}" ]; then
    if [ ! -d "${ELAN_DIR}/toolchains/${LEAN_KEY}" ]; then
      need_zst "lean-${LEAN_VER}-${TRIPLE}.tar.zst"
      extract_arc "${ARC}" "${ELAN_DIR}/toolchains"
    fi
  else
    if ! command -v elan >/dev/null 2>&1; then
      dl_pin \
        "https://github.com/leanprover/elan/releases/download/v4.5.0/elan-${TRIPLE}.tar.gz" \
        "${TMP_DIR}/elan.tgz" "${ESHA}"
      extract_arc "${TMP_DIR}/elan.tgz" "${TMP_DIR}/elan"
      "${TMP_DIR}/elan/elan-init" -y --no-modify-path --default-toolchain none
    fi
    if [ ! -d "${ELAN_DIR}/toolchains/${LEAN_KEY}" ]; then
      elan toolchain install "${LEAN_TC}"
    fi
    if [ -w "${ELAN_DIR}" ] && { [ "${SET_DEFAULTS}" -eq 1 ] || ! has_elan_default; }; then
      elan default "${LEAN_TC}"
    fi
  fi
  export ELAN_AUTO_INSTALL=0
  lean_bin="${ELAN_DIR}/toolchains/${LEAN_KEY}/bin"
  for bin in lean lake leanexport; do
    expose "${lean_bin}/${bin}" "${bin}"
  done

  nanoda="${lean_bin}/nanoda_bin"
  if [ ! -x "${nanoda}" ]; then
    nanoda="${UP_DATA}/toolchains/nanoda/nanoda_bin"
    if [ ! -x "${nanoda}" ]; then
      need_zst "nanoda-${TRIPLE}.tar.zst" "nanoda-${TRIPLE}.tar.gz"
      unpack_atomic "${UP_DATA}/toolchains/nanoda" nanoda_bin "${ARC}" 1
    fi
  fi
  expose "${nanoda}" nanoda_bin

  ulc_dir="${UP_DATA}/toolchains/up-lean-check"
  if ulc_needs_install; then
    if fetch_any \
      "up-lean-check-${REL_VER}-${TRIPLE}.tar.zst" \
      "up-lean-check-${TRIPLE}.tar.zst" \
      "up-lean-check-${TRIPLE}.tar.gz"; then
      stage_init "${ulc_dir}"
      extract_arc "${ARC}" "${STAGE}"
      [ -e "${STAGE}/up-lean-check" ] || die "archive missing up-lean-check: ${ARC}" 1
      printf 'prebuilt %s\n' "${LEAN_TC}" >"${STAGE}/.stamp"
    elif [ -f "${HARNESS_DIR}/UpLeanCheck/lakefile.toml" ]; then
      ulc_src="${TMP_DIR}/UpLeanCheck"
      rm -rf -- "${ulc_src}"
      mkdir -p -- "${ulc_src}"
      for item in lakefile.toml lake-manifest.json lean-toolchain UpLeanCheck UpLeanCheck.lean; do
        if [ -e "${HARNESS_DIR}/UpLeanCheck/${item}" ]; then
          cp -a -- "${HARNESS_DIR}/UpLeanCheck/${item}" "${ulc_src}/${item}"
        fi
      done
      chmod -R u+w -- "${ulc_src}"
      printf '%s\n' "${LEAN_TC}" >"${ulc_src}/lean-toolchain"
      lean_jobs="${LEAN_NUM_THREADS:-$(nproc 2>/dev/null || printf 2)}"
      case "${lean_jobs}" in
        '' | *[!0-9]* | 0)
          lean_jobs=2
          ;;
      esac
      if [ "${lean_jobs}" -gt 6 ]; then
        lean_jobs=6
      fi
      printf 'bootstrap.sh: building up-lean-check from source (%s)...\n' "${LEAN_TC}" >&2
      env -u MIMALLOC_PURGE_DELAY -u LEAN_CC -u LEAN_AR -u LEAN_SYSROOT \
        -u LAKE_OVERRIDE_LEAN -u LEAN \
        LAKE_NO_CACHE=1 LAKE_ARTIFACT_CACHE=false LAKE_RESTORE_ARTIFACTS=false \
        LAKE_CACHE_DIR="" ELAN_AUTO_INSTALL=0 UV_USE_IO_URING=0 \
        LEAN_NUM_THREADS="${lean_jobs}" \
        "${lean_bin}/lake" --dir "${ulc_src}" --no-cache build up-lean-check
      stage_init "${ulc_dir}"
      mkdir -p -- "${STAGE}"
      install -m 0755 -- "${ulc_src}/.lake/build/bin/up-lean-check" "${STAGE}/up-lean-check"
      ulc_stamp >"${STAGE}/.stamp"
    else
      die "missing up-lean-check-${TRIPLE}.tar.zst and ${HARNESS_DIR}/UpLeanCheck/lakefile.toml" 1
    fi
    chmod 0444 -- "${STAGE}/.stamp"
    stage_commit "${ulc_dir}" 1
  fi
  expose "${ulc_dir}/up-lean-check" up-lean-check

  aeneas_dir="${UP_DATA}/toolchains/aeneas"
  if [ ! -x "${aeneas_dir}/aeneas" ]; then
    if ! fetch_any "aeneas-${TRIPLE}.tar.zst" "aeneas-${TRIPLE}.tar.gz"; then
      if [ -n "${MIRROR}" ]; then
        die "archive missing: aeneas-${TRIPLE}.tar.zst in mirror: ${MIRROR}" 1
      fi
      dl_pin \
        "${AENEAS_UPSTREAM_BASE}/aeneas-linux-${AARCH}.tar.gz" \
        "${TMP_DIR}/aeneas.tgz" "${ASHA}"
      ARC="${TMP_DIR}/aeneas.tgz"
    fi
    unpack_aeneas "${aeneas_dir}" "${ARC}"
  fi
  for bin in charon charon-driver aeneas; do
    expose "${aeneas_dir}/${bin}" "${bin}"
  done

  pkgs_dest="${UP_LAKE_PACKAGES_DIR:-${UP_DATA}/lean-packages-${LEAN_VER}}"
  if [ ! -d "${pkgs_dest}/mathlib" ]; then
    need_zst \
      "lean-packages-${LEAN_VER}.tar.zst" \
      "lean-template-packages-${LEAN_VER}.tar.gz" \
      "lean-packages-${LEAN_VER}.tar.gz"
    unpack_atomic "${pkgs_dest}" mathlib "${ARC}" 1
  fi

  spec_dest="${UP_SPEC_DIR:-${XDG_CACHE}/up/spec-${SPEC_SHA12}}"
  if [ ! -f "${spec_dest}/.lake/build/lib/lean/UPProtocol/Spec/Prelude.olean" ] &&
    [ ! -f "${spec_dest}/.lake/build/lib/lean/UPProtocol.olean" ]; then
    spec_z="up-spec-lean4-${SPEC_SHA12}.tar.zst"
    spec_g="up-spec-lean4-${SPEC_SHA12}.tar.gz"
    if [ -n "${MIRROR}" ]; then
      need_zst "${spec_z}" "${spec_g}"
    else
      fetch_from "${SPEC_RELEASE_BASE}" dl-spec "${spec_z}" "${spec_g}" ||
        fetch_from "${SPEC_UPSTREAM_BASE}" dl-spec-up "${spec_z}" "${spec_g}" ||
        fetch_any "${spec_z}" "${spec_g}" ||
        die "archive missing: ${spec_z} (pass --mirror DIR or set UP_SPEC_RELEASE_BASE)" 1
    fi
    unpack_atomic "${spec_dest}" .lake "${ARC}" 1
  fi
  ln -sfn -- "${spec_dest}" "${UP_DATA}/current/spec"
fi

# Tier 3 (optional): Kani model checker
if [ "${WITH_KANI}" -eq 1 ]; then
  kdir="${KANI_HOME:-${HOME}/.kani}/kani-${KANI_VER}"
  if [ ! -x "${kdir}/bin/kani-driver" ]; then
    if fetch_any "kani-${KANI_VER}-${TRIPLE}.tar.zst" "kani-${KANI_VER}-${TRIPLE}.tar.gz"; then
      unpack_atomic "${kdir}" "bin/kani-driver" "${ARC}" 0
    elif [ -z "${MIRROR}" ]; then
      cargo "+${RUST_ED2024}" install --locked kani-verifier --version "${KANI_VER}"
      cargo "+${RUST_ED2024}" kani setup
    else
      die "missing kani-${KANI_VER}-${TRIPLE}.tar.zst" 1
    fi
  fi
  expose "${kdir}/bin/kani-driver" kani-driver
fi

printf 'bootstrap.sh: complete (tier=%s). Add %s/bin:%s:%s/bin:%s/bin to PATH,\n' \
  "${TIER}" "${UP_DATA}" "${LOCAL_BIN}" "${CARGO_DIR}" "${ELAN_DIR}"
printf 'then run %s/doctor.sh\n' "${SCRIPT_DIR}"
