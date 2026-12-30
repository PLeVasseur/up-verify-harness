#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# POSIX bootstrap for uProtocol Rust + Lean 4 verification workstations.
set -eu

RUST_ED2024=1.100.1
RUST_MSRV=1.88.0
RUST_NIGHTLY=nightly-2026-12-01
RUST_CHARON=nightly-2026-11-25
KANI_VER=0.69.0
UP_VER=v2.0.3
MISE_MIN_VER=2026.12.18
NANODA_MIN_VER=0.4.31
NANODA_REPO="https://github.com/ammkrn/nanoda_lib"
NANODA_REV="8de7e0c4ed3052745a7f8725164efd9e76d84c56"
AENEAS_UPSTREAM_BASE="https://github.com/AeneasVerif/aeneas/releases/download/nightly-2026.12.21-6aaefc2"
DEFAULT_RELEASE_BASE="https://github.com/eclipse-uprotocol/up-verify-harness/releases/download/${UP_VER}"

TIER=1
MIRROR=""
WITH_KANI=0
DRY_RUN=0
SKIP_TIER0=0
SKIP_TIER1=0
ONLY_NANODA=0
SET_DEFAULTS=0
LINK_LOCAL_BIN=0
TMP_DIR=""
STAGE=""
ARC=""

UP_RELEASE_BASE="${UP_RELEASE_BASE:-}"
UP_SPEC_RELEASE_BASE="${UP_SPEC_RELEASE_BASE:-}"
UP_SPEC_RELEASE_BASE="${UP_SPEC_RELEASE_BASE%/}"
UP_SPEC_DIR="${UP_SPEC_DIR:-}"
UP_SPEC_DIR="${UP_SPEC_DIR%/}"
UP_LAKE_PACKAGES_DIR="${UP_LAKE_PACKAGES_DIR:-}"
UP_LAKE_PACKAGES_DIR="${UP_LAKE_PACKAGES_DIR%/}"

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
                    [--with-kani] [--skip-tier0] [--skip-tier1] [--only-nanoda]
                    [--set-defaults] [--link-local-bin]
                    [--harness-dir DIR] [--dry-run] [-h|--help]
Tiers (default: 1): 0=configs+Rust+up  1=+mise/CLI tools  2|all=+Lean/Aeneas/spec  3=+Kani (${KANI_VER})
Options: --mirror/--offline-mirror DIR (strict offline), --with-kani, --skip-tier0, --skip-tier1,
  --only-nanoda (install/expose nanoda_bin >= ${NANODA_MIN_VER} only), --set-defaults (rustup/elan defaults),
  --link-local-bin (also link shims to ~/.local/bin), --harness-dir DIR (default: ${HARNESS_DIR}),
  --dry-run (validate without writing \$HOME).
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
    --only-nanoda)
      ONLY_NANODA=1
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
    :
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

if [ "${ONLY_NANODA}" -eq 1 ]; then
  SKIP_TIER0=1
  SKIP_TIER1=1
  NEED_TIER1=0
  NEED_TIER2=0
  WITH_KANI=0
fi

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

if [ -z "${UP_RELEASE_BASE}" ]; then
  rel_org="$(
    (git -C "${HARNESS_DIR}" remote get-url origin 2>/dev/null || true) |
      sed -nE 's#^(https://github\.com/|ssh://git@github\.com/|git@github\.com:)([A-Za-z0-9._-]+)/up-verify-harness(\.git)?/?$#\2#p'
  )"
  UP_RELEASE_BASE="${DEFAULT_RELEASE_BASE}"
  if [ -n "${rel_org}" ] && [ "${rel_org}" != "." ] && [ "${rel_org}" != ".." ]; then
    UP_RELEASE_BASE="https://github.com/${rel_org}/up-verify-harness/releases/download/${UP_VER}"
  fi
fi
UP_RELEASE_BASE="${UP_RELEASE_BASE%/}"
REL_VER="${UP_RELEASE_BASE##*/}"
case "${REL_VER}" in
  v[0-9]*[!A-Za-z0-9._-]*)
    REL_VER="${UP_VER}"
    ;;
  v[0-9]*)
    :
    ;;
  *)
    REL_VER="${UP_VER}"
    ;;
esac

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
SPEC_COMMIT=""
SPEC_SHA12=""
LEAN_TC=""
LEAN_VER=""
LEAN_KEY=""
SPEC_FORK_REPO=""
SPEC_UPSTREAM_BASE=""
SPEC_RELEASE_BASE=""
if [ "${NEED_TIER2}" -eq 1 ] || [ "${ONLY_NANODA}" -eq 1 ]; then
  if [ -n "${UP_SPEC_PIN:-}" ]; then
    SPEC_PIN="${UP_SPEC_PIN}"
  elif [ -n "${REPO_DIR:-}" ] &&
    [ ! -e "${REPO_DIR}/safety-core" ] &&
    [ ! -f "${REPO_DIR}/proofs/lakefile.toml" ] &&
    [ ! -f "${REPO_DIR}/proofs/lakefile.lean" ] &&
    { [ -f "${REPO_DIR}/proofs/integration/lakefile.toml" ] ||
      [ -f "${REPO_DIR}/proofs/integration/lakefile.lean" ]; } &&
    [ -f "${REPO_DIR}/proofs/integration/SPEC_PIN.json" ]; then
    SPEC_PIN="${REPO_DIR}/proofs/integration/SPEC_PIN.json"
  elif [ -n "${REPO_DIR:-}" ] && [ -f "${REPO_DIR}/proofs/SPEC_PIN.json" ]; then
    SPEC_PIN="${REPO_DIR}/proofs/SPEC_PIN.json"
  elif [ -n "${REPO_DIR:-}" ] &&
    [ ! -e "${REPO_DIR}/safety-core" ] &&
    [ ! -f "${REPO_DIR}/proofs/lakefile.toml" ] &&
    [ ! -f "${REPO_DIR}/proofs/lakefile.lean" ] &&
    [ -f "${REPO_DIR}/proofs/integration/SPEC_PIN.json" ]; then
    SPEC_PIN="${REPO_DIR}/proofs/integration/SPEC_PIN.json"
  else
    SPEC_PIN="${HARNESS_DIR}/registry/SPEC_PIN.json"
  fi
  if [ "${NEED_TIER2}" -eq 1 ] || [ -f "${SPEC_PIN}" ]; then
    [ -f "${SPEC_PIN}" ] || die "missing ${SPEC_PIN}" 1
    pin_info="$(jq -er '[(.commit | select(type == "string" and test("^[0-9a-fA-F]{40}$"))),
      (.lean_toolchain // "leanprover/lean4:v4.36.0"),
      (.repo // "https://github.com/eclipse-uprotocol/up-spec-lean4"),
      (.tag // "")] | @tsv' "${SPEC_PIN}")" || die "invalid SPEC_PIN.json: ${SPEC_PIN}" 1
    IFS="$(printf '\t')" read -r SPEC_COMMIT LEAN_TC SPEC_REPO SPEC_TAG <<EOF
${pin_info}
EOF
    SPEC_SHA12="$(printf '%.12s' "${SPEC_COMMIT}")"
    SPEC_REPO="${SPEC_REPO%/}"
    SPEC_REPO="${SPEC_REPO%.git}"
    case "${SPEC_REPO}" in
      https://*/*)
        :
        ;;
      *)
        die "invalid SPEC_PIN.json repo: ${SPEC_REPO}" 1
        ;;
    esac
    if [ -n "${SPEC_TAG}" ]; then
      SPEC_UPSTREAM_BASE="${SPEC_REPO}/releases/download/${SPEC_TAG}"
    fi
    case "${UP_RELEASE_BASE}" in
      https://github.com/*/up-verify-harness/releases/download/*)
        spec_org="${UP_RELEASE_BASE#https://github.com/}"
        spec_org="${spec_org%%/up-verify-harness/releases/download/*}"
        case "${spec_org}" in
          '' | '.' | '..' | */* | *[!A-Za-z0-9._-]*)
            :
            ;;
          *)
            if [ "https://github.com/${spec_org}/up-spec-lean4" != "${SPEC_REPO}" ]; then
              SPEC_FORK_REPO="https://github.com/${spec_org}/up-spec-lean4"
            fi
            ;;
        esac
        ;;
      *)
        :
        ;;
    esac
    if [ -n "${UP_SPEC_RELEASE_BASE}" ]; then
      SPEC_RELEASE_BASE="${UP_SPEC_RELEASE_BASE}"
    elif [ -n "${SPEC_TAG}" ]; then
      if [ -n "${SPEC_FORK_REPO}" ]; then
        SPEC_RELEASE_BASE="${SPEC_FORK_REPO}/releases/download/${SPEC_TAG}"
      else
        SPEC_RELEASE_BASE="${SPEC_UPSTREAM_BASE}"
      fi
    fi
    LEAN_VER="${LEAN_TC##*:}"
    LEAN_KEY="$(printf '%s' "${LEAN_TC}" | sed 's|/|--|g; s|:|---|g')"
  fi
fi

XDG_DATA="${XDG_DATA_HOME:-${HOME}/.local/share}"
XDG_CACHE="${XDG_CACHE_HOME:-${HOME}/.cache}"
LOCAL_BIN="${XDG_BIN_HOME:-${HOME}/.local/bin}"
RUSTUP_DIR="${RUSTUP_HOME:-${HOME}/.rustup}"
CARGO_DIR="${CARGO_HOME:-${HOME}/.cargo}"
ELAN_DIR="${ELAN_HOME:-${HOME}/.elan}"
UP_DATA="${XDG_DATA}/up"

if [ "${DRY_RUN}" -eq 1 ]; then
  if [ "${ONLY_NANODA}" -eq 1 ]; then
    printf '[DRY-RUN] only-nanoda: arch=%s (%s) mirror=%s harness=%s min_ver=%s\n' \
      "${TRIPLE}" "${MUSL}" "${MIRROR:-none}" "${HARNESS_DIR}" "${NANODA_MIN_VER}"
    exit 0
  fi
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
    printf '[DRY-RUN] tier-2: Charon %s, Lean %s (pin=%s, spec_base=%s, spec_repo=%s), ' \
      "${RUST_CHARON}" "${LEAN_TC}" "${SPEC_PIN}" "${SPEC_RELEASE_BASE:-none}" \
      "${SPEC_FORK_REPO:-${SPEC_REPO}}"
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
up_path="${UP_DATA}/bin:${UP_DATA}/toolchains/up/bin:${UP_DATA}/toolchains/nanoda"
up_path="${up_path}:${UP_DATA}/toolchains/up-lean-check:${UP_DATA}/toolchains/aeneas"
up_path="${up_path}:${UP_DATA}/toolchains/mise/bin:${CARGO_DIR}/bin:${ELAN_DIR}/bin"
export PATH="${up_path}:${LOCAL_BIN}:${PATH}"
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
    cd "${HARNESS_DIR}/UpLeanCheck" || exit 1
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
  if [ "${uni_have}" = "prebuilt ${REL_VER} ${LEAN_TC}" ]; then
    return 1
  fi
  uni_want="$(ulc_stamp 2>/dev/null)" || return 0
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

spec_has_olean() {
  [ -f "$1/.lake/build/lib/lean/UPProtocol/Spec/Prelude.olean" ] ||
    [ -f "$1/.lake/build/lib/lean/UPProtocol.olean" ]
}

is_managed_path() {
  imp_path="$1"
  if [ ! -e "${imp_path}" ] || [ -L "${imp_path}" ]; then
    return 1
  fi
  imp_real="$(readlink -f -- "${imp_path}" 2>/dev/null)" || return 1
  if [ -d "${UP_DATA}" ]; then
    imp_data="$(readlink -f -- "${UP_DATA}" 2>/dev/null || true)"
    if [ -n "${imp_data}" ] && [ "${imp_data}" != "/" ]; then
      case "${imp_real}" in
        "${imp_data}/"?*)
          return 0
          ;;
      esac
    fi
  fi
  if [ -d "${XDG_CACHE}/up" ]; then
    imp_cache="$(readlink -f -- "${XDG_CACHE}/up" 2>/dev/null || true)"
    if [ -n "${imp_cache}" ] && [ "${imp_cache}" != "/" ]; then
      case "${imp_real}" in
        "${imp_cache}/"?*)
          return 0
          ;;
      esac
    fi
  fi
  return 1
}

guard_custom_dest() {
  gcd_var="$1"
  gcd_dest="$2"
  gcd_need="$3"
  if [ ! -e "${gcd_dest}" ] && [ ! -L "${gcd_dest}" ]; then
    return 0
  fi
  if is_managed_path "${gcd_dest}"; then
    return 0
  fi
  if [ -d "${gcd_dest}" ] && [ ! -L "${gcd_dest}" ]; then
    gcd_real="$(readlink -f -- "${gcd_dest}" 2>/dev/null || true)"
    if [ -n "${gcd_real}" ]; then
      gcd_entry="$(
        find "${gcd_real}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null ||
          printf 'err'
      )"
      if [ -z "${gcd_entry}" ]; then
        return 0
      fi
    fi
    gcd_msg="refusing to overwrite non-empty ${gcd_var} (${gcd_dest}) missing ${gcd_need};"
    gcd_msg="${gcd_msg} build it first, pass an empty/new path, or unset ${gcd_var}"
    die "${gcd_msg}" 1
  fi
  gcd_msg="refusing to overwrite existing ${gcd_var} (${gcd_dest}) missing ${gcd_need};"
  gcd_msg="${gcd_msg} pass an empty/new path or unset ${gcd_var}"
  die "${gcd_msg}" 1
}

unpack_atomic() {
  stage_init "$1"
  extract_arc "$3" "${STAGE}"
  if [ -n "$2" ] && [ ! -e "${STAGE}/$2" ]; then
    die "archive missing $2: $3" 1
  fi
  stage_commit "$1" "${4:-1}"
}

scrub_lean_ro_dir() {
  slr_dir="$1"
  slr_keep_obj="${2:-0}"
  [ -d "${slr_dir}" ] || return 0
  chmod -R u+w -- "${slr_dir}"
  find "${slr_dir}" -name '.git' -prune -exec rm -rf -- {} +
  find "${slr_dir}" -type l -exec rm -f -- {} +
  find "${slr_dir}" -type f \
    \( -name '*.setup.json' -o -name '*.ir.setup.json' -o -name 'build.barrel.trace' \) \
    -exec rm -f -- {} +
  if [ "${slr_keep_obj}" -eq 0 ]; then
    find "${slr_dir}" -type f \
      \( -name '*.c.o.export' -o -name '*.c.o.export.hash' -o -name '*.c.o.export.trace' \) \
      -exec rm -f -- {} +
  fi
  find "${slr_dir}" -type f -name '*.trace' -exec sh -eu -c '
    for trace_file do
      first=""
      if IFS= read -r first <"${trace_file}" || [ -n "${first}" ]; then
        case "${first}" in
          "{"*)
            jq -c '\''
              if type == "object" and has("depHash") then
                {depHash, inputs: [], log: [], outputs, schemaVersion, synthetic: true}
                | with_entries(select(.value != null))
              else . end
            '\'' "${trace_file}" >"${trace_file}.tmp"
            mv -- "${trace_file}.tmp" "${trace_file}"
            ;;
        esac
      fi
    done
  ' _ {} +
  find "${slr_dir}" -type f \( -name '*.hash' -o -name '*.trace' \) -exec touch -- {} +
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
  scrub_lean_ro_dir "${STAGE}/backends/lean" 1
  chmod -R a+rX -- "${STAGE}"
  chmod 0755 -- "${STAGE}/aeneas" "${STAGE}/charon" "${STAGE}/charon-driver"
  stage_commit "$1" 1
}

ver_ge() {
  [ -n "$1" ] &&
    [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" = "$2" ]
}

nanoda_ver() {
  [ -x "$1" ] || return 1
  "$1" --help 2>/dev/null | sed -n '1s/^nanoda_bin \([0-9][0-9.]*\).*/\1/p'
}

nanoda_ok() {
  no_v="$(nanoda_ver "$1" || true)"
  ver_ge "${no_v}" "${NANODA_MIN_VER}"
}

resolve_lean_jobs() {
  rlj="${LEAN_NUM_THREADS:-$(nproc 2>/dev/null || printf 2)}"
  case "${rlj}" in
    '' | *[!0-9]* | 0)
      rlj=2
      ;;
  esac
  if [ "${rlj}" -gt 6 ]; then
    rlj=6
  fi
  printf '%s' "${rlj}"
}

ensure_nanoda() {
  nanoda_dir="${UP_DATA}/toolchains/nanoda"
  nanoda=""
  if nanoda_ok "${nanoda_dir}/nanoda_bin"; then
    nanoda="${nanoda_dir}/nanoda_bin"
  elif fetch_any \
    "nanoda-v${NANODA_MIN_VER}-${MUSL}.tar.zst" \
    "nanoda-${MUSL}.tar.zst" \
    "nanoda-${TRIPLE}.tar.zst" \
    "nanoda-${TRIPLE}.tar.gz"; then
    unpack_atomic "${nanoda_dir}" nanoda_bin "${ARC}" 1
    nanoda="${nanoda_dir}/nanoda_bin"
  else
    nanoda_src=""
    if [ -n "${lean_bin:-}" ] && nanoda_ok "${lean_bin}/nanoda_bin"; then
      nanoda_src="${lean_bin}/nanoda_bin"
    elif [ -d "${ELAN_DIR}/toolchains" ]; then
      find "${ELAN_DIR}/toolchains" -maxdepth 3 -path '*/bin/nanoda_bin' \
        2>/dev/null | sort -Vr >"${TMP_DIR}/nanoda-cands" || true
      while IFS= read -r cand; do
        if [ -n "${cand}" ] && nanoda_ok "${cand}"; then
          nanoda_src="${cand}"
          break
        fi
      done <"${TMP_DIR}/nanoda-cands"
    fi
    if [ -n "${nanoda_src}" ]; then
      stage_init "${nanoda_dir}"
      mkdir -p -- "${STAGE}"
      install -m 0755 -- "${nanoda_src}" "${STAGE}/nanoda_bin"
      stage_commit "${nanoda_dir}" 1
      nanoda="${nanoda_dir}/nanoda_bin"
    elif [ -n "${MIRROR}" ]; then
      die "missing nanoda-v${NANODA_MIN_VER}-${MUSL}.tar.zst in mirror: ${MIRROR}" 1
    else
      nanoda_root="${TMP_DIR}/nanoda-root"
      rm_rw "${nanoda_root}"
      if [ -d "${RUSTUP_DIR}/toolchains/${RUST_ED2024}-${TRIPLE}" ]; then
        cargo "+${RUST_ED2024}" install --locked --git "${NANODA_REPO}" \
          --rev "${NANODA_REV}" --root "${nanoda_root}" --bin nanoda_bin
      elif command -v cargo >/dev/null 2>&1; then
        cargo install --locked --git "${NANODA_REPO}" \
          --rev "${NANODA_REV}" --root "${nanoda_root}" --bin nanoda_bin
      else
        die "cargo required to build nanoda_bin ${NANODA_MIN_VER}" 1
      fi
      stage_init "${nanoda_dir}"
      mkdir -p -- "${STAGE}"
      install -m 0755 -- "${nanoda_root}/bin/nanoda_bin" "${STAGE}/nanoda_bin"
      stage_commit "${nanoda_dir}" 1
      nanoda="${nanoda_dir}/nanoda_bin"
    fi
  fi
  nanoda_ok "${nanoda}" ||
    die "installed nanoda_bin is older than ${NANODA_MIN_VER}: ${nanoda}" 1
  expose "${nanoda}" nanoda_bin
}

hydrate_lean_packages() {
  hlp_dest="$1"
  hlp_src="$2"
  [ -f "${hlp_src}/lake-manifest.json" ] ||
    die "missing ${hlp_src}/lake-manifest.json for online lean-packages hydration" 1
  hlp_work="${TMP_DIR}/lean-pkgs"
  rm_rw "${hlp_work}"
  mkdir -p -- "${hlp_work}"
  for item in lean-toolchain lakefile.toml lakefile.lean lake-manifest.json; do
    if [ -f "${hlp_src}/${item}" ]; then
      cp -- "${hlp_src}/${item}" "${hlp_work}/${item}"
    fi
  done
  chmod -R u+w -- "${hlp_work}"
  hlp_mods="${TMP_DIR}/mathlib-mods.txt"
  hlp_re='^[[:space:]]*(public[[:space:]]+|meta[[:space:]]+)*'
  hlp_re="${hlp_re}import[[:space:]]+(all[[:space:]]+)?"
  hlp_mod_re='(Mathlib|Batteries)(\.[A-Za-z0-9_]+)*'
  {
    find "${hlp_src}" -path '*/.lake' -prune -o -type f -name '*.lean' -exec \
      grep -hE "${hlp_re}${hlp_mod_re}" {} + 2>/dev/null || true
    if [ -n "${REPO_DIR:-}" ] && [ -d "${REPO_DIR}/proofs" ]; then
      find "${REPO_DIR}/proofs" -path '*/.lake' -prune -o -type f -name '*.lean' -exec \
        grep -hE "${hlp_re}${hlp_mod_re}" {} + 2>/dev/null || true
    fi
  } | sed -nE "s/${hlp_re}(${hlp_mod_re}).*/\\3/p" >"${hlp_mods}.raw" || true
  if [ -n "${UP_MATHLIB_EXTRA_MODS:-}" ]; then
    printf '%s\n' "${UP_MATHLIB_EXTRA_MODS}" | tr ',' '\n' | tr ' ' '\n' >>"${hlp_mods}.raw"
  fi
  LC_ALL=C sort -u "${hlp_mods}.raw" >"${hlp_mods}"
  set --
  while IFS= read -r mod; do
    if [ -n "${mod}" ]; then
      set -- "$@" "${mod}"
    fi
  done <"${hlp_mods}"
  printf 'bootstrap.sh: hydrating lean-packages (%s) via lake exe cache get...\n' "${LEAN_VER}" >&2
  (
    cd "${hlp_work}" &&
      env -u LAKE_NO_CACHE -u LAKE_ARTIFACT_CACHE -u LAKE_RESTORE_ARTIFACTS \
        -u LAKE_CACHE_DIR -u MIMALLOC_PURGE_DELAY -u LEAN_CC -u LEAN_AR \
        -u LEAN_SYSROOT -u LAKE_OVERRIDE_LEAN -u LEAN \
        ELAN_AUTO_INSTALL=0 UV_USE_IO_URING=0 \
        "${lean_bin}/lake" exe cache get "$@"
  )
  [ -d "${hlp_work}/.lake/packages/mathlib" ] ||
    die "lake exe cache get did not populate mathlib" 1
  stage_init "${hlp_dest}"
  mkdir -p -- "${STAGE}"
  for pkg in "${hlp_work}/.lake/packages"/*; do
    [ -d "${pkg}" ] || continue
    cp -a -- "${pkg}" "${STAGE}/${pkg##*/}"
  done
  chmod -R u+w -- "${STAGE}"
  hlp_probe="${TMP_DIR}/lean-warm-probe"
  rm_rw "${hlp_probe}"
  mkdir -p -- "${hlp_probe}"
  printf '%s\n' "${LEAN_TC}" >"${hlp_probe}/lean-toolchain"
  cat <<'EOF' >"${hlp_probe}/lakefile.toml"
name = "warmprobe"
defaultTargets = ["WarmProbe"]

[[require]]
name = "aeneas"
path = "."

[[lean_lib]]
name = "WarmProbe"
EOF
  printf 'import Aeneas\n' >"${hlp_probe}/WarmProbe.lean"
  jq --arg dir "${hlp_src}" '{
    version: "1.3.0",
    packagesDir: ".lake/packages",
    name: "warmprobe",
    lakeDir: ".lake",
    fixedToolchain: false,
    packages: (
      [{
        type: "path", name: "aeneas", scope: "", inherited: false,
        configFile: "lakefile.lean", manifestFile: "lake-manifest.json", dir: $dir
      }]
      + [.packages[] | .inherited = true]
    )
  }' "${hlp_src}/lake-manifest.json" >"${hlp_probe}/lake-manifest.json"
  {
    hlp_acfg="lakefile.lean"
    if [ -f "${hlp_src}/lakefile.toml" ]; then
      hlp_acfg="lakefile.toml"
    fi
    printf 'aeneas\tfalse\t%s\t%s\n' "${hlp_acfg}" "${hlp_src}"
    for pkg in "${STAGE}"/*; do
      [ -d "${pkg}" ] || continue
      hlp_pcfg="lakefile.lean"
      if [ -f "${pkg}/lakefile.toml" ]; then
        hlp_pcfg="lakefile.toml"
      fi
      printf '%s\ttrue\t%s\t%s\n' "${pkg##*/}" "${hlp_pcfg}" "${pkg}"
    done
  } | jq -Rn '
    [inputs | split("\t") | {
      type: "path", name: .[0], scope: "", inherited: (.[1] == "true"),
      configFile: .[2], manifestFile: "lake-manifest.json", dir: .[3], copy: false
    }] | {schemaVersion: "1.3.0", packages: .}
  ' >"${hlp_probe}/pkgs.json"
  hlp_jobs="$(resolve_lean_jobs)"
  printf 'bootstrap.sh: warming proofwidgets & RO lean-packages hashes (%s)...\n' "${LEAN_VER}" >&2
  env -u CI -u MIMALLOC_PURGE_DELAY -u LEAN_CC -u LEAN_AR -u LEAN_SYSROOT \
    -u LAKE_OVERRIDE_LEAN -u LEAN \
    LAKE_NO_CACHE=1 LAKE_ARTIFACT_CACHE=false LAKE_RESTORE_ARTIFACTS=false \
    LAKE_CACHE_DIR="" ELAN_AUTO_INSTALL=0 UV_USE_IO_URING=0 \
    LEAN_NUM_THREADS="${hlp_jobs}" \
    "${lean_bin}/lake" --dir "${hlp_probe}" --no-cache \
    --packages "${hlp_probe}/pkgs.json" build WarmProbe
  if [ -f "${STAGE}/proofwidgets/widget/package-lock.json" ] &&
    [ ! -f "${STAGE}/proofwidgets/widget/package-lock.json.hash" ]; then
    die "warmup did not materialize proofwidgets/widget/package-lock.json.hash" 1
  fi
  scrub_lean_ro_dir "${STAGE}"
  chmod -R a-w -- "${STAGE}"
  rm -rf -- "${hlp_probe}/.lake"
  env -u CI -u MIMALLOC_PURGE_DELAY -u LEAN_CC -u LEAN_AR -u LEAN_SYSROOT \
    -u LAKE_OVERRIDE_LEAN -u LEAN \
    LAKE_NO_CACHE=1 LAKE_ARTIFACT_CACHE=false LAKE_RESTORE_ARTIFACTS=false \
    LAKE_CACHE_DIR="" ELAN_AUTO_INSTALL=0 UV_USE_IO_URING=0 \
    LEAN_NUM_THREADS="${hlp_jobs}" \
    "${lean_bin}/lake" --dir "${hlp_probe}" --no-cache \
    --packages "${hlp_probe}/pkgs.json" build WarmProbe
  stage_commit "${hlp_dest}" 0
}

build_spec_from_source() {
  bsf_dest="$1"
  bsf_work="${TMP_DIR}/spec-src"
  rm_rw "${bsf_work}"
  mkdir -p -- "${bsf_work}"
  printf 'bootstrap.sh: building up-spec-lean4@%s from source...\n' "${SPEC_SHA12}" >&2
  git -C "${bsf_work}" init -q
  bsf_fetched=0
  if [ -n "${SPEC_FORK_REPO}" ] && [ "${SPEC_FORK_REPO}" != "${SPEC_REPO}" ]; then
    if GIT_TERMINAL_PROMPT=0 git -C "${bsf_work}" fetch --depth 1 \
      "${SPEC_FORK_REPO}.git" "${SPEC_COMMIT}" 2>/dev/null; then
      bsf_fetched=1
    else
      printf 'bootstrap.sh: NOTE: %s.git unavailable for %s; falling back to %s.git\n' \
        "${SPEC_FORK_REPO}" "${SPEC_SHA12}" "${SPEC_REPO}" >&2
    fi
  fi
  if [ "${bsf_fetched}" -eq 0 ]; then
    GIT_TERMINAL_PROMPT=0 git -C "${bsf_work}" fetch --depth 1 \
      "${SPEC_REPO}.git" "${SPEC_COMMIT}"
  fi
  git -C "${bsf_work}" checkout --quiet --detach FETCH_HEAD
  lean_jobs="$(resolve_lean_jobs)"
  env -u MIMALLOC_PURGE_DELAY -u LEAN_CC -u LEAN_AR -u LEAN_SYSROOT \
    -u LAKE_OVERRIDE_LEAN -u LEAN \
    LAKE_NO_CACHE=1 LAKE_ARTIFACT_CACHE=false LAKE_RESTORE_ARTIFACTS=false \
    LAKE_CACHE_DIR="" ELAN_AUTO_INSTALL=0 UV_USE_IO_URING=0 \
    LEAN_NUM_THREADS="${lean_jobs}" \
    "${lean_bin}/lake" --dir "${bsf_work}" --no-cache --wfail build \
    UPProtocol UPProtocol.Proof.Platform.AeneasBridge
  if [ ! -f "${bsf_work}/.lake/build/lib/lean/UPProtocol/Spec/Prelude.olean" ] &&
    [ ! -f "${bsf_work}/.lake/build/lib/lean/UPProtocol.olean" ]; then
    die "up-spec-lean4 build did not produce UPProtocol .olean files" 1
  fi
  stage_init "${bsf_dest}"
  mkdir -p -- "${STAGE}"
  for item in lean-toolchain lakefile.toml lakefile.lean lake-manifest.json \
    UPProtocol UPProtocol.lean bin LICENSE NOTICE .lake/build; do
    if [ -e "${bsf_work}/${item}" ]; then
      mkdir -p -- "${STAGE}/$(dirname -- "${item}")"
      cp -a -- "${bsf_work}/${item}" "${STAGE}/${item}"
    fi
  done
  jq -n --arg c "${SPEC_COMMIT}" --arg t "${SPEC_TAG}" --arg tc "${LEAN_TC}" \
    '{schema: "up-verify-harness-spec-pin-v2", commit: $c, tag: $t, lean_toolchain: $tc}' \
    >"${STAGE}/SPEC_PIN.json"
  chmod 0644 -- "${STAGE}/SPEC_PIN.json"
  scrub_lean_ro_dir "${STAGE}"
  stage_commit "${bsf_dest}" 1
}

mise_ok() {
  mo_bin="${1:-mise}"
  mo_v="$("${mo_bin}" --version 2>/dev/null | grep -oE '[0-9]{4}\.[0-9]+\.[0-9]+' | head -n 1 || true)"
  ver_ge "${mo_v}" "${MISE_MIN_VER}"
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

# Fail closed before mutating $HOME if custom Tier-2 dirs would be overwritten.
if [ "${NEED_TIER2}" -eq 1 ]; then
  if [ -n "${UP_LAKE_PACKAGES_DIR}" ] && [ ! -d "${UP_LAKE_PACKAGES_DIR}/mathlib" ]; then
    guard_custom_dest UP_LAKE_PACKAGES_DIR "${UP_LAKE_PACKAGES_DIR}" "mathlib"
  fi
  if [ -n "${UP_SPEC_DIR}" ] && ! spec_has_olean "${UP_SPEC_DIR}"; then
    guard_custom_dest UP_SPEC_DIR "${UP_SPEC_DIR}" "compiled UPProtocol .olean files"
  fi
fi

if [ "${ONLY_NANODA}" -eq 1 ]; then
  mkdir -p -- "${UP_DATA}/bin" "${UP_DATA}/toolchains"
  UP_DATA_REAL="$(readlink -f -- "${UP_DATA}")"
  lean_bin=""
  if [ -n "${LEAN_KEY}" ]; then
    lean_bin="${ELAN_DIR}/toolchains/${LEAN_KEY}/bin"
  fi
  ensure_nanoda
  exit 0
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
  if [ -z "${MIRROR}" ] && [ "${CARGO_NET_OFFLINE:-}" != "true" ] &&
    [ "${GITHUB_ACTIONS:-}" != "true" ]; then
    fetch_root="${REPO_DIR:-${HARNESS_DIR}/up-cli}"
    for mf in "${fetch_root}/safety-core/Cargo.toml" \
      "${fetch_root}/safety-bindings/Cargo.toml"; do
      if [ -f "${mf}" ] && [ -f "${mf%Cargo.toml}Cargo.lock" ]; then
        cargo "+${RUST_MSRV}" fetch --locked --manifest-path "${mf}"
      fi
    done
    for mf in "${fetch_root}/Cargo.toml" "${fetch_root}/qm/Cargo.toml" \
      "${fetch_root}"/verification/diagnostics/*/Cargo.toml; do
      if [ -f "${mf}" ] && [ -f "${mf%Cargo.toml}Cargo.lock" ]; then
        cargo "+${RUST_ED2024}" fetch --locked --manifest-path "${mf}"
      fi
    done
  fi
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
  if mise_ok "${UP_DATA}/toolchains/mise/bin/mise"; then
    mise_bin="${UP_DATA}/toolchains/mise/bin/mise"
  elif mise_ok mise; then
    mise_bin="$(command -v mise)"
  else
    if [ -n "${MIRROR}" ]; then
      need_zst \
        "mise-v${MISE_MIN_VER}-linux-${MARCH}-musl.tar.zst" \
        "mise-v${MISE_MIN_VER}-linux-${MARCH}-musl.tar.gz"
      extract_arc "${ARC}" "${TMP_DIR}/mise"
    else
      mise_url="https://github.com/jdx/mise/releases/download/v${MISE_MIN_VER}/mise-v${MISE_MIN_VER}-linux-${MARCH}-musl.tar.gz"
      dl_pin "${mise_url}" "${TMP_DIR}/m.tgz" "${MSHA}"
      extract_arc "${TMP_DIR}/m.tgz" "${TMP_DIR}/mise"
    fi
    mkdir -p -- "${UP_DATA}/toolchains/mise/bin"
    install -m 0755 -- "${TMP_DIR}/mise/mise/bin/mise" "${UP_DATA}/toolchains/mise/bin/mise"
    mise_bin="${UP_DATA}/toolchains/mise/bin/mise"
  fi
  expose "${mise_bin}" mise
  mise_data="${MISE_DATA_DIR:-${XDG_DATA}/mise}"
  if [ -n "${MIRROR}" ]; then
    need_mise_unpack=0
    pre_mpaths="$(
      MISE_TRUSTED_CONFIG_PATHS="${HARNESS_DIR}" \
        "${mise_bin}" -C "${HARNESS_DIR}" bin-paths 2>/dev/null | tr '\n' ':' || true
    )"
    pre_mpaths="${pre_mpaths%:}"
    if [ -z "${pre_mpaths}" ]; then
      need_mise_unpack=1
    else
      for tool in just shellcheck shfmt actionlint taplo cargo-deny cargo-nextest cargo-hack cargo-machete; do
        if ! PATH="${pre_mpaths}" command -v "${tool}" >/dev/null 2>&1; then
          need_mise_unpack=1
          break
        fi
      done
    fi
    if [ "${need_mise_unpack}" -eq 1 ]; then
      need_zst "mise-installs-${TRIPLE}.tar.zst"
      extract_arc "${ARC}" "${mise_data}"
    fi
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
  for tool in just shellcheck shfmt actionlint taplo cargo-deny cargo-nextest cargo-hack cargo-machete; do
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
  export PATH="${UP_DATA}/bin:${UP_DATA}/toolchains/nanoda:${lean_bin}:${PATH}"
  for bin in lean lake leanexport; do
    expose "${lean_bin}/${bin}" "${bin}"
  done

  ensure_nanoda

  ulc_dir="${UP_DATA}/toolchains/up-lean-check"
  if ulc_needs_install; then
    if fetch_any \
      "up-lean-check-${REL_VER}-${TRIPLE}.tar.zst" \
      "up-lean-check-${TRIPLE}.tar.zst" \
      "up-lean-check-${TRIPLE}.tar.gz"; then
      stage_init "${ulc_dir}"
      extract_arc "${ARC}" "${STAGE}"
      [ -e "${STAGE}/up-lean-check" ] || die "archive missing up-lean-check: ${ARC}" 1
      printf 'prebuilt %s %s\n' "${REL_VER}" "${LEAN_TC}" >"${STAGE}/.stamp"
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
      lean_jobs="$(resolve_lean_jobs)"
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
  if [ ! -d "${pkgs_dest}/mathlib" ] ||
    { [ -f "${pkgs_dest}/proofwidgets/widget/package-lock.json" ] &&
      [ ! -f "${pkgs_dest}/proofwidgets/widget/package-lock.json.hash" ]; }; then
    if [ -n "${UP_LAKE_PACKAGES_DIR}" ]; then
      guard_custom_dest UP_LAKE_PACKAGES_DIR "${pkgs_dest}" "mathlib"
    fi
    if fetch_any \
      "lean-packages-${LEAN_VER}.tar.zst" \
      "lean-template-packages-${LEAN_VER}.tar.zst" \
      "lean-template-packages-${LEAN_VER}.tar.gz" \
      "lean-packages-${LEAN_VER}.tar.gz"; then
      unpack_atomic "${pkgs_dest}" mathlib "${ARC}" 1
    elif [ -n "${MIRROR}" ]; then
      die "archive missing: lean-packages-${LEAN_VER}.tar.zst in mirror: ${MIRROR}" 1
    else
      hydrate_lean_packages "${pkgs_dest}" "${aeneas_dir}/backends/lean"
    fi
  fi

  spec_dest="${UP_SPEC_DIR:-${XDG_CACHE}/up/spec-${SPEC_SHA12}}"
  if ! spec_has_olean "${spec_dest}"; then
    if [ -n "${UP_SPEC_DIR}" ]; then
      guard_custom_dest UP_SPEC_DIR "${spec_dest}" "compiled UPProtocol .olean files"
    fi
    spec_z="up-spec-lean4-${SPEC_SHA12}.tar.zst"
    spec_g="up-spec-lean4-${SPEC_SHA12}.tar.gz"
    if [ -n "${MIRROR}" ]; then
      need_zst "${spec_z}" "${spec_g}"
      unpack_atomic "${spec_dest}" .lake "${ARC}" 1
    elif fetch_from "${SPEC_RELEASE_BASE}" dl-spec "${spec_z}" "${spec_g}" ||
      fetch_from "${SPEC_UPSTREAM_BASE}" dl-spec-up "${spec_z}" "${spec_g}" ||
      fetch_any "${spec_z}" "${spec_g}"; then
      unpack_atomic "${spec_dest}" .lake "${ARC}" 1
    else
      build_spec_from_source "${spec_dest}"
    fi
    if ! spec_has_olean "${spec_dest}"; then
      die "spec store missing compiled UPProtocol .olean files: ${spec_dest}" 1
    fi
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
  if [ -f "${kdir}/rust-toolchain-version" ]; then
    kani_tc="$(tr -d '[:space:]' <"${kdir}/rust-toolchain-version")"
    if [ -n "${kani_tc}" ] && [ ! -d "${RUSTUP_DIR}/toolchains/${kani_tc}-${TRIPLE}" ] &&
      [ ! -d "${RUSTUP_DIR}/toolchains/${kani_tc}" ]; then
      if [ -n "${MIRROR}" ]; then
        need_zst "rust-${kani_tc}-${TRIPLE}.tar.zst"
        extract_arc "${ARC}" "${RUSTUP_DIR}/toolchains"
      else
        rust_tc "${kani_tc}"
      fi
    fi
  fi
  expose "${kdir}/bin/kani-driver" kani-driver
fi

if [ "${NEED_TIER1}" -eq 1 ] && ! command -v shfmt >/dev/null 2>&1; then
  printf 'bootstrap.sh: WARN: shfmt not found (optional; install OS package shfmt for script formatting)\n' >&2
fi

printf 'bootstrap.sh: complete (tier=%s). up is exposed at %s/up (private toolchains live in %s).\n' \
  "${TIER}" "${LOCAL_BIN}" "${UP_DATA}"
printf 'Ensure %s is on PATH (default on most Linux distros), then run %s/doctor.sh\n' \
  "${LOCAL_BIN}" "${SCRIPT_DIR}"
