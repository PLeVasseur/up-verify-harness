#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Deterministic relocatable Lean 4 RO store (.tar.zst + SHA256SUMS) packer.
# PRODUCTION = NO-GO · SILICON_QUALIFICATION = NO-GO · ASIL-B = NO-GO
# QEMU_EMULATED_ONLY · PRODUCT_QUALIFICATION_PASS = false
set -eu

MODE=spec
NO_BUILD=0
WITH_OBJ=0
STAGE=""

die() {
  printf 'pack-lean-spec.sh: ERROR: %s\n' "$1" >&2
  exit "${2:-1}"
}

usage() {
  printf 'Usage:\n  pack-lean-spec.sh [--no-build] [--no-obj|--with-obj] <spec-dir> <out.tar.zst>\n'
  printf '  pack-lean-spec.sh --packages [--no-obj|--with-obj] <packages-dir> <out.tar.zst>\n'
}

cleanup() {
  if [ -n "${STAGE}" ] && [ -d "${STAGE}" ]; then
    chmod -R u+w -- "${STAGE}" 2>/dev/null || :
    rm -rf -- "${STAGE}"
  fi
}

trap cleanup EXIT INT TERM

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    --packages)
      MODE=packages
      NO_BUILD=1
      shift
      ;;
    --no-build)
      NO_BUILD=1
      shift
      ;;
    --with-obj)
      WITH_OBJ=1
      shift
      ;;
    --no-obj)
      WITH_OBJ=0
      shift
      ;;
    --)
      shift
      break
      ;;
    -*)
      die "unknown option: $1" 2
      ;;
    *)
      break
      ;;
  esac
done

if [ "$#" -ne 2 ]; then
  usage >&2
  exit 2
fi

for req in jq tar zstd sha256sum grep sed; do
  command -v "${req}" >/dev/null 2>&1 || die "missing prereq: ${req}" 1
done

[ -d "$1" ] || die "input dir not found: $1" 2

SRC_DIR="$(readlink -f -- "$1")"
LAKE_BIN=""
if [ "${MODE}" = "spec" ] && [ "${NO_BUILD}" -eq 0 ]; then
  [ -f "${SRC_DIR}/lean-toolchain" ] || die "missing lean-toolchain in ${SRC_DIR}" 1
  lean_tc="$(tr -d '[:space:]' <"${SRC_DIR}/lean-toolchain")"
  [ -n "${lean_tc}" ] || die "empty lean-toolchain in ${SRC_DIR}" 1
  lean_key="$(printf '%s' "${lean_tc}" | sed 's|/|--|g; s|:|---|g')"
  elan_lake="${ELAN_HOME:-${HOME}/.elan}/toolchains/${lean_key}/bin/lake"
  up_lake="${XDG_DATA_HOME:-${HOME}/.local/share}/up/bin/lake"
  if [ -x "${elan_lake}" ]; then
    LAKE_BIN="${elan_lake}"
  elif [ -x "${up_lake}" ]; then
    LAKE_BIN="${up_lake}"
  elif LAKE_BIN="$(command -v lake 2>/dev/null)" && [ -x "${LAKE_BIN}" ]; then
    :
  else
    die "missing prereq: lake (expected ${elan_lake})" 1
  fi
fi
OUT_DIR="$(dirname -- "$2")"
mkdir -p -- "${OUT_DIR}"
OUT_DIR="$(readlink -f -- "${OUT_DIR}")"
ARCHIVE_NAME="$(basename -- "$2")"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/up-pack-lean.XXXXXXXX")"
chmod 0755 -- "${STAGE}"

if [ "${MODE}" = "spec" ]; then
  if [ -L "${SRC_DIR}/.lake" ] || [ -L "${SRC_DIR}/.lake/packages" ]; then
    die ".lake and .lake/packages must not be symlinks: ${SRC_DIR}" 1
  fi
  if [ -d "${SRC_DIR}/.lake/packages" ]; then
    pkg_links="$(find "${SRC_DIR}/.lake/packages" -maxdepth 2 -type l)"
    [ -z "${pkg_links}" ] || die ".lake/packages must not contain symlinks: ${pkg_links}" 1
  fi
  if [ "${NO_BUILD}" -eq 0 ]; then
    lean_jobs="${LEAN_NUM_THREADS:-$(nproc 2>/dev/null || printf 2)}"
    case "${lean_jobs}" in
      '' | *[!0-9]* | 0)
        lean_jobs=2
        ;;
    esac
    if [ "${lean_jobs}" -gt 6 ]; then
      lean_jobs=6
    fi
    (
      cd "${SRC_DIR}"
      env -u MIMALLOC_PURGE_DELAY -u LEAN_CC -u LEAN_AR -u LEAN_SYSROOT \
        -u LAKE_OVERRIDE_LEAN -u LEAN \
        LAKE_NO_CACHE=1 LAKE_ARTIFACT_CACHE=false LAKE_RESTORE_ARTIFACTS=false \
        LAKE_CACHE_DIR="" ELAN_AUTO_INSTALL=0 UV_USE_IO_URING=0 \
        LEAN_NUM_THREADS="${lean_jobs}" \
        "${LAKE_BIN}" --no-cache --wfail build UPProtocol UPProtocol.Proof.Platform.AeneasBridge
    )
  fi
  if [ -f "${SRC_DIR}/lakefile.toml" ]; then
    lakefile="lakefile.toml"
  elif [ -f "${SRC_DIR}/lakefile.lean" ]; then
    lakefile="lakefile.lean"
  else
    die "missing lakefile.toml or lakefile.lean in ${SRC_DIR}" 1
  fi
  for item in lean-toolchain "${lakefile}" lake-manifest.json UPProtocol .lake/build; do
    [ -e "${SRC_DIR}/${item}" ] || die "missing ${item} in ${SRC_DIR}" 1
    mkdir -p -- "${STAGE}/$(dirname -- "${item}")"
    cp -a -- "${SRC_DIR}/${item}" "${STAGE}/${item}"
  done
  for opt in UPProtocol.lean bin SPEC_PIN.json LICENSE NOTICE; do
    if [ -e "${SRC_DIR}/${opt}" ]; then
      cp -a -- "${SRC_DIR}/${opt}" "${STAGE}/${opt}"
    fi
  done
  chmod -R u+w -- "${STAGE}"
  symlinks="$(find "${STAGE}" -type l)"
  [ -z "${symlinks}" ] || die "staged spec tree contains forbidden symlinks: ${symlinks}" 1
  if [ ! -f "${STAGE}/.lake/build/lib/lean/UPProtocol.olean" ] &&
    [ ! -f "${STAGE}/.lake/build/lib/lean/UPProtocol/Spec/Prelude.olean" ]; then
    die "missing compiled UPProtocol .olean files in ${SRC_DIR}/.lake/build" 1
  fi
  if [ -f "${STAGE}/SPEC_PIN.json" ] &&
    jq -e '(.commit // .spec_pin.commit) | type == "string" and test("^[0-9a-fA-F]{12,}$")' \
      "${STAGE}/SPEC_PIN.json" >/dev/null 2>&1; then
    :
  else
    spec_commit=""
    spec_tag=""
    if [ -e "${SRC_DIR}/.git" ] && command -v git >/dev/null 2>&1 &&
      spec_commit="$(git -C "${SRC_DIR}" rev-parse --verify HEAD 2>/dev/null)"; then
      spec_tag="$(git -C "${SRC_DIR}" describe --tags --exact-match HEAD 2>/dev/null || true)"
    fi
    if [ -z "${spec_commit}" ] && [ -f "${SRC_DIR}/SPEC_SEAL.json" ]; then
      spec_commit="$(
        jq -er '(.commit // .spec_pin.commit // .spec_rev)
          | select(type == "string" and test("^[0-9a-fA-F]{12,}$"))' \
          "${SRC_DIR}/SPEC_SEAL.json" 2>/dev/null || true
      )"
    fi
    if [ -z "${spec_commit}" ] && [ -n "${UP_SPEC_REV:-}" ]; then
      spec_commit="${UP_SPEC_REV}"
    fi
    if [ -z "${spec_commit}" ]; then
      base_name="$(basename -- "${SRC_DIR}")"
      case "${base_name}" in
        spec-*)
          spec_commit="${base_name#spec-}"
          ;;
      esac
    fi
    if ! printf '%s\n' "${spec_commit}" | grep -Eq '^[0-9a-fA-F]{12,}$'; then
      die "cannot determine spec commit for SPEC_PIN.json (set UP_SPEC_REV or pack from git checkout)" 1
    fi
    spec_tc="$(tr -d '[:space:]' <"${SRC_DIR}/lean-toolchain")"
    [ -n "${spec_tc}" ] || die "empty lean-toolchain in ${SRC_DIR}" 1
    jq -n --arg c "${spec_commit}" --arg t "${spec_tag}" --arg tc "${spec_tc}" \
      '{schema: "up-verify-harness-spec-pin-v2", commit: $c, tag: $t, lean_toolchain: $tc}' \
      >"${STAGE}/SPEC_PIN.json"
    chmod 0644 -- "${STAGE}/SPEC_PIN.json"
  fi
else
  [ ! -L "$1" ] || die "packages dir must not be a symlink: $1" 1
  copied=0
  for entry in "${SRC_DIR}"/*; do
    [ -e "${entry}" ] || continue
    [ ! -L "${entry}" ] || die "top-level package entry must not be a symlink: ${entry}" 1
    if [ -d "${entry}" ]; then
      cp -a -- "${entry}" "${STAGE}/${entry##*/}"
      copied=$((copied + 1))
    fi
  done
  [ "${copied}" -gt 0 ] || die "no package directories found under ${SRC_DIR}" 2
  chmod -R u+w -- "${STAGE}"
  find "${STAGE}" -name '.git' -prune -exec rm -rf -- {} +
  find "${STAGE}" -type l -exec rm -f -- {} +
fi

find "${STAGE}" -type f \
  \( -name '*.setup.json' -o -name '*.ir.setup.json' -o -name 'build.barrel.trace' \) \
  -exec rm -f -- {} +
if [ "${WITH_OBJ}" -eq 0 ]; then
  find "${STAGE}" -type f \
    \( -name '*.c.o.export' -o -name '*.c.o.export.hash' -o -name '*.c.o.export.trace' \) \
    -exec rm -f -- {} +
fi
find "${STAGE}" -type f -name '*.trace' -exec sh -eu -c '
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

tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "${STAGE}" \
  -I "zstd -T${ZSTD_THREADS:-2} -${ZSTD_LEVEL:-19}" -cf "${OUT_DIR}/${ARCHIVE_NAME}" .
(
  cd "${OUT_DIR}"
  pat="$(printf '%s' "${ARCHIVE_NAME}" | sed 's/[.[\*^()+?{|$]/\\&/g')"
  if [ -f SHA256SUMS ]; then
    grep -Ev "^[0-9a-fA-F]{64} [ *](\./)?${pat}$" SHA256SUMS >SHA256SUMS.tmp || true
  else
    : >SHA256SUMS.tmp
  fi
  sha256sum "${ARCHIVE_NAME}" >>SHA256SUMS.tmp
  mv -- SHA256SUMS.tmp SHA256SUMS
)
printf 'pack-lean-spec.sh: wrote %s and %s/SHA256SUMS\n' "${OUT_DIR}/${ARCHIVE_NAME}" "${OUT_DIR}"
