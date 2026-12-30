#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Parallel idempotent cloner over registry/repo-profiles.json (or optional manifest).
set -eu

SCRIPT_PATH="$(readlink -f -- "$0")"
HARNESS_DIR="${SCRIPT_PATH%/*/*}"
DEFAULT_UPSTREAM="https://github.com/eclipse-uprotocol"
DEST=.
CLI_DEST=0
FORK_BASE="${FORK_BASE:-}"
USE_HTTPS=0
DEFAULT_BRANCH=""
CLI_BRANCH=0
MANIFEST_FILE="${UP_REPOS_MANIFEST:-}"
EXPLICIT_MANIFEST=0
if [ -n "${MANIFEST_FILE}" ]; then
  EXPLICIT_MANIFEST=1
fi
INSTALL_HOOKS=1
DRY_RUN=0
BEST_EFFORT=0
ONLY_CSV=""
JOBS=4
TMP_DIR=""
REGISTRY_FILE="${HARNESS_DIR}/registry/repo-profiles.json"
SPEC_PIN_FILE="${HARNESS_DIR}/registry/SPEC_PIN.json"
HOOKS_DIR="${HARNESS_DIR}/git-hooks"

die() {
  printf 'clone-all.sh: ERROR: %s\n' "$1" >&2
  exit "${2:-1}"
}

usage() {
  cat <<'EOF'
Usage: clone-all.sh [--dir|--dest DIR] [--org ORG | --fork-base URL] [--https] [--branch NAME]
                    [--only CSV] [--best-effort] [--hooks|--no-hooks] [--dry-run]
                    [--jobs N] [--manifest FILE] [--registry FILE] [-h|--help]
Clones active repositories from registry/repo-profiles.json (default org: eclipse-uprotocol).
Supports --only <csv>, --best-effort (skip 404s with summary), and --manifest (JSON or TOML via taplo).
EOF
}

cleanup() {
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf -- "${TMP_DIR}"
  fi
}

trap cleanup EXIT INT TERM

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dir | --dest)
      [ "$#" -ge 2 ] || die "$1 requires dir" 2
      DEST="$2"
      CLI_DEST=1
      shift
      ;;
    --manifest)
      [ "$#" -ge 2 ] || die "--manifest requires file" 2
      MANIFEST_FILE="$2"
      EXPLICIT_MANIFEST=1
      shift
      ;;
    --fork-base | --url-base)
      [ "$#" -ge 2 ] || die "$1 requires URL" 2
      FORK_BASE="$2"
      shift
      ;;
    --org)
      [ "$#" -ge 2 ] || die "--org requires org" 2
      FORK_BASE="https://github.com/$2"
      shift
      ;;
    --https)
      USE_HTTPS=1
      ;;
    --branch)
      [ "$#" -ge 2 ] || die "--branch requires name" 2
      DEFAULT_BRANCH="$2"
      CLI_BRANCH=1
      shift
      ;;
    --only)
      [ "$#" -ge 2 ] || die "--only requires csv" 2
      ONLY_CSV="${ONLY_CSV:+${ONLY_CSV},}$2"
      shift
      ;;
    --best-effort)
      BEST_EFFORT=1
      ;;
    --hooks)
      INSTALL_HOOKS=1
      ;;
    --no-hooks)
      INSTALL_HOOKS=0
      ;;
    --dry-run)
      DRY_RUN=1
      ;;
    --jobs)
      [ "$#" -ge 2 ] || die "--jobs requires N" 2
      JOBS="$2"
      shift
      ;;
    --registry)
      [ "$#" -ge 2 ] || die "--registry requires file" 2
      REGISTRY_FILE="$2"
      shift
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

case "${JOBS}" in
  '' | *[!0-9]* | 0)
    die "--jobs must be a positive integer: ${JOBS}" 2
    ;;
esac

for req in git jq xargs tr mktemp; do
  command -v "${req}" >/dev/null 2>&1 || die "missing prereq: ${req}" 1
done

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/up-clone-all.XXXXXXXX")"
if [ "${EXPLICIT_MANIFEST}" -eq 1 ]; then
  [ -f "${MANIFEST_FILE}" ] || die "manifest not found: ${MANIFEST_FILE}" 2
elif [ -z "${MANIFEST_FILE}" ]; then
  cfg_dir="${XDG_CONFIG_HOME:-${HOME:+${HOME}/.config}}"
  cand="${UP_REPOS_CONFIG:-${cfg_dir:+${cfg_dir}/up/repos.toml}}"
  if [ -n "${cand}" ] && [ -f "${cand}" ]; then
    MANIFEST_FILE="${cand}"
  fi
fi

SOURCE_JSON="${REGISTRY_FILE}"
if [ -n "${MANIFEST_FILE}" ]; then
  case "${MANIFEST_FILE}" in
    *.json)
      SOURCE_JSON="${MANIFEST_FILE}"
      ;;
    *)
      xdg_data="${XDG_DATA_HOME:-${HOME:+${HOME}/.local/share}}"
      TAPLO_BIN=""
      if [ -n "${xdg_data}" ] && [ -x "${xdg_data}/up/bin/taplo" ]; then
        TAPLO_BIN="${xdg_data}/up/bin/taplo"
      elif TAPLO_BIN="$(command -v taplo 2>/dev/null)" && [ -x "${TAPLO_BIN}" ]; then
        :
      else
        die "taplo required for TOML manifest: ${MANIFEST_FILE}" 1
      fi
      "${TAPLO_BIN}" get -f "${MANIFEST_FILE}" -o json >"${TMP_DIR}/manifest.json" ||
        die "invalid TOML manifest: ${MANIFEST_FILE}" 2
      SOURCE_JSON="${TMP_DIR}/manifest.json"
      ;;
  esac
  if [ "${CLI_DEST}" -eq 0 ]; then
    mf_root="$(jq -r '.workspace_root // empty' "${SOURCE_JSON}")"
    if [ -n "${mf_root}" ]; then
      DEST="${mf_root}"
    fi
  fi
else
  [ -f "${REGISTRY_FILE}" ] || die "registry not found: ${REGISTRY_FILE}" 2
fi

if [ "${DRY_RUN}" -eq 0 ]; then
  mkdir -p -- "${DEST}"
  DEST="$(readlink -f -- "${DEST}")"
elif [ -d "${DEST}" ]; then
  DEST="$(readlink -f -- "${DEST}")"
else
  case "${DEST}" in
    /*)
      :
      ;;
    *)
      DEST="${PWD}/${DEST}"
      ;;
  esac
fi

case "${DEST}/" in
  "${HARNESS_DIR}/"*)
    die "refusing to clone inside harness directory (${HARNESS_DIR}); pass --dir .." 2
    ;;
esac
if [ -e "${DEST}/.git" ]; then
  die "refusing to nest clones inside git repository (${DEST}); pass --dir <parent>" 2
fi

if [ "${INSTALL_HOOKS}" -eq 1 ]; then
  for hook in pre-commit commit-msg pre-push; do
    if [ ! -x "${HOOKS_DIR}/${hook}" ]; then
      die "missing executable hook ${HOOKS_DIR}/${hook} (pass --no-hooks to skip)" 1
    fi
  done
fi

SPEC_COMMIT=""
if [ -f "${SPEC_PIN_FILE}" ]; then
  SPEC_COMMIT="$(
    jq -er '.commit | select(type == "string" and length > 0)' "${SPEC_PIN_FILE}"
  )" || die "invalid SPEC_PIN.json: ${SPEC_PIN_FILE}" 1
fi

TASKS_NUL="${TMP_DIR}/tasks.nul"
jq -r --arg dest "${DEST}" --arg def_up "${DEFAULT_UPSTREAM}" --arg fork_base "${FORK_BASE%/}" \
  --argjson use_https "${USE_HTTPS}" --arg def_branch "${DEFAULT_BRANCH}" \
  --argjson cli_branch "${CLI_BRANCH}" --arg spec_pin "${SPEC_COMMIT}" --arg only_csv "${ONLY_CSV}" '
  def rtrim: sub("/+$"; "");
  def to_https:
    if startswith("ssh://git@") then
      sub("^ssh://git@(?<h>[^/:]+)(:[0-9]+)?(?<t>/|$)";
        "https://\(.h)\(.t)")
    elif startswith("git@") and contains(":") then "https://" + (ltrimstr("git@") | sub(":"; "/"))
    else . end;
  def norm_path:
    if . == "" then ""
    else
      startswith("/") as $abs
      | reduce (split("/")[] | select(. != "" and . != ".")) as $seg (
          [];
          if $seg == ".." then
            if (length > 0) and (.[-1] != "..") then .[:-1]
            elif $abs then .
            else . + [$seg] end
          else . + [$seg] end
        )
      | if $abs then "/" + join("/")
        elif length == 0 then "."
        else join("/") end
    end;
  ($dest | norm_path) as $droot |
  (if $droot == "/" then "/" else ($droot + "/") end) as $dpre |
  ((if $fork_base != "" then $fork_base
    elif (.fork_base // "") != "" then .fork_base
    elif (.owner_namespace // "") != "" then "https://github.com/" + .owner_namespace
    else $def_up end) | rtrim) as $fb |
  (if $def_branch != "" then $def_branch else (.default_branch // "") end) as $br0 |
  (.upstream_pushurl // "") as $top_push |
  ([(.readonly_repos // [])[], (.skip_repos // [])[]]
   | map(select(type == "string" and length > 0))) as $raw_skip |
  ($raw_skip
   | map(
       rtrim
       | select(length > 0 and (contains("/") | not))
     )
   | unique) as $skip_names |
  ($raw_skip
   | map(
       rtrim
       | select(length > 0 and contains("/"))
       | if startswith("/") then norm_path
         else (($dpre + .) | norm_path) end
     )
   | unique) as $skip_paths |
  (if (((.repos // {} | length) + (.lean // {} | length)) > 0) then
     ((.repos // {}) | to_entries | map({name: .key, kind: "repo", v: (.value // {})})) +
     ((.lean // {}) | to_entries | map({name: .key, kind: "lean", v: (.value // {})}))
   else
     ([(.lean_repos // [])[]
       | if type == "string" then
           {name: ., kind: "lean", v: {}}
         elif (.name // "") != "" then
           {name: .name, kind: "lean", v: .}
         else empty end] +
      [(.repositories // [])[]
       | if type == "string" then
           {name: ., kind: (if . == "up-spec-lean4" then "lean" else "repo" end), v: {}}
         elif (.name // "") != "" then
           {name: .name, kind: (if .name == "up-spec-lean4" then "lean" else "repo" end), v: .}
         else empty end])
     | unique_by(.name)
   end)
  | map(
      (.v // {}) as $v
      | (($v.local_path // "") | norm_path) as $lp
      | (
          if $lp == "" then ($dpre + .name)
          elif ($lp | startswith("/")) then $lp
          else ($dpre + $lp) end
        | norm_path) as $dir
      | {
          name, kind, lp: $lp, dir: $dir,
          base: ($dir | split("/") | last),
          url: (
            (if $fork_base != "" or (($v.origin_url // "") == "") then
              ($fb + "/" + .name + ".git")
            else $v.origin_url end)
            | if $use_https == 1 then to_https else . end
          ),
          branch: (if $cli_branch == 1 then $br0 else ($v.active_branch // $br0) end),
          up: ($v.upstream // ""),
          up_push: (
            if ($v.upstream // "") == "" then ""
            else ($v.upstream_pushurl // $top_push) end
          ),
          pin: (
            $v.pinned_commit
            // (if .kind == "lean" or .name == "up-spec-lean4" then $spec_pin else "" end)
          )
        }
    )
  | map(
      select(
        .dir as $d
        | (
            ([.name, .base] | any(. as $k | ($skip_names | index($k)) != null))
            or (($skip_paths | index($d)) != null)
          )
        | not
      )
    ) as $rows |
  if $only_csv != "" then
    ($only_csv | split(",") | map(gsub("^\\s+|\\s+$"; ""))) as $want |
    if any($want[]; . == "") then error("empty repository name in --only") else . end |
    ([$rows[].name]) as $avail |
    ($want | map(select(. as $w | ($avail | index($w)) | not))) as $missing |
    if ($missing | length) > 0 then
      error("--only repository not found in active roster: " + $missing[0])
    else . end |
    $rows | map(select(.name as $n | ($want | index($n)) != null))
  else $rows end |
  .[] | [.name, .kind, .dir, .url, .branch, .up, .up_push, .pin] | join("\u001f")
' "${SOURCE_JSON}" >"${TMP_DIR}/tasks.txt" || die "failed to resolve repository roster" 2
tr '\n' '\0' <"${TMP_DIR}/tasks.txt" >"${TASKS_NUL}"

[ -s "${TASKS_NUL}" ] || die "no active repositories to process" 1
STATUS_DIR="${TMP_DIR}/status"
mkdir -p -- "${STATUS_DIR}"
export CLONE_INSTALL_HOOKS="${INSTALL_HOOKS}"
export CLONE_HOOKS_DIR="${HOOKS_DIR}"
export CLONE_HARNESS_DIR="${HARNESS_DIR}"
export CLONE_DRY_RUN="${DRY_RUN}"
export CLONE_BEST_EFFORT="${BEST_EFFORT}"
export CLONE_STATUS_DIR="${STATUS_DIR}"
export GIT_TERMINAL_PROMPT=0

xargs -0 -P "${JOBS}" -n 1 sh -eu -c '
  sep="$(printf "\037")"
  rec="$1"
  name="${rec%%"${sep}"*}"
  rec="${rec#*"${sep}"}"
  kind="${rec%%"${sep}"*}"
  rec="${rec#*"${sep}"}"
  dir="${rec%%"${sep}"*}"
  rec="${rec#*"${sep}"}"
  url="${rec%%"${sep}"*}"
  rec="${rec#*"${sep}"}"
  branch="${rec%%"${sep}"*}"
  rec="${rec#*"${sep}"}"
  up_url="${rec%%"${sep}"*}"
  rec="${rec#*"${sep}"}"
  up_push="${rec%%"${sep}"*}"
  pin="${rec#*"${sep}"}"

  safe="$(printf "%s" "${name}" | tr "/" "_")"
  tmp_stage=""
  cleanup_tmp() {
    if [ -n "${tmp_stage}" ] && [ -e "${tmp_stage}" ]; then
      rm -rf -- "${tmp_stage}"
    fi
    tmp_stage=""
  }
  on_sig() {
    cleanup_tmp
    exit 130
  }
  trap cleanup_tmp EXIT
  trap on_sig INT TERM

  cloned=0
  if [ ! -e "${dir}/.git" ]; then
    if [ -e "${dir}" ] || [ -L "${dir}" ]; then
      printf "clone-all.sh: ERROR: destination exists and is not a git repo: %s\n" "${dir}" >&2
      exit 1
    fi
    if [ "${CLONE_DRY_RUN}" -eq 1 ]; then
      printf "[DRY-RUN] clone %s -> %s (branch=%s)\n" "${url}" "${dir}" "${branch:-default}"
      exit 0
    fi
    dest_parent="${dir%/*}"
    dest_parent="${dest_parent:-/}"
    mkdir -p -- "${dest_parent}"
    tmp_stage="$(mktemp -d "${dest_parent}/.${safe}.clone.XXXXXX")"
    tmp_dest="${tmp_stage}/repo"
    clone_rc=0
    err_f="${CLONE_STATUS_DIR}/${safe}.err"
    if [ "${CLONE_BEST_EFFORT}" -eq 1 ]; then
      git clone --quiet ${branch:+--branch "${branch}"} -- "${url}" "${tmp_dest}" 2>"${err_f}" ||
        clone_rc=$?
      if [ "${clone_rc}" -ne 0 ]; then
        cleanup_tmp
        not_found_pat="(not found|could not read Username|404|does not appear to be a git repository)"
        if grep -Eqi "${not_found_pat}" "${err_f}"; then
          printf "[SKIP] %s (unavailable/404: %s)\n" "${name}" "${url}" >&2
          printf "missing\n" >"${CLONE_STATUS_DIR}/${safe}.status"
          exit 0
        fi
        cat -- "${err_f}" >&2
        printf "clone-all.sh: ERROR: clone failed for %s (%s)\n" "${name}" "${url}" >&2
        exit "${clone_rc}"
      fi
    else
      if ! git clone --quiet ${branch:+--branch "${branch}"} -- "${url}" "${tmp_dest}"; then
        if [ "${url#git@}" != "${url}" ] || [ "${url#ssh://}" != "${url}" ]; then
          printf "clone-all.sh: hint: retry with --https or --fork-base https://...\n" >&2
        fi
        exit 1
      fi
    fi
    if [ "${kind}" = "lean" ] && [ -n "${pin}" ]; then
      want="$(git -C "${tmp_dest}" rev-parse --verify --quiet "${pin}^{commit}")" || want=""
      if [ -z "${want}" ]; then
        cleanup_tmp
        printf "clone-all.sh: ERROR: %s failed pin %s\n" "${name}" "${pin}" >&2
        exit 1
      fi
      git -C "${tmp_dest}" checkout --quiet --detach "${want}"
    fi
    if [ -e "${dir}" ] || [ -L "${dir}" ]; then
      cleanup_tmp
      printf "clone-all.sh: ERROR: destination appeared during clone: %s\n" "${dir}" >&2
      exit 1
    fi
    mv -- "${tmp_dest}" "${dir}"
    rmdir -- "${tmp_stage}"
    tmp_stage=""
    cloned=1
    printf "cloned\n" >"${CLONE_STATUS_DIR}/${safe}.status"
    printf "[CLONE] %s\n" "${name}"
  else
    if ! git -C "${dir}" rev-parse --git-dir >/dev/null 2>&1; then
      printf "clone-all.sh: ERROR: invalid git repo: %s\n" "${dir}" >&2
      exit 1
    fi
    printf "existing\n" >"${CLONE_STATUS_DIR}/${safe}.status"
    if [ "${CLONE_DRY_RUN}" -eq 1 ]; then
      printf "[SKIP] %s (already cloned)\n" "${name}"
      exit 0
    fi
    if [ "${kind}" != "lean" ]; then
      printf "[SKIP] %s (already cloned)\n" "${name}"
    fi
  fi

  if [ -n "${up_url}" ]; then
    if ! git -C "${dir}" remote get-url upstream >/dev/null 2>&1; then
      git -C "${dir}" remote add upstream -- "${up_url}"
    fi
    if [ -n "${up_push}" ]; then
      git -C "${dir}" remote set-url --push upstream "${up_push}"
    fi
  fi

  if [ "${kind}" = "lean" ] && [ -n "${pin}" ] && [ "${cloned}" -eq 0 ]; then
    want="$(git -C "${dir}" rev-parse --verify --quiet "${pin}^{commit}")" || want=""
    cur="$(git -C "${dir}" rev-parse HEAD)"
    if [ "${cur}" = "${want}" ]; then
      printf "[SKIP] %s (at pin)\n" "${name}"
    else
      printf "[WARN] %s HEAD=%s != pin %s\n" "${name}" "${cur}" "${pin}" >&2
    fi
  fi

  if [ "${CLONE_INSTALL_HOOKS}" -ne 0 ]; then
    if [ -f "${dir}/.git" ]; then
      wt_cfg="$(git -C "${dir}" config --bool --get extensions.worktreeConfig 2>/dev/null)" ||
        wt_cfg=""
      if [ "${wt_cfg}" = "true" ]; then
        git -C "${dir}" config --worktree core.hooksPath "${CLONE_HOOKS_DIR}"
      else
        printf "[WARN] %s: linked worktree without extensions.worktreeConfig=true; skipping hooksPath\n" \
          "${name}" >&2
      fi
    else
      git -C "${dir}" config --local core.hooksPath "${CLONE_HOOKS_DIR}"
    fi
  fi
' _ <"${TASKS_NUL}"

if [ "${BEST_EFFORT}" -eq 1 ] && [ "${DRY_RUN}" -eq 0 ]; then
  be_c=0
  be_e=0
  be_m=0
  for status_file in "${STATUS_DIR}"/*.status; do
    [ -f "${status_file}" ] || continue
    case "$(cat -- "${status_file}")" in
      cloned)
        be_c=$((be_c + 1))
        ;;
      existing)
        be_e=$((be_e + 1))
        ;;
      missing)
        be_m=$((be_m + 1))
        ;;
    esac
  done
  printf 'clone-all.sh: summary: cloned=%d existing=%d skipped_unavailable=%d\n' \
    "${be_c}" "${be_e}" "${be_m}"
fi
