# SPDX-License-Identifier: Apache-2.0
# Developer task runner for up-verify-harness and uProtocol repositories.

set shell := ["env", "-u", "MIMALLOC_PURGE_DELAY", "bash", "-euo", "pipefail", "-c"]
set positional-arguments

harness := source_directory()
workspace_root := parent_directory(harness)
UP := env("UP_BIN", "up")
export UP_WRAP := env("UP_WRAP", "")

[doc("List available recipes.")]
[no-cd]
default:
    @"{{ just_executable() }}" --justfile "{{ source_file() }}" --list

[doc("Fast inner-loop verification via up verify --fast.")]
[no-cd]
fast repo="." *args:
    "{{ UP }}" --repo "$1" verify --fast "${@:2}"

[doc("Full verification via up verify (prefix with UP_WRAP if set).")]
[no-cd]
verify repo="." *args:
    #!/usr/bin/env bash
    set -euo pipefail
    unset MIMALLOC_PURGE_DELAY
    wrap=()
    IFS=' ' read -ra wrap <<< "${UP_WRAP}"
    exec "${wrap[@]+"${wrap[@]}"}" "{{ UP }}" --repo "$1" verify "${@:2}"

[doc("Workspace layout, profile, and dependency boundary audit.")]
[no-cd]
boundary repo="." *args:
    "{{ UP }}" --repo "$1" boundary "${@:2}"

[doc("Formal extraction, Lean 4, and nanoda proof verification.")]
[no-cd]
proofs repo="." *args:
    #!/usr/bin/env bash
    set -euo pipefail
    unset MIMALLOC_PURGE_DELAY
    wrap=()
    IFS=' ' read -ra wrap <<< "${UP_WRAP}"
    exec "${wrap[@]+"${wrap[@]}"}" "{{ UP }}" --repo "$1" proofs "${@:2}"

[doc("Bare-metal 5-ISA ELF, stack-budget, and optional QEMU audit.")]
[no-cd]
elf repo="." *args:
    #!/usr/bin/env bash
    set -euo pipefail
    unset MIMALLOC_PURGE_DELAY
    wrap=()
    IFS=' ' read -ra wrap <<< "${UP_WRAP}"
    exec "${wrap[@]+"${wrap[@]}"}" "{{ UP }}" --repo "$1" elf audit "${@:2}"

[doc("Sanitizer verification via up verify (default: asan).")]
[no-cd]
sanitize repo="." stage="asan" *args:
    #!/usr/bin/env bash
    set -euo pipefail
    unset MIMALLOC_PURGE_DELAY
    wrap=()
    IFS=' ' read -ra wrap <<< "${UP_WRAP}"
    exec "${wrap[@]+"${wrap[@]}"}" "{{ UP }}" --repo "$1" verify --stage "$2" "${@:3}"

[doc("Fast read-only status summary across sibling repositories.")]
[no-cd]
status root=workspace_root:
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob
    dirs=("$1"/*/.git)
    if [[ -e "$1/.git" ]]; then
      dirs=("$1/.git" "${dirs[@]}")
    fi
    if (( ${#dirs[@]} == 0 )); then
      printf 'no git repositories found under %s\n' "$1"
      exit 0
    fi
    for git_dir in "${dirs[@]}"; do
      repo_dir="${git_dir%/.git}"
      name="${repo_dir##*/}"
      if [[ "$repo_dir" == "." ]]; then
        name="${PWD##*/}"
      fi
      oid="none"
      branch="detached"
      ahead_behind="+0/-0"
      dirty=0
      while IFS= read -r line; do
        case "$line" in
          "# branch.oid "*)
            oid="${line#\# branch.oid }"
            oid="${oid:0:12}"
            ;;
          "# branch.head "*)
            branch="${line#\# branch.head }"
            ;;
          "# branch.ab "*)
            ahead_behind="${line#\# branch.ab }"
            ahead_behind="${ahead_behind/ //}"
            ;;
          "#"*)
            ;;
          *)
            dirty=$((dirty + 1))
            ;;
        esac
      done < <(git --no-optional-locks -C "$repo_dir" status --porcelain=v2 --branch \
        --ignore-submodules=none)
      state="CLEAN"
      if (( dirty > 0 )); then
        state="DIRTY(${dirty})"
      fi
      printf '%-28s %-10s %-12s %-20s %s\n' \
        "$name" "$state" "$oid" "$branch" "$ahead_behind"
    done

[doc("Read-only workstation readiness check.")]
[no-cd]
doctor *args:
    "{{ harness }}/scripts/doctor.sh" "$@"
