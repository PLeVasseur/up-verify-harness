#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Render hardware-adaptive pool.toml and systemd build-pool slice from host CPU/RAM.
set -eu

script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
harness_dir="$(cd -- "${script_dir}/.." && pwd)"
tmpl_file="${harness_dir}/config/up-build-pool.slice.tmpl"
slice_name="up-build-pool.slice"
out_pool=""
out_slice=""
cpus=""
mem_gib=""
systemd_mode="auto"
tmp_pool=""
tmp_slice=""

cleanup() {
  for f in "${tmp_pool}" "${tmp_slice}"; do
    if [ -n "${f}" ] && [ -e "${f}" ]; then
      rm -f -- "${f}" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT INT TERM

usage() {
  printf 'usage: %s [--out-pool FILE] [--out-slice FILE] [--cpus N] [--mem-gib G] [--systemd auto|on|off] [--slice-name NAME] [--template FILE]\n' "$0"
}

die() {
  printf 'render-host-pool.sh: ERROR: %s\n' "$1" >&2
  exit "${2:-2}"
}

is_pos_int() {
  case "$1" in
    '' | 0* | *[!0-9]*)
      return 1
      ;;
    *)
      return 0
      ;;
  esac
}

is_valid_slice_name() {
  case "$1" in
    '' | -* | *[!A-Za-z0-9._@-]*)
      return 1
      ;;
    *.slice)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out-pool)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        die "--out-pool requires a path" 2
      fi
      out_pool="$2"
      shift
      ;;
    --out-slice)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        die "--out-slice requires a path" 2
      fi
      out_slice="$2"
      shift
      ;;
    --cpus)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        die "--cpus requires a positive integer" 2
      fi
      cpus="$2"
      shift
      ;;
    --mem-gib)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        die "--mem-gib requires a positive integer" 2
      fi
      mem_gib="$2"
      shift
      ;;
    --systemd)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        die "--systemd requires auto|on|off" 2
      fi
      systemd_mode="$2"
      shift
      ;;
    --slice-name)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        die "--slice-name requires a systemd .slice unit name" 2
      fi
      slice_name="$2"
      shift
      ;;
    --template)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        die "--template requires a file" 2
      fi
      tmpl_file="$2"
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

if [ -z "${out_pool}" ] && [ -z "${out_slice}" ]; then
  die "specify at least one of --out-pool or --out-slice" 2
fi

if [ -z "${cpus}" ]; then
  cpus="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || printf '2\n')"
fi
if [ -z "${mem_gib}" ]; then
  if [ -r /proc/meminfo ]; then
    mem_gib="$(awk '/^MemTotal:/ { printf "%d\n", int(($2 + 524288) / 1048576) }' /proc/meminfo)"
  elif command -v sysctl >/dev/null 2>&1; then
    mem_gib="$(sysctl -n hw.memsize 2>/dev/null | awk '{ printf "%d\n", int(($1 + 536870912) / 1073741824) }')"
  else
    mem_gib="8"
  fi
fi

is_pos_int "${cpus}" || die "--cpus must be a positive integer: ${cpus}" 2
is_pos_int "${mem_gib}" || die "--mem-gib must be a positive integer: ${mem_gib}" 2
is_valid_slice_name "${slice_name}" || die "--slice-name must be a valid *.slice unit name: ${slice_name}" 2

case "${systemd_mode}" in
  on)
    use_systemd=1
    ;;
  off)
    use_systemd=0
    ;;
  auto)
    if command -v systemd-run >/dev/null 2>&1 &&
      command -v systemctl >/dev/null 2>&1 &&
      systemctl --user show --property=Version >/dev/null 2>&1; then
      use_systemd=1
    else
      use_systemd=0
    fi
    ;;
  *)
    die "--systemd must be auto, on, or off: ${systemd_mode}" 2
    ;;
esac

pool_header="# Adaptive uProtocol host pool (${cpus} CPUs, ${mem_gib} GiB RAM)"

if [ "${cpus}" -ge 20 ] && [ "${mem_gib}" -ge 48 ]; then
  cpus_per_slot=2
  max_slots=6
  reserved_str="0, 1, 2, 3, 16, 17, 18, 19"
  slots_str="[4, 5], [6, 7], [8, 9], [10, 11], [12, 13], [14, 15]"
  max_burst_slots=4
  min_free_mem_gib=8
  throttle_mem_gib=12
  throttle_max_slots=3
  mem_high_g=34
  mem_max_g=40
elif [ "${cpus}" -lt 4 ]; then
  max_slots=1
  max_burst_slots=1
  throttle_max_slots=1
  if [ "${cpus}" -eq 1 ]; then
    cpus_per_slot=1
    reserved_str=""
    slots_str="[0]"
  else
    cpus_per_slot=2
    slots_str="[0, 1]"
    if [ "${cpus}" -eq 3 ]; then
      reserved_str="2"
    else
      reserved_str=""
    fi
  fi
  if [ "${mem_gib}" -le 4 ]; then
    min_free_mem_gib=1
  else
    min_free_mem_gib=2
  fi
  if [ "${mem_gib}" -gt 2 ]; then
    throttle_mem_gib=$((min_free_mem_gib + 1))
  else
    throttle_mem_gib="${min_free_mem_gib}"
  fi
  mem_high_g=$((mem_gib * 58 / 100))
  if [ "${mem_high_g}" -lt 1 ]; then
    mem_high_g=1
  fi
  mem_max_g=$((mem_gib * 70 / 100))
  if [ "${mem_max_g}" -le "${mem_high_g}" ] && [ "${mem_gib}" -ge 2 ]; then
    mem_max_g=$((mem_high_g + 1))
  fi
  if [ "${mem_max_g}" -lt 1 ]; then
    mem_max_g=1
  fi
else
  cpus_per_slot=2
  if [ "${cpus}" -ge 8 ]; then
    avail=$((cpus - 4))
  else
    avail=$((cpus - 2))
  fi
  cpu_pairs=$((avail / 2))
  mem_cap=$((mem_gib / 6))
  if [ "${mem_cap}" -lt 1 ]; then
    mem_cap=1
  fi
  max_slots="${cpu_pairs}"
  if [ "${max_slots}" -gt 6 ]; then
    max_slots=6
  fi
  if [ "${max_slots}" -gt "${mem_cap}" ]; then
    max_slots="${mem_cap}"
  fi
  if [ "${max_slots}" -lt 1 ]; then
    max_slots=1
  fi

  slots_str=""
  i=0
  while [ "${i}" -lt "${max_slots}" ]; do
    c0=$((2 + 2 * i))
    c1=$((c0 + 1))
    slots_str="${slots_str:+${slots_str}, }[${c0}, ${c1}]"
    i=$((i + 1))
  done
  if [ "${cpus}" -ge 8 ]; then
    t0=$((2 + 2 * max_slots))
    t1=$((t0 + 1))
    reserved_str="0, 1, ${t0}, ${t1}"
  else
    reserved_str="0, 1"
  fi

  max_burst_slots="${max_slots}"
  if [ "${max_burst_slots}" -gt 4 ]; then
    max_burst_slots=4
  fi
  throttle_max_slots=$(((max_slots + 1) / 2))
  if [ "${throttle_max_slots}" -lt 1 ]; then
    throttle_max_slots=1
  fi

  min_free_mem_gib=$((mem_gib * 20 / 100))
  if [ "${min_free_mem_gib}" -lt 2 ] && [ "${mem_gib}" -ge 6 ]; then
    min_free_mem_gib=2
  fi
  if [ "${min_free_mem_gib}" -lt 1 ]; then
    min_free_mem_gib=1
  fi
  if [ "${min_free_mem_gib}" -gt 8 ]; then
    min_free_mem_gib=8
  fi
  if [ "${mem_gib}" -ge 24 ]; then
    throttle_mem_gib=$((min_free_mem_gib + 3))
  else
    throttle_mem_gib=$((min_free_mem_gib + 2))
  fi
  mem_high_g=$((mem_gib * 58 / 100))
  if [ "${mem_high_g}" -lt 1 ]; then
    mem_high_g=1
  fi
  mem_max_g=$((mem_gib * 70 / 100))
  if [ "${mem_max_g}" -le "${mem_high_g}" ] && [ "${mem_gib}" -ge 2 ]; then
    mem_max_g=$((mem_high_g + 1))
  fi
  if [ "${mem_max_g}" -lt 1 ]; then
    mem_max_g=1
  fi
fi

if [ -n "${out_pool}" ]; then
  pool_dir="$(dirname -- "${out_pool}")"
  mkdir -p -- "${pool_dir}"
  tmp_pool="$(mktemp "${pool_dir}/.up-pool.XXXXXX")"
  {
    printf '%s\n' "${pool_header}"
    printf 'cpus_per_slot = %d\n' "${cpus_per_slot}"
    printf 'max_slots = %d\n' "${max_slots}"
    printf 'reserved_cpus = [%s]\n' "${reserved_str}"
    printf 'slots = [%s]\n' "${slots_str}"
    printf 'same_llc_burst = true\n'
    printf 'max_burst_slots = %d\n' "${max_burst_slots}"
    printf 'min_free_mem_gib = %d\n' "${min_free_mem_gib}"
    printf 'throttle_mem_gib = %d\n' "${throttle_mem_gib}"
    printf 'throttle_max_slots = %d\n' "${throttle_max_slots}"
    printf 'nice = 10\n'
    if [ "${use_systemd}" -eq 1 ]; then
      printf 'cgroup_slice = "%s"\n' "${slice_name}"
    fi
    printf 'ionice_class = 3\n'
    printf 'disk_min_free = [{ path = "/", min_free_gib = 20 }]\n'
    printf 'dir_max_used = [{ path = "/var/tmp", max_used_gib = 25, ttl_secs = 30 }]\n'
    printf '[child_env]\n'
    printf 'CARGO_BUILD_JOBS = "%d"\n' "${cpus_per_slot}"
    printf 'LEAN_NUM_THREADS = "%d"\n' "${cpus_per_slot}"
  } >"${tmp_pool}"
  chmod 0600 -- "${tmp_pool}"
  mv -f -- "${tmp_pool}" "${out_pool}"
  tmp_pool=""
fi

if [ -n "${out_slice}" ]; then
  if [ ! -f "${tmpl_file}" ] || [ ! -r "${tmpl_file}" ]; then
    die "missing slice template: ${tmpl_file}" 1
  fi
  slice_dir="$(dirname -- "${out_slice}")"
  mkdir -p -- "${slice_dir}"
  tmp_slice="$(mktemp "${slice_dir}/.up-slice.XXXXXX")"
  sed \
    -e "s/{{MEM_HIGH_G}}/${mem_high_g}/g" \
    -e "s/{{MEM_MAX_G}}/${mem_max_g}/g" \
    "${tmpl_file}" >"${tmp_slice}"
  if grep -q '{{' "${tmp_slice}"; then
    die "unexpanded template placeholder in ${tmpl_file}" 1
  fi
  chmod 0644 -- "${tmp_slice}"
  mv -f -- "${tmp_slice}" "${out_slice}"
  tmp_slice=""
fi
