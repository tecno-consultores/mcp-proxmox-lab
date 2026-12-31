#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Zero-dependency Rule Zero Ground-Truth Lab runner (1:1 parity with qa-11x-lab Dual-UX & Rule Zero).
set -euo pipefail

SECONDS=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LAB_NAME="mcp-proxmox-lab"
TARGET_REL="../mcp-proxmox-rest"

UPSTREAM_DIR="${LAB_UPSTREAM_DIR:-${LAB_ROOT}/${TARGET_REL}}"
SANDBOX_DIR="${SANDBOX_DIR:-/tmp/${LAB_NAME}-sandbox}"
QA_NODE_IMAGE="${QA_NODE_IMAGE:-sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77}"
QA_MAX_CONCURRENT_CONTAINERS="${QA_MAX_CONCURRENT_CONTAINERS:-1}"

QUIET_MODE=0
JSON_MODE=0
TAIL_LINES=40
CUSTOM_LOG_DIR=""
LOG_DIR_SET=0
VALIDATED_LOG_DIR=""
RULE_ZERO_VERIFIED=0

# shellcheck source-path=SCRIPTDIR
# shellcheck source=_sandbox-path-guard.sh
source "${SCRIPT_DIR}/_sandbox-path-guard.sh"

UPSTREAM_ABS="$(cd -P "${UPSTREAM_DIR}" 2>/dev/null && pwd || printf '%s' "${UPSTREAM_DIR}")"
SANDBOX_ABS=""
DOCKER_UID="${LAB_DOCKER_UID:-$(id -u)}"
DOCKER_GID="${LAB_DOCKER_GID:-$(id -g)}"

usage() {
  cat <<EOF
Usage: ./harness/run-lab.sh [global-options] <command> [options] [--json]

Global options (QA-AI-TOKEN-ECON-01):
  -q, --quiet            Pass-Quiet / Fail-Verbose mode
  --json                 Minified JSON on stdout (<=2KB PASS, <=8KB FAIL, 0 ANSI)
  --tail <N>             Trailing lines shown on failure (default: 40)
  --log-dir <dir>        Custom log directory outside repo roots (mode 0700; used in -q/--json)

Commands:
  sandbox [--scenario <name>]   Copy immutable scenarios into disposable sandbox
  scenario <name>               Run a single scenario in ephemeral non-root Docker (:ro upstream, --network none)
  all                           Run all Ground-Truth scenarios sequentially (--network none)
  live [--inventory <0600>] [opts] Opt-in live suite against a real Proxmox server (RO by default)
  clean                         Safely purge disposable sandbox
  help                          Show this help message

Live options (opt-in; all/scenario stay strictly --network none):
  --inventory <0600-path>       0600/0400 Proxmox inventory (defaults to \$PROXMOX_INVENTORY_FILE or ~/.config/mcp-proxmox-rest/proxmox.yaml)
  --env-file <0600-path>        Optional 0600/0400 env file (defaults to ~/.config/mcp-proxmox-rest/.env if present; mounted :ro)
  --ca-file <pem-path>          Optional private CA PEM certificate (mounted :ro)
  --target <id>                 Optional target_id from inventory (defaults to first pve target)
  --allowed-cidrs <csv>         Optional PROXMOX_ALLOWED_CIDRS allowlist
  --allow-writes                Opt-in reversible mutation tests (requires --test-vmid <id>=100)
  --test-vmid <int>             Disposable non-protected guest VMID >= 100 (requires --allow-writes)
  --test-node <name>            Optional node assertion for --test-vmid (requires --allow-writes)
  --test-kind <qemu|lxc>        Optional guest kind assertion for --test-vmid (requires --allow-writes)
  --ephemeral-clone-from <int>  Clone template VMID -> --test-vmid via proxmox_provision_guest & destroy in finally (requires --allow-writes --test-vmid)
  --network-mode <bridge|host>  Docker network mode for live only (default: bridge)
  --online-external             Allow external docs/NVD checks during live run (default: offline external)

Exit codes: 0=PASS | 1=FAIL | 2=CLI/Rule-Zero error
EOF
}

json_escape() {
  local s="$1"
  s="$(printf '%s' "${s}" | LC_ALL=C tr -d '\000-\010\013\014\016-\037\177')"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

strip_ansi() {
  LC_ALL=C sed -E \
    -e $'s/\x1b\\][^\x07\x1b]*(\x07|\x1b\\\\)//g' \
    -e $'s/\x1b\\[[0-9;?=>]*[ -\\/]*[@-~]//g' \
    -e $'s/\x1b[@-Z\\\\-_]//g' \
  | LC_ALL=C tr -d '\000-\010\013\014\016-\037\177'
}

byte_len() {
  local LC_ALL=C
  printf '%d' "${#1}"
}

# Pure-Bash O(1) RFC 3629 UTF-8-boundary-safe head truncation (locale-independent, 0 forks)
truncate_head_bytes() {
  local LC_ALL=C
  local s="$1" max_bytes="$2"
  if [ "${max_bytes}" -le 0 ]; then
    return 0
  fi
  local len="${#s}"
  if [ "${len}" -le "${max_bytes}" ]; then
    printf '%s' "${s}"
    return 0
  fi
  s="${s:0:${max_bytes}}"
  len="${#s}"
  local idx=$((len - 1)) cont=0 bval expected=1
  while [ "${idx}" -ge 0 ] && [ "${cont}" -lt 4 ]; do
    printf -v bval '%d' "'${s:${idx}:1}"
    bval=$((bval & 255))
    if [ "${bval}" -lt 128 ]; then
      if [ "${cont}" -gt 0 ]; then
        s="${s:0:$((idx + 1))}"
      fi
      printf '%s' "${s}"
      return 0
    elif [ "${bval}" -lt 192 ]; then
      cont=$((cont + 1))
      idx=$((idx - 1))
    else
      if [ "${bval}" -lt 224 ]; then
        expected=2
      elif [ "${bval}" -lt 240 ]; then
        expected=3
      elif [ "${bval}" -lt 248 ]; then
        expected=4
      else
        expected=5
      fi
      if [ $((cont + 1)) -lt "${expected}" ] || [ "${expected}" -gt 4 ]; then
        s="${s:0:${idx}}"
      fi
      printf '%s' "${s}"
      return 0
    fi
  done
  s="${s:0:$((len - cont))}"
  printf '%s' "${s}"
}

# Pure-Bash O(1) RFC 3629 UTF-8-boundary-safe tail truncation (locale-independent, 0 forks)
truncate_tail_bytes() {
  local LC_ALL=C
  local s="$1" max_bytes="$2"
  if [ "${max_bytes}" -le 0 ]; then
    return 0
  fi
  local len="${#s}"
  if [ "${len}" -le "${max_bytes}" ]; then
    printf '%s' "${s}"
    return 0
  fi
  s="${s: -${max_bytes}}"
  local dropped=0 bval
  while [ "${#s}" -gt 0 ] && [ "${dropped}" -lt 4 ]; do
    printf -v bval '%d' "'${s:0:1}"
    bval=$((bval & 255))
    if [ "${bval}" -ge 128 ] && [ "${bval}" -lt 192 ]; then
      s="${s#?}"
      dropped=$((dropped + 1))
    else
      break
    fi
  done
  printf '%s' "${s}"
}

abort_with_error() {
  local rc="$1" cmd="$2" msg="$3"
  if [ "${JSON_MODE}" -eq 1 ]; then
    emit_error_json "${rc}" "${cmd}" "${msg}"
  else
    echo "ERROR: ${msg}" >&2
  fi
  exit "${rc}"
}

sanitize_one_line() {
  local cleaned
  cleaned="$(printf '%s' "$1" | strip_ansi | tr '\n' ' ')"
  printf '%s' "${cleaned}"
}

emit_error_json() {
  local rc="$1" cmd="$2" msg="$3"
  local safe_cmd clean_msg trunc_msg esc_cmd esc_msg out
  safe_cmd="$(truncate_head_bytes "$(sanitize_one_line "${cmd}")" 64)"
  clean_msg="$(sanitize_one_line "${msg}")"
  trunc_msg="$(truncate_head_bytes "${clean_msg}" 400)"
  esc_cmd="$(json_escape "${safe_cmd}")"
  esc_msg="$(json_escape "${trunc_msg}")"
  out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s"}' \
    "${LAB_NAME}" "${esc_cmd}" "${rc}" "${SECONDS}" "${esc_msg}")"
  if [ "$(byte_len "${out}")" -gt 2047 ]; then
    esc_msg="$(json_escape "$(truncate_head_bytes "${clean_msg}" 120)")"
    out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s"}' \
      "${LAB_NAME}" "${esc_cmd}" "${rc}" "${SECONDS}" "${esc_msg}")"
  fi
  printf '%s\n' "${out}"
}

emit_pass_json() {
  local cmd="$1" summary="$2" log_path="$3"
  local clean_sum esc_cmd esc_sum esc_log out
  esc_cmd="$(json_escape "$(truncate_head_bytes "$(sanitize_one_line "${cmd}")" 64)")"
  clean_sum="$(sanitize_one_line "${summary}")"
  esc_sum="$(json_escape "$(truncate_head_bytes "${clean_sum}" 240)")"
  if [ -n "${log_path}" ]; then
    esc_log="$(json_escape "${log_path}")"
    out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s","log_path":"%s"}' \
      "${LAB_NAME}" "${esc_cmd}" "${SECONDS}" "${esc_sum}" "${esc_log}")"
    if [ "$(byte_len "${out}")" -gt 2047 ]; then
      esc_sum="$(json_escape "$(truncate_head_bytes "${clean_sum}" 80)")"
      out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s","log_path":"%s"}' \
        "${LAB_NAME}" "${esc_cmd}" "${SECONDS}" "${esc_sum}" "${esc_log}")"
    fi
  else
    out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s"}' \
      "${LAB_NAME}" "${esc_cmd}" "${SECONDS}" "${esc_sum}")"
  fi
  if [ "$(byte_len "${out}")" -gt 2047 ]; then
    out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"PASS"}' \
      "${LAB_NAME}" "${esc_cmd}" "${SECONDS}")"
  fi
  printf '%s\n' "${out}"
}

emit_fail_json() {
  local rc="$1" cmd="$2" log_path="$3" raw_tail="$4"
  local esc_cmd esc_log esc_tail out max_raw=3500
  esc_cmd="$(json_escape "$(truncate_head_bytes "$(sanitize_one_line "${cmd}")" 64)")"
  esc_log=""
  if [ -n "${log_path}" ]; then
    esc_log="$(json_escape "${log_path}")"
  fi
  local cur_raw
  cur_raw="$(truncate_tail_bytes "${raw_tail}" "${max_raw}")"
  while :; do
    esc_tail="$(json_escape "${cur_raw}")"
    if [ -n "${esc_log}" ]; then
      out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","log_path":"%s","tail":"%s"}' \
        "${LAB_NAME}" "${esc_cmd}" "${rc}" "${SECONDS}" "${esc_cmd}" "${rc}" "${esc_log}" "${esc_tail}")"
    else
      out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","tail":"%s"}' \
        "${LAB_NAME}" "${esc_cmd}" "${rc}" "${SECONDS}" "${esc_cmd}" "${rc}" "${esc_tail}")"
    fi
    if [ "$(byte_len "${out}")" -le 8191 ] || [ "${max_raw}" -le 64 ]; then
      break
    fi
    max_raw=$((max_raw * 3 / 4))
    cur_raw="$(truncate_tail_bytes "${raw_tail}" "${max_raw}")"
  done
  if [ "$(byte_len "${out}")" -gt 8191 ]; then
    out="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)"}' \
      "${LAB_NAME}" "${esc_cmd}" "${rc}" "${SECONDS}" "${esc_cmd}" "${rc}")"
  fi
  printf '%s\n' "${out}"
}

assert_rule_zero() {
  if [ "${RULE_ZERO_VERIFIED}" -eq 1 ]; then
    return 0
  fi
  if [ "${QA_MAX_CONCURRENT_CONTAINERS}" != "1" ]; then
    echo "ERROR: Rule Zero requires QA_MAX_CONCURRENT_CONTAINERS=1 (got '${QA_MAX_CONCURRENT_CONTAINERS}')." >&2
    return 2
  fi
  if ! [[ "${DOCKER_UID}" =~ ^[1-9][0-9]*$ ]] || ! [[ "${DOCKER_GID}" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: Rule Zero requires non-root numeric UID:GID (got '${DOCKER_UID}:${DOCKER_GID}')." >&2
    return 2
  fi
  if ! [[ "${QA_NODE_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
    echo "ERROR: Container image must be pinned by @sha256:<64-hex> digest (got '${QA_NODE_IMAGE}')." >&2
    return 2
  fi
  if [ ! -d "${UPSTREAM_ABS}" ]; then
    echo "ERROR: Upstream sibling repo not found: ${UPSTREAM_ABS}" >&2
    return 1
  fi
  if [ ! -f "${UPSTREAM_ABS}/dist/index.js" ]; then
    if [ ! -f "${UPSTREAM_ABS}/package.json" ] || [ ! -f "${UPSTREAM_ABS}/src/index.ts" ] || [ ! -f "${UPSTREAM_ABS}/tsconfig.json" ] || [ ! -f "${UPSTREAM_ABS}/node_modules/typescript/bin/tsc" ]; then
      echo "ERROR [PREFLIGHT]: Compiled upstream dist/index.js not found in '${UPSTREAM_ABS}' (and TypeScript source/toolchain unavailable for :ro sandbox compile). Run 'make qa-build' in ${UPSTREAM_ABS} first." >&2
      return 1
    fi
  fi
  local envf
  for envf in "${UPSTREAM_ABS}"/.env*; do
    [ -e "${envf}" ] || [ -L "${envf}" ] || continue
    case "$(basename "${envf}")" in
      *.example|*.sample|*.template) continue ;;
    esac
    if [ -L "${envf}" ] || [ ! -f "${envf}" ]; then
      echo "ERROR [SEC-01]: Upstream secret path '${envf}' must be a regular file (symlink/directory forbidden)." >&2
      return 1
    fi
    local mode
    mode="$(stat -c '%a' "${envf}" 2>/dev/null || echo '777')"
    case "${mode}" in
      600|400) ;;
      *)
        echo "ERROR [SEC-01]: Upstream secret file '${envf}' has insecure mode ${mode} (expected <=0600)." >&2
        return 1
        ;;
    esac
  done
  RULE_ZERO_VERIFIED=1
}

resolve_sandbox() {
  if [ -z "${SANDBOX_ABS}" ]; then
    resolve_and_validate_sandbox_dest "${SANDBOX_DIR}" "${LAB_ROOT}" SANDBOX_ABS "sandbox destination" || return 2
  fi
}

run_verifier() {
  assert_rule_zero || return $?
  resolve_sandbox || return $?
  (umask 077 && mkdir -p -- "${SANDBOX_ABS}")
  chmod 0700 -- "${SANDBOX_ABS}"
  local -a env_masks=()
  local envf
  for envf in "${UPSTREAM_ABS}"/.env*; do
    [ -e "${envf}" ] || continue
    case "$(basename "${envf}")" in
      *.example|*.sample|*.template) continue ;;
    esac
    env_masks+=(-v "/dev/null:/upstream/$(basename "${envf}"):ro")
  done

  docker run --rm --restart=no --init --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --cpus="${QA_CPU_LIMIT:-2.0}" \
    --memory="${QA_MEM_LIMIT:-2g}" \
    --pids-limit="${QA_PIDS_LIMIT:-256}" \
    --security-opt=no-new-privileges:true \
    --cap-drop=ALL \
    -u "${DOCKER_UID}:${DOCKER_GID}" \
    -e HOME=/tmp \
    -e NO_COLOR=1 \
    -e TERM=dumb \
    -e QA_MAX_CONCURRENT_CONTAINERS=1 \
    -e LAB_UPSTREAM_DIR=/upstream \
    -e LAB_SANDBOX_DIR=/sandbox \
    -e LAB_ROOT_DIR=/lab \
    -v "${UPSTREAM_ABS}:/upstream:ro" \
    -v "${LAB_ROOT}:/lab:ro" \
    -v "${SANDBOX_ABS}:/sandbox:rw" \
    "${env_masks[@]+"${env_masks[@]}"}" \
    -w /lab \
    "${QA_NODE_IMAGE}" \
    node /lab/harness/verify-lab.mjs "$@"
}

run_live_command() {
  local inv_raw="" env_raw="" ca_raw="" target_id="" allowed_cidrs=""
  local allow_writes=0 test_vmid="" test_node="" test_kind="" ephemeral_clone_from=""
  local network_mode="bridge" online_external=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --inventory)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --inventory requires a non-empty file path" >&2; return 2; }
        inv_raw="$2"; shift 2 ;;
      --env-file)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --env-file requires a non-empty file path" >&2; return 2; }
        env_raw="$2"; shift 2 ;;
      --ca-file)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --ca-file requires a non-empty file path" >&2; return 2; }
        ca_raw="$2"; shift 2 ;;
      --target)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --target requires a non-empty target ID" >&2; return 2; }
        target_id="$2"; shift 2 ;;
      --allowed-cidrs)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --allowed-cidrs requires a non-empty CSV value" >&2; return 2; }
        allowed_cidrs="$2"; shift 2 ;;
      --allow-writes)
        allow_writes=1; shift ;;
      --test-vmid)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --test-vmid requires an integer >= 100" >&2; return 2; }
        test_vmid="$2"; shift 2 ;;
      --test-node)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --test-node requires a node name" >&2; return 2; }
        test_node="$2"; shift 2 ;;
      --test-kind)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --test-kind requires 'qemu' or 'lxc'" >&2; return 2; }
        test_kind="$2"; shift 2 ;;
      --ephemeral-clone-from)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --ephemeral-clone-from requires a template VMID >= 100" >&2; return 2; }
        ephemeral_clone_from="$2"; shift 2 ;;
      --network-mode)
        [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: live --network-mode requires 'bridge' or 'host'" >&2; return 2; }
        network_mode="$2"; shift 2 ;;
      --online-external)
        online_external=1; shift ;;
      *)
        echo "ERROR: Unknown live option '$1'" >&2
        return 2
        ;;
    esac
  done

  local default_cfg_dir="${XDG_CONFIG_HOME:-${HOME:-}/.config}/mcp-proxmox-rest"
  if [ -z "${inv_raw}" ]; then
    if [ -n "${PROXMOX_INVENTORY_FILE:-}" ]; then
      inv_raw="${PROXMOX_INVENTORY_FILE}"
    elif [ -n "${HOME:-}" ] || [ -n "${XDG_CONFIG_HOME:-}" ]; then
      if [ -e "${default_cfg_dir}/proxmox.yaml" ] || [ -L "${default_cfg_dir}/proxmox.yaml" ]; then
        inv_raw="${default_cfg_dir}/proxmox.yaml"
      fi
    fi
  fi
  if [ -z "${inv_raw}" ]; then
    echo "ERROR: live requires --inventory <0600-path> (or a 0600 inventory at ${default_cfg_dir}/proxmox.yaml)" >&2
    return 2
  fi
  if [ -z "${env_raw}" ] && { [ -n "${HOME:-}" ] || [ -n "${XDG_CONFIG_HOME:-}" ]; }; then
    if [ -e "${default_cfg_dir}/.env" ] || [ -L "${default_cfg_dir}/.env" ]; then
      env_raw="${default_cfg_dir}/.env"
    fi
  fi
  if [ -z "${allowed_cidrs}" ] && [ -n "${PROXMOX_ALLOWED_CIDRS:-}" ]; then
    allowed_cidrs="${PROXMOX_ALLOWED_CIDRS}"
  fi
  case "${network_mode}" in
    bridge|host) ;;
    *)
      echo "ERROR: live --network-mode must be 'bridge' or 'host' (got '${network_mode}')" >&2
      return 2
      ;;
  esac
  if [ -n "${target_id}" ] && ! [[ "${target_id}" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
    echo "ERROR: live --target contains invalid characters: '${target_id}'" >&2
    return 2
  fi
  if [ "${allow_writes}" -eq 1 ]; then
    if [ -z "${test_vmid}" ]; then
      echo "ERROR: live --allow-writes requires --test-vmid <int>=100 (disposable guest guard)" >&2
      return 2
    fi
  else
    if [ -n "${test_vmid}" ] || [ -n "${test_node}" ] || [ -n "${test_kind}" ] || [ -n "${ephemeral_clone_from}" ]; then
      echo "ERROR: live --test-vmid/--test-node/--test-kind/--ephemeral-clone-from require explicit --allow-writes opt-in" >&2
      return 2
    fi
  fi
  if [ -n "${test_vmid}" ]; then
    if ! [[ "${test_vmid}" =~ ^[0-9]+$ ]] || [ "${test_vmid}" -lt 100 ] || [ "${test_vmid}" -gt 999999999 ]; then
      echo "ERROR: live --test-vmid must be an integer between 100 and 999999999 (got '${test_vmid}')" >&2
      return 2
    fi
  fi
  if [ -n "${ephemeral_clone_from}" ]; then
    if ! [[ "${ephemeral_clone_from}" =~ ^[0-9]+$ ]] || [ "${ephemeral_clone_from}" -lt 100 ] || [ "${ephemeral_clone_from}" -gt 999999999 ]; then
      echo "ERROR: live --ephemeral-clone-from must be an integer between 100 and 999999999 (got '${ephemeral_clone_from}')" >&2
      return 2
    fi
    if [ "${ephemeral_clone_from}" = "${test_vmid}" ]; then
      echo "ERROR: live --ephemeral-clone-from (${ephemeral_clone_from}) cannot equal --test-vmid (${test_vmid})" >&2
      return 2
    fi
  fi
  if [ -n "${test_node}" ] && ! [[ "${test_node}" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
    echo "ERROR: live --test-node contains invalid characters: '${test_node}'" >&2
    return 2
  fi
  if [ -n "${test_kind}" ] && [ "${test_kind}" != "qemu" ] && [ "${test_kind}" != "lxc" ]; then
    echo "ERROR: live --test-kind must be 'qemu' or 'lxc' (got '${test_kind}')" >&2
    return 2
  fi

  assert_rule_zero || return $?
  resolve_sandbox || return $?

  local inv_abs="" env_abs="" ca_abs=""
  resolve_and_validate_live_secret_file "${inv_raw}" "${LAB_ROOT}" inv_abs "live --inventory" 0 || return 1
  if [ -n "${env_raw}" ]; then
    resolve_and_validate_live_secret_file "${env_raw}" "${LAB_ROOT}" env_abs "live --env-file" 0 || return 1
  fi
  if [ -n "${ca_raw}" ]; then
    resolve_and_validate_live_secret_file "${ca_raw}" "${LAB_ROOT}" ca_abs "live --ca-file" 1 || return 1
  fi

  (umask 077 && mkdir -p -- "${SANDBOX_ABS}")
  chmod 0700 -- "${SANDBOX_ABS}"

  local -a env_masks=()
  local envf
  for envf in "${UPSTREAM_ABS}"/.env*; do
    [ -e "${envf}" ] || continue
    case "$(basename "${envf}")" in
      *.example|*.sample|*.template) continue ;;
    esac
    env_masks+=(-v "/dev/null:/upstream/$(basename "${envf}"):ro")
  done

  local temp_host_env=""
  local -a live_mounts=(-v "${inv_abs}:/run/live/inventory.yaml:ro")
  local -a verifier_args=(--inventory /run/live/inventory.yaml)

  if [ -n "${env_abs}" ]; then
    live_mounts+=(-v "${env_abs}:/run/live/live.env:ro")
    verifier_args+=(--env-file /run/live/live.env)
  else
    # Forward ONLY token_secret_env keys explicitly declared by the validated inventory from host env
    # via an ephemeral 0600 file (never CLI argv or docker inspect Config.Env).
    local -a declared_keys=()
    local key_name
    while IFS= read -r key_name; do
      [ -n "${key_name}" ] && declared_keys+=("${key_name}")
    done < <(grep -oE 'token_secret_env["'\'']?[[:space:]]*:[[:space:]]*["'\'']?[A-Z_][A-Z0-9_]*' "${inv_abs}" 2>/dev/null | sed -E 's/.*:[[:space:]]*["'\'']?//' | sort -u || true)
    if [ "${#declared_keys[@]}" -gt 0 ]; then
      temp_host_env="${SANDBOX_ABS}/.live-host-$$.env"
      (umask 077 && : > "${temp_host_env}")
      chmod 0600 -- "${temp_host_env}"
      local wrote_any=0
      for key_name in "${declared_keys[@]}"; do
        local key_val="${!key_name:-}"
        if [ -n "${key_val}" ] && [[ "${key_val}" != *$'\n'* ]]; then
          printf '%s=%s\n' "${key_name}" "${key_val}" >> "${temp_host_env}"
          wrote_any=1
        fi
      done
      if [ "${wrote_any}" -eq 1 ]; then
        live_mounts+=(-v "${temp_host_env}:/run/live/live.env:ro")
        verifier_args+=(--env-file /run/live/live.env)
      else
        rm -f -- "${temp_host_env}"
        temp_host_env=""
      fi
    fi
  fi

  if [ -n "${ca_abs}" ]; then
    live_mounts+=(-v "${ca_abs}:/run/live/ca.pem:ro")
    verifier_args+=(--ca-file /run/live/ca.pem)
  fi
  [ -n "${target_id}" ] && verifier_args+=(--target "${target_id}")
  [ -n "${allowed_cidrs}" ] && verifier_args+=(--allowed-cidrs "${allowed_cidrs}")
  if [ "${allow_writes}" -eq 1 ]; then
    verifier_args+=(--allow-writes --test-vmid "${test_vmid}")
    [ -n "${test_node}" ] && verifier_args+=(--test-node "${test_node}")
    [ -n "${test_kind}" ] && verifier_args+=(--test-kind "${test_kind}")
    [ -n "${ephemeral_clone_from}" ] && verifier_args+=(--ephemeral-clone-from "${ephemeral_clone_from}")
  fi
  [ "${online_external}" -eq 1 ] && verifier_args+=(--online-external)

  if [ -n "${temp_host_env}" ]; then
    # shellcheck disable=SC2064
    trap "rm -f -- '${temp_host_env}'" EXIT INT TERM
  fi
  local rc=0
  set +e
  docker run --rm --restart=no --init --network "${network_mode}" \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --cpus="${QA_CPU_LIMIT:-2.0}" \
    --memory="${QA_MEM_LIMIT:-2g}" \
    --pids-limit="${QA_PIDS_LIMIT:-256}" \
    --security-opt=no-new-privileges:true \
    --cap-drop=ALL \
    -u "${DOCKER_UID}:${DOCKER_GID}" \
    -e HOME=/tmp \
    -e NO_COLOR=1 \
    -e TERM=dumb \
    -e QA_MAX_CONCURRENT_CONTAINERS=1 \
    -e LAB_UPSTREAM_DIR=/upstream \
    -e LAB_SANDBOX_DIR=/sandbox \
    -e LAB_ROOT_DIR=/lab \
    -v "${UPSTREAM_ABS}:/upstream:ro" \
    -v "${LAB_ROOT}:/lab:ro" \
    -v "${SANDBOX_ABS}:/sandbox:rw" \
    "${env_masks[@]+"${env_masks[@]}"}" \
    "${live_mounts[@]}" \
    -w /lab \
    "${QA_NODE_IMAGE}" \
    node /lab/harness/verify-live.mjs "${verifier_args[@]}"
  rc=$?
  set -e
  if [ -n "${temp_host_env}" ]; then
    rm -f -- "${temp_host_env}"
    trap - EXIT INT TERM
  fi
  return "${rc}"
}

# Parse global options before or after command
POSITIONAL=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -q|--quiet) QUIET_MODE=1; shift ;;
    --json) JSON_MODE=1; QUIET_MODE=1; shift ;;
    --tail)
      if [ "$#" -lt 2 ]; then
        if [ "${JSON_MODE}" -eq 1 ]; then
          emit_error_json 2 "cli" "--tail requires value"
        else
          echo "ERROR: --tail requires a positive integer value" >&2
        fi
        exit 2
      fi
      TAIL_LINES="$2"; shift 2 ;;
    --log-dir)
      if [ "$#" -lt 2 ]; then
        if [ "${JSON_MODE}" -eq 1 ]; then
          emit_error_json 2 "cli" "--log-dir requires value"
        else
          echo "ERROR: --log-dir requires a directory path" >&2
        fi
        exit 2
      fi
      CUSTOM_LOG_DIR="$2"; LOG_DIR_SET=1; shift 2 ;;
    *) POSITIONAL+=("$1"); shift ;;
  esac
done

if ! [[ "${TAIL_LINES}" =~ ^[1-9][0-9]*$ ]]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    emit_error_json 2 "cli" "--tail must be a positive integer (got '${TAIL_LINES}')"
  else
    echo "ERROR: --tail must be a positive integer (got '${TAIL_LINES}')" >&2
  fi
  exit 2
fi

CMD="${POSITIONAL[0]:-help}"
CMD_ARGS=("${POSITIONAL[@]:1}")

case "${CMD}" in
  help|-h|--help|sandbox|scenario|all|live|clean) ;;
  *)
    if [ "${JSON_MODE}" -eq 1 ]; then
      emit_error_json 2 "cli" "Unknown command '${CMD}'."
    else
      echo "ERROR: Unknown command '${CMD}'." >&2
    fi
    exit 2
    ;;
esac

if [ "${LOG_DIR_SET}" -eq 1 ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    LOG_GUARD_ERR=""
    if ! LOG_GUARD_ERR="$(resolve_and_validate_log_dir "${CUSTOM_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" VALIDATED_LOG_DIR "--log-dir" 2>&1 >/dev/null)"; then
      emit_error_json 2 "${CMD}" "${LOG_GUARD_ERR:-Invalid --log-dir path}"
      exit 2
    fi
    resolve_and_validate_log_dir "${CUSTOM_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" VALIDATED_LOG_DIR "--log-dir" 2>/dev/null || {
      emit_error_json 2 "${CMD}" "Failed to resolve validated --log-dir path"
      exit 2
    }
  else
    resolve_and_validate_log_dir "${CUSTOM_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" VALIDATED_LOG_DIR "--log-dir" || exit 2
  fi
fi

dispatch() {
  case "${CMD}" in
    help|-h|--help)
      usage
      ;;
    sandbox)
      resolve_sandbox || return $?
      if [ "${#CMD_ARGS[@]}" -eq 0 ]; then
        "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}"
      elif [ "${#CMD_ARGS[@]}" -eq 2 ] && [ "${CMD_ARGS[0]}" = "--scenario" ] && [ -n "${CMD_ARGS[1]}" ]; then
        "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" --scenario "${CMD_ARGS[1]}"
      else
        echo "ERROR: sandbox accepts either no arguments or '--scenario <non-empty-name>'" >&2
        return 2
      fi
      ;;
    scenario)
      if [ "${#CMD_ARGS[@]}" -ne 1 ] || [ -z "${CMD_ARGS[0]}" ]; then
        echo "ERROR: scenario requires exactly 1 non-empty scenario name" >&2
        return 2
      fi
      assert_rule_zero || return $?
      resolve_sandbox || return $?
      "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" --scenario "${CMD_ARGS[0]}" || return $?
      run_verifier --scenario "${CMD_ARGS[0]}"
      ;;
    all)
      [ "${#CMD_ARGS[@]}" -eq 0 ] || { echo "ERROR: all accepts no extra arguments" >&2; return 2; }
      assert_rule_zero || return $?
      resolve_sandbox || return $?
      "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" || return $?
      run_verifier --all
      ;;
    live)
      run_live_command "${CMD_ARGS[@]}"
      ;;
    clean)
      [ "${#CMD_ARGS[@]}" -eq 0 ] || { echo "ERROR: clean accepts no extra arguments" >&2; return 2; }
      resolve_sandbox || return $?
      "${SCRIPT_DIR}/clean-sandbox.sh" --dest "${SANDBOX_ABS}"
      ;;
  esac
}

if [ "${CMD}" = "help" ] || [ "${CMD}" = "-h" ] || [ "${CMD}" = "--help" ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"help","exit_code":0,"commands":["sandbox","scenario","all","live","clean","help"]}\n' "${LAB_NAME}"
    exit 0
  fi
  usage
  exit 0
fi

if [ "${QUIET_MODE}" -eq 0 ]; then
  dispatch
  exit $?
fi

TEMP_LOG_DIR=""
IO_ERR=""
if [ "${LOG_DIR_SET}" -eq 1 ]; then
  if [ "${CMD}" = "clean" ]; then
    if [ "${JSON_MODE}" -eq 1 ]; then
      SBX_GUARD_ERR=""
      if ! SBX_GUARD_ERR="$(resolve_and_validate_sandbox_dest "${SANDBOX_DIR}" "${LAB_ROOT}" SANDBOX_ABS "sandbox destination" 2>&1 >/dev/null)"; then
        emit_error_json 2 "${CMD}" "${SBX_GUARD_ERR:-Invalid sandbox path}"
        exit 2
      fi
      resolve_and_validate_sandbox_dest "${SANDBOX_DIR}" "${LAB_ROOT}" SANDBOX_ABS "sandbox destination" 2>/dev/null || {
        emit_error_json 2 "${CMD}" "Failed to resolve validated sandbox path"
        exit 2
      }
    else
      resolve_sandbox || exit 2
    fi
    if [ "${VALIDATED_LOG_DIR}" = "${SANDBOX_ABS}" ] || [[ "${VALIDATED_LOG_DIR}" == "${SANDBOX_ABS}/"* ]]; then
      abort_with_error 2 "${CMD}" "--log-dir cannot be inside sandbox directory during clean ('${VALIDATED_LOG_DIR}')"
    fi
  fi
  if ! IO_ERR="$( (umask 077 && mkdir -p -- "${VALIDATED_LOG_DIR}" && chmod 0700 -- "${VALIDATED_LOG_DIR}") 2>&1 )"; then
    abort_with_error 1 "${CMD}" "Failed to prepare --log-dir '${VALIDATED_LOG_DIR}': ${IO_ERR}"
  fi
  LOG_DIR="${VALIDATED_LOG_DIR}"
elif [ "${CMD}" = "clean" ]; then
  if ! TEMP_LOG_DIR="$(mktemp -d "/tmp/${LAB_NAME}-clean.XXXXXX" 2>&1)"; then
    abort_with_error 1 "${CMD}" "Failed to create temporary clean log directory: ${TEMP_LOG_DIR}"
  fi
  if ! IO_ERR="$(chmod 0700 -- "${TEMP_LOG_DIR}" 2>&1)"; then
    rm -rf -- "${TEMP_LOG_DIR}" 2>/dev/null || true
    abort_with_error 1 "${CMD}" "Failed to secure temporary clean log directory: ${IO_ERR}"
  fi
  LOG_DIR="${TEMP_LOG_DIR}"
else
  if [ "${JSON_MODE}" -eq 1 ]; then
    SBX_GUARD_ERR=""
    if ! SBX_GUARD_ERR="$(resolve_and_validate_sandbox_dest "${SANDBOX_DIR}" "${LAB_ROOT}" SANDBOX_ABS "sandbox destination" 2>&1 >/dev/null)"; then
      emit_error_json 2 "${CMD}" "${SBX_GUARD_ERR:-Invalid sandbox path}"
      exit 2
    fi
    resolve_and_validate_sandbox_dest "${SANDBOX_DIR}" "${LAB_ROOT}" SANDBOX_ABS "sandbox destination" 2>/dev/null || {
      emit_error_json 2 "${CMD}" "Failed to resolve validated sandbox path"
      exit 2
    }
  else
    resolve_sandbox || exit 2
  fi
  if ! IO_ERR="$( (umask 077 && mkdir -p -- "${SANDBOX_ABS}/.logs" && chmod 0700 -- "${SANDBOX_ABS}" "${SANDBOX_ABS}/.logs") 2>&1 )"; then
    abort_with_error 1 "${CMD}" "Failed to prepare sandbox log directory '${SANDBOX_ABS}/.logs': ${IO_ERR}"
  fi
  LOG_DIR="${SANDBOX_ABS}/.logs"
fi

LOG_FILE="${LOG_DIR}/${CMD}-$(date -u +'%Y%m%dT%H%M%SZ')-$$.log"
if ! IO_ERR="$( (umask 077 && : > "${LOG_FILE}") 2>&1 )"; then
  [ -n "${TEMP_LOG_DIR}" ] && rm -rf -- "${TEMP_LOG_DIR}" 2>/dev/null || true
  abort_with_error 1 "${CMD}" "Failed to create log file '${LOG_FILE}': ${IO_ERR}"
fi
set +e
(
  set -euo pipefail
  NO_COLOR=1 TERM=dumb COMPOSE_ANSI=never dispatch
) >"${LOG_FILE}" 2>&1
RUN_RC=$?
set -e

if [ "${RUN_RC}" -eq 0 ]; then
  RAW_SUMMARY=""
  if [ -f "${LOG_FILE}" ]; then
    RAW_SUMMARY="$(grep -E 'LAB_SUMMARY:|Cleaned sandbox|Sandbox already clean|Spawned ' "${LOG_FILE}" | tail -n 1 | strip_ansi || true)"
  fi
  [ -n "${RAW_SUMMARY}" ] || RAW_SUMMARY="${CMD} completed successfully"
  if [ -n "${TEMP_LOG_DIR}" ]; then
    rm -rf -- "${TEMP_LOG_DIR}"
    LOG_FILE=""
  fi
  if [ "${JSON_MODE}" -eq 1 ]; then
    emit_pass_json "${CMD}" "${RAW_SUMMARY}" "${LOG_FILE}"
  else
    printf 'PASS %-16s (%ds) %s\n' "${CMD}" "${SECONDS}" "${RAW_SUMMARY}"
  fi
  exit 0
fi

RAW_TAIL=""
if [ -f "${LOG_FILE}" ]; then
  RAW_TAIL="$(tail -n "${TAIL_LINES}" "${LOG_FILE}" | strip_ansi)"
fi
if [ -n "${TEMP_LOG_DIR}" ]; then
  rm -rf -- "${TEMP_LOG_DIR}" 2>/dev/null || true
  LOG_FILE=""
fi
if [ "${JSON_MODE}" -eq 1 ]; then
  emit_fail_json "${RUN_RC}" "${CMD}" "${LOG_FILE}" "${RAW_TAIL}"
elif [ -n "${LOG_FILE}" ]; then
  printf 'FAIL %-16s (exit=%d, duration=%ds, log=%s)\n%s\n' "${CMD}" "${RUN_RC}" "${SECONDS}" "${LOG_FILE}" "$(truncate_tail_bytes "${RAW_TAIL}" 3500)" >&2
else
  printf 'FAIL %-16s (exit=%d, duration=%ds)\n%s\n' "${CMD}" "${RUN_RC}" "${SECONDS}" "$(truncate_tail_bytes "${RAW_TAIL}" 3500)" >&2
fi
exit "${RUN_RC}"
