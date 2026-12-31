#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Shared path containment and anti-symlink guard for QA-11X Ground-Truth Lab sandboxes.

# Usage: resolve_and_validate_sandbox_dest <raw_path> <lab_root> <out_var> [label]
resolve_and_validate_sandbox_dest() {
  local raw="$1"
  local lab_root="$2"
  local out_var="$3"
  local label="${4:-sandbox destination}"

  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" != /* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local norm="${raw}"
  while [[ "${norm}" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done

  local canon_tmp canon_lab
  if ! canon_tmp="$(cd -P /tmp 2>/dev/null && pwd)" || [ -z "${canon_tmp}" ]; then
    echo "ERROR: Cannot resolve /tmp for ${label}" >&2
    return 1
  fi
  if ! canon_lab="$(cd -P "${lab_root}" 2>/dev/null && pwd)" || [ -z "${canon_lab}" ]; then
    echo "ERROR: Cannot resolve lab root '${lab_root}' for ${label}" >&2
    return 1
  fi

  if [ -z "${norm}" ] || [ "${norm}" = "/" ] || [ "${norm}" = "/tmp" ] || [ "${norm}" = "${canon_tmp}" ] || [ "${norm}" = "${HOME:-}" ] || [ "${norm}" = "${lab_root}" ] || [ "${norm}" = "${canon_lab}" ]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local canon_base="" rel_tail="" allow_kind=""
  if [[ "${norm}" == /tmp/* ]]; then
    canon_base="${canon_tmp}"
    rel_tail="${norm#/tmp/}"
    allow_kind="tmp"
  elif [[ "${norm}" == "${canon_tmp}/"* ]]; then
    canon_base="${canon_tmp}"
    rel_tail="${norm#"${canon_tmp}/"}"
    allow_kind="tmp"
  elif [ "${norm}" = "${lab_root}/.sandbox" ] || [[ "${norm}" == "${lab_root}/.sandbox/"* ]]; then
    canon_base="${canon_lab}"
    rel_tail="${norm#"${lab_root}/"}"
    allow_kind="lab_sandbox"
  elif [ "${norm}" = "${canon_lab}/.sandbox" ] || [[ "${norm}" == "${canon_lab}/.sandbox/"* ]]; then
    canon_base="${canon_lab}"
    rel_tail="${norm#"${canon_lab}/"}"
    allow_kind="lab_sandbox"
  else
    echo "ERROR: ${label} must live under /tmp/ or ${lab_root}/.sandbox: '${norm}'" >&2
    return 1
  fi

  if [ -z "${rel_tail}" ]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local -a segments=()
  IFS='/' read -r -a segments <<< "${rel_tail}"
  local cur="${canon_base}"
  local seg
  for seg in "${segments[@]}"; do
    if [ -z "${seg}" ] || [ "${seg}" = "." ] || [ "${seg}" = ".." ]; then
      echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
      return 1
    fi
    cur="${cur}/${seg}"
    if [ -L "${cur}" ]; then
      echo "ERROR: Refusing symlink segment '${cur}' in ${label}: '${raw}'" >&2
      return 1
    fi
  done

  local resolved="${canon_base}/${rel_tail}"
  local probe="${resolved}"
  while [ "${probe}" != "/" ] && [ ! -e "${probe}" ]; do
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ "${probe}" != "${canon_base}" ] && [ -L "${probe}" ]; then
    echo "ERROR: Refusing symlink ancestor '${probe}' in ${label}: '${raw}'" >&2
    return 1
  fi
  local dir_to_resolve="${probe}"
  if [ ! -d "${dir_to_resolve}" ]; then
    echo "ERROR: Refusing non-directory ancestor '${dir_to_resolve}' in ${label}: '${raw}'" >&2
    return 1
  fi

  local canon_existing
  if ! canon_existing="$(cd -P "${dir_to_resolve}" 2>/dev/null && pwd)" || [ -z "${canon_existing}" ]; then
    echo "ERROR: Cannot traverse ancestor '${dir_to_resolve}' in ${label}: '${raw}'" >&2
    return 1
  fi
  if [ "${allow_kind}" = "tmp" ]; then
    if [ "${canon_existing}" != "${canon_tmp}" ] && [[ "${canon_existing}" != "${canon_tmp}/"* ]]; then
      echo "ERROR: Resolved ${label} escapes ${canon_tmp}: '${canon_existing}'" >&2
      return 1
    fi
  else
    if [ "${canon_existing}" != "${canon_lab}" ] && [ "${canon_existing}" != "${canon_lab}/.sandbox" ] && [[ "${canon_existing}" != "${canon_lab}/.sandbox/"* ]]; then
      echo "ERROR: Resolved ${label} escapes ${canon_lab}/.sandbox: '${canon_existing}'" >&2
      return 1
    fi
  fi

  printf -v "${out_var}" '%s' "${resolved}"
}

# Usage: resolve_and_validate_log_dir <raw_path> <lab_root> <upstream_root> <out_var> [label]
resolve_and_validate_log_dir() {
  local raw="$1"
  local lab_root="$2"
  local upstream_root="$3"
  local out_var="$4"
  local label="${5:-log directory}"

  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" != /* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local norm="${raw}"
  while [[ "${norm}" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done

  local canon_tmp canon_lab canon_upstream=""
  if ! canon_tmp="$(cd -P /tmp 2>/dev/null && pwd)" || [ -z "${canon_tmp}" ]; then
    echo "ERROR: Cannot resolve /tmp for ${label}" >&2
    return 1
  fi
  if ! canon_lab="$(cd -P "${lab_root}" 2>/dev/null && pwd)" || [ -z "${canon_lab}" ]; then
    echo "ERROR: Cannot resolve lab root '${lab_root}' for ${label}" >&2
    return 1
  fi
  if [ -d "${upstream_root}" ]; then
    canon_upstream="$(cd -P "${upstream_root}" 2>/dev/null && pwd || true)"
  fi

  case "${norm}" in
    ""|"/"|"/tmp"|"${canon_tmp}"|"/var"|"/var/tmp"|"/etc"|"/usr"|"/bin"|"/sbin"|"/root"|"/proc"|"/sys"|"/dev")
      echo "ERROR: Refusing unsafe system root as ${label}: '${raw}'" >&2
      return 1
      ;;
  esac
  if [ -n "${HOME:-}" ] && [ "${norm}" = "${HOME}" ]; then
    echo "ERROR: Refusing HOME as ${label}: '${raw}'" >&2
    return 1
  fi
  if [ "${norm}" = "${lab_root}" ] || [[ "${norm}" == "${lab_root}/"* ]] || [ "${norm}" = "${canon_lab}" ] || [[ "${norm}" == "${canon_lab}/"* ]]; then
    echo "ERROR: ${label} must be outside lab repository root: '${raw}'" >&2
    return 1
  fi
  if [ -n "${upstream_root}" ] && { [ "${norm}" = "${upstream_root}" ] || [[ "${norm}" == "${upstream_root}/"* ]]; }; then
    echo "ERROR: ${label} must be outside upstream repository root: '${raw}'" >&2
    return 1
  fi
  if [ -n "${canon_upstream}" ] && { [ "${norm}" = "${canon_upstream}" ] || [[ "${norm}" == "${canon_upstream}/"* ]]; }; then
    echo "ERROR: ${label} must be outside upstream repository root: '${raw}'" >&2
    return 1
  fi

  local walk_base="/" walk_tail="${norm#/}"
  if [[ "${norm}" == /tmp/* ]]; then
    walk_base="${canon_tmp}"
    walk_tail="${norm#/tmp/}"
  fi

  local -a segments=()
  IFS='/' read -r -a segments <<< "${walk_tail}"
  local cur="${walk_base%/}"
  local seg
  for seg in "${segments[@]}"; do
    if [ -z "${seg}" ] || [ "${seg}" = "." ] || [ "${seg}" = ".." ]; then
      echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
      return 1
    fi
    cur="${cur}/${seg}"
    if [ -L "${cur}" ]; then
      echo "ERROR: Refusing symlink segment '${cur}' in ${label}: '${raw}'" >&2
      return 1
    fi
  done

  local resolved="${cur}"
  local probe="${resolved}"
  while [ "${probe}" != "/" ] && [ ! -e "${probe}" ]; do
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ "${probe}" != "/" ] && [ -L "${probe}" ]; then
    echo "ERROR: Refusing symlink ancestor '${probe}' in ${label}: '${raw}'" >&2
    return 1
  fi
  local dir_to_resolve="${probe}"
  if [ ! -d "${dir_to_resolve}" ]; then
    echo "ERROR: Refusing non-directory ancestor '${dir_to_resolve}' in ${label}: '${raw}'" >&2
    return 1
  fi

  local canon_existing suffix canon_resolved
  if ! canon_existing="$(cd -P "${dir_to_resolve}" 2>/dev/null && pwd)" || [ -z "${canon_existing}" ]; then
    echo "ERROR: Cannot traverse ancestor '${dir_to_resolve}' in ${label}: '${raw}'" >&2
    return 1
  fi
  if [ "${dir_to_resolve}" = "/" ]; then
    canon_resolved="${resolved}"
  else
    suffix="${resolved#"${dir_to_resolve}"}"
    canon_resolved="${canon_existing%/}${suffix}"
  fi
  if [[ "${canon_resolved}" != /* ]]; then
    echo "ERROR: Resolved ${label} is not absolute: '${canon_resolved}'" >&2
    return 1
  fi

  if [ "${canon_resolved}" = "${canon_lab}" ] || [[ "${canon_resolved}" == "${canon_lab}/"* ]]; then
    echo "ERROR: Resolved ${label} enters lab repository root: '${canon_resolved}'" >&2
    return 1
  fi
  if [ -n "${canon_upstream}" ] && { [ "${canon_resolved}" = "${canon_upstream}" ] || [[ "${canon_resolved}" == "${canon_upstream}/"* ]]; }; then
    echo "ERROR: Resolved ${label} enters upstream repository root: '${canon_resolved}'" >&2
    return 1
  fi
  case "${canon_resolved}" in
    ""|"/"|"/tmp"|"${canon_tmp}"|"/var/tmp")
      echo "ERROR: Refusing unsafe resolved ${label}: '${canon_resolved}'" >&2
      return 1
      ;;
  esac

  printf -v "${out_var}" '%s' "${canon_resolved}"
}

# Usage: resolve_and_validate_live_secret_file <raw_path> <lab_root> <out_var> <label> [allow_public_cert]
# Enforces SEC-01/SEC-06 for opt-in live files: existing regular file, zero symlinks, outside lab repo,
# and strict 0600|0400 permissions (or 0600|0400|0644|0444 when allow_public_cert=1 for public CA PEMs).
resolve_and_validate_live_secret_file() {
  local raw="$1"
  local lab_root="$2"
  local out_var="$3"
  local label="${4:-live file}"
  local allow_public_cert="${5:-0}"

  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]]; then
    echo "ERROR [SEC-01]: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local abs_raw="${raw}"
  if [[ "${abs_raw}" != /* ]]; then
    local cwd_now
    if ! cwd_now="$(pwd -P 2>/dev/null)" || [ -z "${cwd_now}" ]; then
      echo "ERROR [SEC-01]: Cannot resolve current directory for ${label}" >&2
      return 1
    fi
    while [[ "${abs_raw}" == ./* ]]; do
      abs_raw="${abs_raw#./}"
    done
    abs_raw="${cwd_now%/}/${abs_raw}"
  fi

  local norm="${abs_raw}"
  while [[ "${norm}" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done
  if [ -z "${norm}" ] || [ "${norm}" = "/" ]; then
    echo "ERROR [SEC-01]: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local canon_tmp canon_lab
  if ! canon_tmp="$(cd -P /tmp 2>/dev/null && pwd)" || [ -z "${canon_tmp}" ]; then
    echo "ERROR [SEC-01]: Cannot resolve /tmp for ${label}" >&2
    return 1
  fi
  if ! canon_lab="$(cd -P "${lab_root}" 2>/dev/null && pwd)" || [ -z "${canon_lab}" ]; then
    echo "ERROR [SEC-01]: Cannot resolve lab root '${lab_root}' for ${label}" >&2
    return 1
  fi

  local walk_base="/" walk_tail="${norm#/}"
  if [[ "${norm}" == /tmp/* ]]; then
    walk_base="${canon_tmp}"
    walk_tail="${norm#/tmp/}"
  fi

  local -a segments=()
  IFS='/' read -r -a segments <<< "${walk_tail}"
  local cur="${walk_base%/}"
  local seg
  for seg in "${segments[@]}"; do
    if [ -z "${seg}" ] || [ "${seg}" = "." ] || [ "${seg}" = ".." ]; then
      echo "ERROR [SEC-01]: Refusing unsafe ${label}: '${raw}'" >&2
      return 1
    fi
    cur="${cur}/${seg}"
    if [ -L "${cur}" ]; then
      echo "ERROR [SEC-01]: Refusing symlink segment '${cur}' in ${label}: '${raw}'" >&2
      return 1
    fi
  done

  local resolved="${cur}"
  if [ -L "${resolved}" ] || [ ! -f "${resolved}" ]; then
    echo "ERROR [SEC-01]: ${label} must be an existing regular non-symlink file: '${raw}'" >&2
    return 1
  fi

  local parent_dir base_name canon_parent canon_file
  parent_dir="$(dirname -- "${resolved}")"
  base_name="$(basename -- "${resolved}")"
  if ! canon_parent="$(cd -P "${parent_dir}" 2>/dev/null && pwd)" || [ -z "${canon_parent}" ]; then
    echo "ERROR [SEC-01]: Cannot traverse parent directory for ${label}: '${raw}'" >&2
    return 1
  fi
  canon_file="${canon_parent%/}/${base_name}"

  if [ "${canon_file}" = "${canon_lab}" ] || [[ "${canon_file}" == "${canon_lab}/"* ]]; then
    echo "ERROR [SEC-01]: ${label} must live outside lab repository root '${canon_lab}': '${raw}'" >&2
    return 1
  fi

  local mode
  mode="$(stat -c '%a' "${canon_file}" 2>/dev/null || echo '777')"
  if [ "${allow_public_cert}" = "1" ]; then
    case "${mode}" in
      600|400|644|444) ;;
      *)
        echo "ERROR [SEC-01]: ${label} '${raw}' has insecure mode ${mode} (expected 0600, 0400, 0644, or 0444)." >&2
        return 1
        ;;
    esac
  else
    case "${mode}" in
      600|400) ;;
      *)
        echo "ERROR [SEC-01]: ${label} '${raw}' has insecure mode ${mode} (expected 0600 or 0400)." >&2
        return 1
        ;;
    esac
  fi

  printf -v "${out_var}" '%s' "${canon_file}"
}
