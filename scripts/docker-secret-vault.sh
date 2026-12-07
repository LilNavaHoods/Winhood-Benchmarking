#!/usr/bin/env bash
set -euo pipefail

# WinHood Benchmarking — Cofre de Segredos do Host (macOS Keychain / Linux Secret Service)
# Identificador estável independente do caminho local do repositório:
WINHOOD_VAULT_APP_ID="winhood-benchmarking"
WINHOOD_VAULT_SERVICE="winhood-benchmarking-docker"

detect_vault_provider() {
  if [[ "${WINHOOD_SIMULATE_KEYRING_UNAVAILABLE:-false}" == "true" ]]; then
    echo "UNAVAILABLE"
    return 0
  fi
  local uname_s
  uname_s="$(uname -s 2>/dev/null || echo unknown)"
  if [[ "${uname_s}" == "Darwin" ]]; then
    if [[ -x "/usr/bin/security" ]]; then
      echo "MACOS_KEYCHAIN"
      return 0
    fi
  elif [[ "${uname_s}" == "Linux" ]]; then
    if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
      if [[ -x "/usr/bin/secret-tool" || -x "/bin/secret-tool" || -x "/usr/local/bin/secret-tool" ]]; then
        echo "LINUX_SECRET_SERVICE"
        return 0
      fi
    fi
  fi
  echo "UNAVAILABLE"
}

resolve_secret_tool_bin() {
  for candidate in /usr/bin/secret-tool /bin/secret-tool /usr/local/bin/secret-tool; do
    if [[ -x "${candidate}" ]]; then
      echo "${candidate}"
      return 0
    fi
  done
  return 1
}

vault_is_weak_secret() {
  local val="$1"
  if [[ ${#val} -lt 32 ]]; then
    return 0
  fi
  local lower
  lower="$(printf '%s' "${val}" | tr '[:upper:]' '[:lower:]')"
  case "${lower}" in
    replace-with*|replace_with*|replace-me*|replace_me*|your-secret*|your_secret*|changeme*|change-me*|change_me*|placeholder*|example-secret*|todo-secret*|dummy-secret*|insecure-*)
      return 0
      ;;
  esac
  if [[ "${lower}" == *"generated-by-docker-up-script"* ]]; then
    return 0
  fi
  # Check at least 4 distinct characters
  local unique_count
  unique_count="$(printf '%s' "${val}" | fold -w1 | sort -u | wc -l | tr -d ' ')"
  if [[ "${unique_count}" -lt 4 ]]; then
    return 0
  fi
  return 1
}

vault_get_secret() {
  local slot="$1"
  local provider
  provider="$(detect_vault_provider)"
  local account="${WINHOOD_VAULT_APP_ID}.${slot}"

  if [[ "${provider}" == "MACOS_KEYCHAIN" ]]; then
    local val
    val="$(/usr/bin/security find-generic-password -s "${WINHOOD_VAULT_SERVICE}" -a "${account}" -w 2>/dev/null || true)"
    val="$(printf '%s' "${val}" | tr -d '\r\n')"
    if [[ -n "${val}" ]] && ! vault_is_weak_secret "${val}"; then
      printf '%s' "${val}"
      return 0
    fi
    return 3
  elif [[ "${provider}" == "LINUX_SECRET_SERVICE" ]]; then
    local st_bin
    st_bin="$(resolve_secret_tool_bin)" || return 3
    local val
    val="$("${st_bin}" lookup application "${WINHOOD_VAULT_APP_ID}" service "${WINHOOD_VAULT_SERVICE}" account "${account}" 2>/dev/null || true)"
    val="$(printf '%s' "${val}" | tr -d '\r\n')"
    if [[ -n "${val}" ]] && ! vault_is_weak_secret "${val}"; then
      printf '%s' "${val}"
      return 0
    fi
    return 3
  fi
  return 3
}

vault_store_secret() {
  local slot="$1"
  local allow_overwrite="${2:-false}"
  local secret_val
  secret_val="$(cat | tr -d '\r\n')"

  if vault_is_weak_secret "${secret_val}"; then
    echo "VAULT_WEAK_OR_PLACEHOLDER_SECRET: Segredo '${slot}' inválido ou placeholder." >&2
    return 1
  fi

  local provider
  provider="$(detect_vault_provider)"
  if [[ "${provider}" == "UNAVAILABLE" ]]; then
    echo "VAULT_PROVIDER_UNAVAILABLE: Provedor nativo (macOS Keychain / Linux Secret Service) indisponível. Os segredos nunca são gravados em texto aberto dentro do volume Docker." >&2
    return 1
  fi

  local other_slot="worker"
  if [[ "${slot}" == "worker" ]]; then
    other_slot="master"
  fi
  local other_val
  other_val="$(vault_get_secret "${other_slot}" 2>/dev/null || true)"
  if [[ -n "${other_val}" && "${other_val}" == "${secret_val}" ]]; then
    echo "VAULT_SECRET_DOMAIN_VIOLATION: WINHOOD_KEYSTORE_MASTER_SECRET e WINHOOD_SCANNER_WORKER_TOKEN devem ser distintos." >&2
    return 1
  fi

  local existing
  existing="$(vault_get_secret "${slot}" 2>/dev/null || true)"
  if [[ -n "${existing}" ]]; then
    if [[ "${existing}" == "${secret_val}" ]]; then
      return 0
    fi
    if [[ "${allow_overwrite}" != "true" ]]; then
      echo "VAULT_OVERWRITE_BLOCKED: Segredo '${slot}' já existe no cofre seguro. Use rotação controlada para alterar." >&2
      return 1
    fi
  fi

  local account="${WINHOOD_VAULT_APP_ID}.${slot}"
  if [[ "${provider}" == "MACOS_KEYCHAIN" ]]; then
    if ! [[ "${secret_val}" =~ ^[A-Za-z0-9._-]+$ ]]; then
      echo "VAULT_INVALID_SECRET_CHARSET: Segredo contém caracteres inválidos para o Keychain." >&2
      return 1
    fi
    printf 'add-generic-password -U -s "%s" -a "%s" -l "WinHood Benchmarking Docker (%s)" -w "%s"\n' \
      "${WINHOOD_VAULT_SERVICE}" "${account}" "${slot}" "${secret_val}" | /usr/bin/security -i >/dev/null
    return 0
  elif [[ "${provider}" == "LINUX_SECRET_SERVICE" ]]; then
    local st_bin
    st_bin="$(resolve_secret_tool_bin)"
    printf '%s' "${secret_val}" | "${st_bin}" store \
      --label="WinHood Benchmarking Docker (${slot})" \
      application "${WINHOOD_VAULT_APP_ID}" \
      service "${WINHOOD_VAULT_SERVICE}" \
      account "${account}" >/dev/null
    return 0
  fi
  return 1
}

vault_verify_secret() {
  local slot="$1"
  local candidate
  candidate="$(cat | tr -d '\r\n')"
  local stored
  stored="$(vault_get_secret "${slot}" 2>/dev/null || true)"
  if [[ -n "${stored}" && "${stored}" == "${candidate}" ]]; then
    return 0
  fi
  return 2
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  CMD="${1:-status}"
  shift || true
  case "${CMD}" in
    status)
      PROVIDER="$(detect_vault_provider)"
      HAS_MASTER="false"
      HAS_WORKER="false"
      if vault_get_secret "master" >/dev/null 2>&1; then HAS_MASTER="true"; fi
      if vault_get_secret "worker" >/dev/null 2>&1; then HAS_WORKER="true"; fi
      printf '{"provider":"%s","available":%s,"hasMaster":%s,"hasWorker":%s}\n' \
        "${PROVIDER}" \
        "$([[ "${PROVIDER}" != "UNAVAILABLE" ]] && echo true || echo false)" \
        "${HAS_MASTER}" \
        "${HAS_WORKER}"
      ;;
    get)
      SLOT="${1:-master}"
      vault_get_secret "${SLOT}"
      ;;
    store)
      SLOT="${1:-master}"
      ALLOW="false"
      if [[ "${2:-}" == "--allow-overwrite" ]]; then ALLOW="true"; fi
      vault_store_secret "${SLOT}" "${ALLOW}"
      ;;
    verify)
      SLOT="${1:-master}"
      vault_verify_secret "${SLOT}"
      ;;
    *)
      echo "Uso: ./scripts/docker-secret-vault.sh <status|get|store|verify> [master|worker] [--allow-overwrite]" >&2
      exit 2
      ;;
  esac
fi
