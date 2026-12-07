#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env.docker"
VAULT_SCRIPT="${SCRIPT_DIR}/docker-secret-vault.sh"

WITH_SONAR=false
SKIP_BUILD=false
SKIP_DB_UPDATE=false
ROTATE_KEYSTORE_SECRET=false

for arg in "$@"; do
  case "${arg}" in
    --with-sonar)
      WITH_SONAR=true
      ;;
    --no-build)
      SKIP_BUILD=true
      ;;
    --skip-db-update)
      SKIP_DB_UPDATE=true
      ;;
    --rotate-keystore-secret)
      ROTATE_KEYSTORE_SECRET=true
      ;;
    -h|--help)
      cat <<'USAGE'
Uso: ./scripts/docker-up.sh [--with-sonar] [--no-build] [--skip-db-update] [--rotate-keystore-secret]

Opções:
  --with-sonar              Inicia também o perfil opcional sonar-local (http://localhost:9000)
  --no-build                Inicia os containers reutilizando imagens já construídas
  --skip-db-update          Pula o bootstrap automático das bases offline SCA (Grype + OSV-Scanner)
  --rotate-keystore-secret  Executa rotação criptográfica controlada e transacional de WINHOOD_KEYSTORE_MASTER_SECRET
USAGE
      exit 0
      ;;
    *)
      echo "[WinHood Docker] Argumento desconhecido: ${arg}" >&2
      echo "Uso: ./scripts/docker-up.sh [--with-sonar] [--no-build] [--skip-db-update] [--rotate-keystore-secret]" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "${VAULT_SCRIPT}" ]]; then
  echo "[WinHood Docker] Erro [VAULT_SCRIPT_MISSING]: scripts/docker-secret-vault.sh não encontrado." >&2
  exit 1
fi
# shellcheck source=docker-secret-vault.sh
source "${VAULT_SCRIPT}"

generate_secret_hex32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif command -v node >/dev/null 2>&1; then
    node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))"
  else
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
  fi
}

read_env_value() {
  local key="$1"
  if [[ ! -f "${ENV_FILE}" ]]; then
    return 0
  fi
  grep -E "^${key}=" "${ENV_FILE}" 2>/dev/null | tail -n 1 | cut -d'=' -f2- | tr -d '\r' || true
}

upsert_env_key() {
  local key="$1"
  local value="$2"
  local tmp_file="${ENV_FILE}.tmp.$$"
  umask 077
  if [[ -f "${ENV_FILE}" ]] && grep -qE "^${key}=" "${ENV_FILE}" 2>/dev/null; then
    awk -v k="${key}" -v v="${value}" '
      BEGIN { replaced=0 }
      $0 ~ ("^" k "=") && replaced==0 { print k "=" v; replaced=1; next }
      { print }
    ' "${ENV_FILE}" > "${tmp_file}"
    mv "${tmp_file}" "${ENV_FILE}"
  else
    if [[ ! -f "${ENV_FILE}" ]]; then
      cat > "${ENV_FILE}" <<EOF
# Gerado automaticamente por scripts/docker-up.sh (não versione este arquivo)
WINHOOD_PORT=3000
WINHOOD_AUTO_UPDATE_SCANNER_DATABASES=true
WINHOOD_SCANNER_DB_MAX_AGE_DAYS=30
WINHOOD_SONAR_DOCKER_IMAGE=sonarqube:25.1.0.102122-community
EOF
    fi
    printf '\n%s=%s\n' "${key}" "${value}" >> "${ENV_FILE}"
  fi
  chmod 600 "${ENV_FILE}"
}

is_placeholder_or_weak() {
  local val="$1"
  if [[ -z "${val}" || "${val}" == replace-with-* ]]; then
    return 0
  fi
  vault_is_weak_secret "${val}"
}

find_winhood_data_volume() {
  local vol
  vol="$(docker volume ls --filter 'label=com.docker.compose.volume=winhood_data' --format '{{.Name}}' 2>/dev/null | head -n 1 | tr -d '\r' || true)"
  if [[ -n "${vol}" ]]; then
    echo "${vol}"
    return 0
  fi
  vol="$(docker volume ls --filter 'name=winhood_data' --format '{{.Name}}' 2>/dev/null | grep -E '(^|_)winhood_data$' | head -n 1 | tr -d '\r' || true)"
  echo "${vol}"
}

volume_has_persisted_keys() {
  local vol="$1"
  if [[ -z "${vol}" ]]; then
    return 1
  fi
  local probe_img=""
  for candidate in "winhood-benchmarking:4.4.0" "node:22.21.1-bookworm-slim" "alpine:latest" "busybox:latest"; do
    if docker image inspect "${candidate}" --format '{{.Id}}' >/dev/null 2>&1; then
      probe_img="${candidate}"
      break
    fi
  done
  if [[ -z "${probe_img}" ]]; then
    probe_img="$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -v '<none>' | head -n 1 || true)"
  fi
  if [[ -z "${probe_img}" ]]; then
    # Fail-closed: volume já existe mas não há imagem local para inspecionar com segurança
    return 0
  fi
  local probe_out
  if probe_out="$(docker run --rm -v "${vol}:/data/winhood:ro" --entrypoint sh "${probe_img}" -c 'if [ -f /data/winhood/keys/keystore.json ] || [ -f /data/winhood/keys/trust-store.json ]; then echo PERSISTED; else echo EMPTY; fi' 2>/dev/null)"; then
    [[ "${probe_out}" == *"PERSISTED"* ]]
    return $?
  fi
  # Fail-closed
  return 0
}

detect_fatal_error_in_logs() {
  local logs_text="$1"
  local known_codes=(
    "TRUST_STORE_SECRET_MISMATCH"
    "TRUST_STORE_INTEGRITY_VIOLATION"
    "TRUST_STORE_CORRUPTED"
    "KEYSTORE_INTEGRITY_VIOLATION"
    "KEYSTORE_PRODUCTION_PROVIDER_REQUIRED"
    "KEYSTORE_KEK_CORRUPTED"
    "KEYSTORE_WEAK_OR_PLACEHOLDER_SECRET"
    "KEYSTORE_SECRET_DOMAIN_VIOLATION"
    "KEYSTORE_GCM_AUTH_FAILED"
    "KEYSTORE_ROLLBACK_DETECTED"
  )
  for code in "${known_codes[@]}"; do
    if [[ "${logs_text}" == *"${code}"* ]]; then
      echo "${code}"
      return 0
    fi
  done
  return 1
}

report_fatal_startup_and_exit() {
  local code="$1"
  local vol="$2"
  echo "" >&2
  echo "[WinHood Docker] ERRO: ${code}" >&2
  echo "" >&2
  case "${code}" in
    TRUST_STORE_SECRET_MISMATCH)
      echo "O WINHOOD_KEYSTORE_MASTER_SECRET atual não corresponde à chave usada na assinatura do Trust Store persistido." >&2
      ;;
    TRUST_STORE_INTEGRITY_VIOLATION)
      echo "A assinatura HMAC do Trust Store (/data/winhood/keys/trust-store.json) falhou na validação." >&2
      ;;
    *)
      echo "O backend detectou uma falha fatal de integridade criptográfica durante a inicialização." >&2
      ;;
  esac
  echo "" >&2
  echo "Os dados foram preservados." >&2
  echo "Nenhum volume foi removido ou reinicializado." >&2
  echo "Volume preservado: ${vol:-winhood_data} (/data/winhood/keys e /data/winhood/keys/backups)" >&2
  echo "" >&2
  echo "[WinHood Docker] Estado atual dos serviços (docker compose ps):" >&2
  (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" ps) >&2 || true
  exit 1
}

check_port_available() {
  local port="$1"
  if docker ps --filter "name=^/winhood-benchmarking$" --filter "status=running" --format '{{.Names}}' 2>/dev/null | grep -q '^winhood-benchmarking$'; then
    return 0
  fi
  if command -v node >/dev/null 2>&1; then
    if ! node -e "
      const net = require('node:net');
      const port = Number(process.argv[1]);
      const srv = net.createServer();
      srv.once('error', () => process.exit(1));
      srv.listen(port, '127.0.0.1', () => srv.close(() => process.exit(0)));
    " "${port}" 2>/dev/null; then
      echo "[WinHood Docker] Erro: a porta local 127.0.0.1:${port} já está ocupada por outro processo." >&2
      echo "Altere WINHOOD_PORT em .env.docker (ex.: WINHOOD_PORT=3080) ou encerre o processo que ocupa a porta ${port}." >&2
      exit 1
    fi
  elif command -v ss >/dev/null 2>&1; then
    if ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "(127\.0\.0\.1|0\.0\.0\.0|\[::\]):${port}$"; then
      echo "[WinHood Docker] Erro: a porta local ${port} já está ocupada por outro processo." >&2
      echo "Altere WINHOOD_PORT em .env.docker (ex.: WINHOOD_PORT=3080) ou libere a porta ${port}." >&2
      exit 1
    fi
  fi
}

# 0. Pré-requisitos Docker com diagnósticos específicos
if ! command -v docker >/dev/null 2>&1; then
  echo "[WinHood Docker] Erro [DOCKER_CLI_MISSING]: comando 'docker' não encontrado no PATH." >&2
  echo "Instale o Docker Engine ou Docker Desktop: https://docs.docker.com/get-docker/" >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "[WinHood Docker] Erro [DOCKER_ENGINE_UNAVAILABLE]: o daemon do Docker não está em execução (ou Docker Desktop está parado / usuário sem permissão)." >&2
  echo "Inicie o serviço Docker / Docker Desktop e aguarde ficar pronto antes de executar novamente." >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "[WinHood Docker] Erro [DOCKER_COMPOSE_MISSING]: Docker Compose v2 ('docker compose') não encontrado." >&2
  echo "Atualize o Docker Desktop ou instale o plugin docker-compose-plugin." >&2
  exit 1
fi

# ==============================================================================
# ETAPA 1 — Verificar o armazenamento seguro (macOS Keychain / Linux Secret Service)
# ==============================================================================
VAULT_PROVIDER="$(detect_vault_provider)"
VAULT_MASTER="$(vault_get_secret master 2>/dev/null || true)"
VAULT_WORKER="$(vault_get_secret worker 2>/dev/null || true)"

# ==============================================================================
# ETAPA 2 — Verificar .env.docker existente
# ==============================================================================
ENV_EXISTS=false
if [[ -f "${ENV_FILE}" ]]; then
  ENV_EXISTS=true
fi
ENV_MASTER="$(read_env_value 'WINHOOD_KEYSTORE_MASTER_SECRET')"
ENV_WORKER="$(read_env_value 'WINHOOD_SCANNER_WORKER_TOKEN')"

# ==============================================================================
# ETAPA 4 (antecipada para proteger volume antes de qualquer geração) — Verificar volumes Docker
# ==============================================================================
DATA_VOLUME_NAME="$(find_winhood_data_volume)"
VOLUME_HAS_KEYS=false
if volume_has_persisted_keys "${DATA_VOLUME_NAME}"; then
  VOLUME_HAS_KEYS=true
fi

IS_FIRST_INSTALL=false
SHOULD_PERSIST_VAULT_AFTER_HEALTH=false
RESOLVED_MASTER=""
RESOLVED_WORKER=""

# ==============================================================================
# ETAPAS 3 e 5 — Matriz de proteção de instalações existentes vs primeira instalação
# REGRA FUNDAMENTAL: Nunca gerar novo WINHOOD_KEYSTORE_MASTER_SECRET quando
#                    já existir keystore.json ou trust-store.json no volume.
# ==============================================================================
if [[ -n "${VAULT_MASTER}" ]]; then
  echo "[WinHood] Recuperando segredos protegidos..."
  RESOLVED_MASTER="${VAULT_MASTER}"
  if [[ -n "${VAULT_WORKER}" && "${VAULT_WORKER}" != "${RESOLVED_MASTER}" ]]; then
    RESOLVED_WORKER="${VAULT_WORKER}"
  elif ! is_placeholder_or_weak "${ENV_WORKER}" && [[ "${ENV_WORKER}" != "${RESOLVED_MASTER}" ]]; then
    RESOLVED_WORKER="${ENV_WORKER}"
    SHOULD_PERSIST_VAULT_AFTER_HEALTH=true
  else
    RESOLVED_WORKER="$(generate_secret_hex32)"
    SHOULD_PERSIST_VAULT_AFTER_HEALTH=true
  fi

  if [[ "${ENV_EXISTS}" != "true" ]]; then
    echo "[WinHood] .env.docker ausente; reconstruindo a partir do cofre seguro (${VAULT_PROVIDER})..."
    upsert_env_key 'WINHOOD_KEYSTORE_MASTER_SECRET' "${RESOLVED_MASTER}"
    upsert_env_key 'WINHOOD_SCANNER_WORKER_TOKEN' "${RESOLVED_WORKER}"
  elif is_placeholder_or_weak "${ENV_MASTER}" || is_placeholder_or_weak "${ENV_WORKER}"; then
    echo "[WinHood] Placeholders detectados em .env.docker; restaurando segredos originais do cofre (${VAULT_PROVIDER})..."
    upsert_env_key 'WINHOOD_KEYSTORE_MASTER_SECRET' "${RESOLVED_MASTER}"
    upsert_env_key 'WINHOOD_SCANNER_WORKER_TOKEN' "${RESOLVED_WORKER}"
  elif [[ "${ENV_MASTER}" != "${RESOLVED_MASTER}" ]]; then
    echo "[WinHood] Divergência detectada entre .env.docker e o cofre (${VAULT_PROVIDER}); restaurando segredo canônico sem alterar o volume..."
    upsert_env_key 'WINHOOD_KEYSTORE_MASTER_SECRET' "${RESOLVED_MASTER}"
    upsert_env_key 'WINHOOD_SCANNER_WORKER_TOKEN' "${RESOLVED_WORKER}"
  else
    if [[ "${ENV_WORKER}" != "${RESOLVED_WORKER}" ]]; then
      upsert_env_key 'WINHOOD_SCANNER_WORKER_TOKEN' "${RESOLVED_WORKER}"
    fi
    echo "[WinHood] Segredos validados..."
  fi
elif [[ "${VOLUME_HAS_KEYS}" == "true" ]]; then
  if [[ "${ENV_EXISTS}" == "true" ]] && ! is_placeholder_or_weak "${ENV_MASTER}"; then
    echo "[WinHood] Instalação persistida detectada com .env.docker válido (sincronização no cofre ocorrerá após healthcheck)..."
    RESOLVED_MASTER="${ENV_MASTER}"
    if ! is_placeholder_or_weak "${ENV_WORKER}" && [[ "${ENV_WORKER}" != "${RESOLVED_MASTER}" ]]; then
      RESOLVED_WORKER="${ENV_WORKER}"
    else
      RESOLVED_WORKER="$(generate_secret_hex32)"
      upsert_env_key 'WINHOOD_SCANNER_WORKER_TOKEN' "${RESOLVED_WORKER}"
    fi
    if [[ "${VAULT_PROVIDER}" != "UNAVAILABLE" ]]; then
      SHOULD_PERSIST_VAULT_AFTER_HEALTH=true
    fi
  else
    echo "" >&2
    echo "[WinHood Docker] ERRO: SECRET_RECOVERY_REQUIRED" >&2
    echo "" >&2
    echo "A instalação existente possui dados criptográficos persistidos," >&2
    echo "mas o segredo original não foi localizado no armazenamento seguro (${VAULT_PROVIDER}) nem em .env.docker." >&2
    echo "" >&2
    echo "Os dados foram preservados." >&2
    echo "Nenhum volume foi removido ou reinicializado." >&2
    echo "Volume preservado: ${DATA_VOLUME_NAME:-winhood_data} (/data/winhood/keys)" >&2
    echo "" >&2
    echo "O processo não gerou uma nova chave para evitar perda de acesso" >&2
    echo "aos dados criptografados. A recuperação criptográfica exige a chave original." >&2
    exit 1
  fi
else
  IS_FIRST_INSTALL=true
  echo "[WinHood] Gerando segredos criptográficos..."
  if ! is_placeholder_or_weak "${ENV_MASTER}"; then
    RESOLVED_MASTER="${ENV_MASTER}"
  else
    RESOLVED_MASTER="$(generate_secret_hex32)"
  fi
  if ! is_placeholder_or_weak "${ENV_WORKER}" && [[ "${ENV_WORKER}" != "${RESOLVED_MASTER}" ]]; then
    RESOLVED_WORKER="${ENV_WORKER}"
  else
    RESOLVED_WORKER="$(generate_secret_hex32)"
    while [[ "${RESOLVED_WORKER}" == "${RESOLVED_MASTER}" ]]; do
      RESOLVED_WORKER="$(generate_secret_hex32)"
    done
  fi
  upsert_env_key 'WINHOOD_KEYSTORE_MASTER_SECRET' "${RESOLVED_MASTER}"
  upsert_env_key 'WINHOOD_SCANNER_WORKER_TOKEN' "${RESOLVED_WORKER}"
  if [[ "${VAULT_PROVIDER}" != "UNAVAILABLE" ]]; then
    SHOULD_PERSIST_VAULT_AFTER_HEALTH=true
  fi
fi

# Validação de configuração sem sobrescrever customizações do usuário
WINHOOD_PORT_VALUE="$(read_env_value 'WINHOOD_PORT')"
WINHOOD_PORT_VALUE="${WINHOOD_PORT_VALUE:-3000}"
if ! [[ "${WINHOOD_PORT_VALUE}" =~ ^[0-9]+$ ]] || (( WINHOOD_PORT_VALUE < 1024 || WINHOOD_PORT_VALUE > 65535 )); then
  echo "[WinHood Docker] Erro [INVALID_CONFIG]: WINHOOD_PORT inválido ('${WINHOOD_PORT_VALUE}'). Utilize uma porta entre 1024 e 65535." >&2
  exit 1
fi

if [[ ${#RESOLVED_MASTER} -lt 32 || ${#RESOLVED_WORKER} -lt 32 ]]; then
  echo "[WinHood Docker] Erro [INVALID_CONFIG]: Segredos criptográficos em .env.docker devem ter no mínimo 32 caracteres." >&2
  exit 1
fi
if [[ "${RESOLVED_MASTER}" == "${RESOLVED_WORKER}" ]]; then
  echo "[WinHood Docker] Erro [KEYSTORE_SECRET_DOMAIN_VIOLATION]: WINHOOD_KEYSTORE_MASTER_SECRET e WINHOOD_SCANNER_WORKER_TOKEN devem ser distintos." >&2
  exit 1
fi

AUTO_UPDATE_DBS="$(read_env_value 'WINHOOD_AUTO_UPDATE_SCANNER_DATABASES')"
AUTO_UPDATE_DBS="${WINHOOD_AUTO_UPDATE_SCANNER_DATABASES:-${AUTO_UPDATE_DBS:-true}}"

check_port_available "${WINHOOD_PORT_VALUE}"

# ==============================================================================
# ETAPA 6 — Validação do manifesto Compose e build
# ==============================================================================
COMPOSE_ARGS=(--env-file "${ENV_FILE}")
if [[ "${WITH_SONAR}" == "true" ]]; then
  COMPOSE_ARGS+=(--profile sonar)
fi

if ! (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" config -q); then
  echo "[WinHood Docker] Erro [INVALID_COMPOSE_CONFIG]: falha ao validar docker-compose.yml com ${ENV_FILE}." >&2
  exit 1
fi

if [[ "${SKIP_BUILD}" != "true" ]]; then
  echo "[WinHood Docker] Construindo imagens winhood e winhood-scanner-worker (verificando SHA-256 de todos os binários)..."
  if ! (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" build); then
    echo "[WinHood Docker] Erro [IMAGE_BUILD_FAILED]: falha ao construir as imagens Docker." >&2
    exit 1
  fi
fi

# ==============================================================================
# ROTAÇÃO CRIPTOGRÁFICA CONTROLADA (OPCIONAL: --rotate-keystore-secret)
# ==============================================================================
if [[ "${ROTATE_KEYSTORE_SECRET}" == "true" ]]; then
  if [[ "${VOLUME_HAS_KEYS}" != "true" ]]; then
    echo "[WinHood Docker] Erro [KEYSTORE_ROTATION_NO_INSTALLATION]: Nenhuma instalação persistida encontrada no volume winhood_data para rotacionar." >&2
    exit 1
  fi
  echo "[WinHood] Iniciando rotação criptográfica controlada de WINHOOD_KEYSTORE_MASTER_SECRET..."
  (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" stop winhood >/dev/null 2>&1 || true)

  NEW_MASTER_SECRET="$(generate_secret_hex32)"
  while [[ "${NEW_MASTER_SECRET}" == "${RESOLVED_MASTER}" || "${NEW_MASTER_SECRET}" == "${RESOLVED_WORKER}" ]]; do
    NEW_MASTER_SECRET="$(generate_secret_hex32)"
  done

  if ! printf '{"currentMasterSecret":"%s","newMasterSecret":"%s"}\n' "${RESOLVED_MASTER}" "${NEW_MASTER_SECRET}" | \
    (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" run --rm -T --no-deps --entrypoint node winhood dist-server/keystore-tool.mjs rotate-master-secret --data-dir /data/winhood >/dev/null); then
    echo "[WinHood Docker] Erro [KEYSTORE_ROTATION_FAILED]: Rotação abortada; estado original preservado via rollback transacional." >&2
    exit 1
  fi

  upsert_env_key 'WINHOOD_KEYSTORE_MASTER_SECRET' "${NEW_MASTER_SECRET}"
  if [[ "${VAULT_PROVIDER}" != "UNAVAILABLE" ]]; then
    printf '%s' "${NEW_MASTER_SECRET}" | vault_store_secret master true
  fi
  RESOLVED_MASTER="${NEW_MASTER_SECRET}"
  echo "[WinHood] Rotação concluída, backup preservado no volume e cofre atualizado."
fi

# Bootstrap automático controlado das bases offline SCA (container efêmero separado)
DB_BOOTSTRAP_STATUS="ignorado"
if [[ "${SKIP_DB_UPDATE}" == "true" || "${AUTO_UPDATE_DBS}" == "false" || "${AUTO_UPDATE_DBS}" == "0" ]]; then
  DB_BOOTSTRAP_STATUS="desativado (modo offline / --skip-db-update)"
else
  if bash "${SCRIPT_DIR}/docker-update-scanner-dbs.sh" --check-only --quiet; then
    DB_BOOTSTRAP_STATUS="bases offline válidas e atualizadas (cache existente preservado)"
  else
    echo "[WinHood Docker] Bases offline SCA (Grype + OSV-Scanner) ausentes ou expiradas."
    echo "[WinHood Docker] Iniciando atualização controlada em container efêmero isolado..."
    if bash "${SCRIPT_DIR}/docker-update-scanner-dbs.sh"; then
      DB_BOOTSTRAP_STATUS="atualizadas e validadas (SHA-256 + autoteste offline)"
    else
      DB_BOOTSTRAP_STATUS="indisponível (falha de rede/download — Grype e OSV-Scanner operarão em DATABASE_UNAVAILABLE)"
      echo "[WinHood Docker] AVISO: não foi possível baixar as bases offline do Grype/OSV-Scanner agora." >&2
    fi
  fi
fi

if [[ "${IS_FIRST_INSTALL}" == "true" ]]; then
  echo "[WinHood] Inicializando armazenamento persistente..."
else
  echo "[WinHood] Reutilizando armazenamento persistente..."
fi
echo "[WinHood] Iniciando backend..."

if ! (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" up -d --no-build); then
  echo "[WinHood Docker] Erro [COMPOSE_UP_FAILED]: falha ao iniciar containers." >&2
  exit 1
fi

# ==============================================================================
# ETAPA 7 — Healthcheck com interrupção imediata em falha fatal conhecida
# ==============================================================================
HEALTH_URL="http://127.0.0.1:${WINHOOD_PORT_VALUE}/api/health"
CAPS_URL="http://127.0.0.1:${WINHOOD_PORT_VALUE}/api/scanner-worker/capabilities"

http_get() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 6 "${url}"
  elif command -v node >/dev/null 2>&1; then
    node -e "fetch(process.argv[1]).then(async (r)=>{if(!r.ok)process.exit(1);process.stdout.write(await r.text());}).catch(()=>process.exit(1))" "${url}"
  else
    return 1
  fi
}

MAX_ATTEMPTS=60
ATTEMPT=1
HEALTHY=false
while [[ ${ATTEMPT} -le ${MAX_ATTEMPTS} ]]; do
  if http_get "${HEALTH_URL}" >/dev/null 2>&1; then
    HEALTHY=true
    break
  fi
  if (( ATTEMPT >= 2 )); then
    CONTAINER_STATE="$(docker inspect --format '{{.State.Status}}|{{.State.ExitCode}}|{{.RestartCount}}' winhood-benchmarking 2>/dev/null || true)"
    if [[ "${CONTAINER_STATE}" == *"restarting"* || "${CONTAINER_STATE}" == *"exited"* || $(( ATTEMPT % 3 )) -eq 0 ]]; then
      BACKEND_LOGS="$(cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" logs --tail=80 winhood 2>&1 || true)"
      if FATAL_CODE="$(detect_fatal_error_in_logs "${BACKEND_LOGS}")"; then
        report_fatal_startup_and_exit "${FATAL_CODE}" "${DATA_VOLUME_NAME}"
      fi
    fi
  fi
  sleep 2
  ATTEMPT=$((ATTEMPT + 1))
done

if [[ "${HEALTHY}" != "true" ]]; then
  BACKEND_LOGS="$(cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" logs --tail=100 winhood 2>&1 || true)"
  if FATAL_CODE="$(detect_fatal_error_in_logs "${BACKEND_LOGS}")"; then
    report_fatal_startup_and_exit "${FATAL_CODE}" "${DATA_VOLUME_NAME}"
  fi
  echo "[WinHood Docker] Erro [HEALTHCHECK_TIMEOUT]: ${HEALTH_URL} não respondeu dentro do tempo limite. Nenhum volume foi removido." >&2
  (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" ps) >&2 || true
  exit 1
fi

if [[ "${IS_FIRST_INSTALL}" == "true" ]]; then
  echo "[WinHood] Validando Trust Store..."
else
  echo "[WinHood] Trust Store íntegro..."
fi
echo "[WinHood] Backend saudável..."

WORKER_STATUS="não verificado"
SCANNER_SUMMARY=""
if CAPS_JSON="$(http_get "${CAPS_URL}" 2>/dev/null || true)"; then
  if echo "${CAPS_JSON}" | grep -q '"workerReachable":true'; then
    echo "[WinHood] Scanner Worker saudável..."
    WORKER_STATUS="conectado e autenticado"
    if command -v node >/dev/null 2>&1; then
      SCANNER_SUMMARY="$(node -e "
        try {
          const data = JSON.parse(process.argv[1]);
          const caps = Array.isArray(data.capabilities) ? data.capabilities : [];
          const op = caps.filter((c) => c.finalState === 'OPERATIONAL').map((c) => c.toolId);
          const dbMiss = caps.filter((c) => c.finalState === 'DATABASE_UNAVAILABLE').map((c) => c.toolId);
          const other = caps.filter((c) => c.finalState !== 'OPERATIONAL' && c.finalState !== 'DATABASE_UNAVAILABLE' && c.finalState !== 'NOT_INSTALLED').map((c) => c.toolId + ':' + c.finalState);
          const parts = [];
          parts.push('operacionais=' + (op.length ? op.join(', ') : 'nenhum'));
          if (dbMiss.length) parts.push('base_offline_pendente=' + dbMiss.join(', '));
          if (other.length) parts.push('atencao=' + other.join(', '));
          process.stdout.write(parts.join(' | '));
        } catch {}
      " "${CAPS_JSON}" 2>/dev/null || true)"
    fi
  else
    WORKER_STATUS="indisponível (verifique logs do winhood-scanner-worker)"
  fi
fi

# ==============================================================================
# ETAPA 8 — Persistência do cofre SOMENTE após inicialização validada
# ==============================================================================
if [[ "${SHOULD_PERSIST_VAULT_AFTER_HEALTH}" == "true" ]]; then
  if [[ "${VAULT_PROVIDER}" != "UNAVAILABLE" ]]; then
    echo "[WinHood] Protegendo segredos no cofre nativo (${VAULT_PROVIDER})..."
    printf '%s' "${RESOLVED_MASTER}" | vault_store_secret master false
    printf '%s' "${RESOLVED_WORKER}" | vault_store_secret worker false
  fi
elif [[ "${VAULT_PROVIDER}" == "UNAVAILABLE" && "${IS_FIRST_INSTALL}" == "true" ]]; then
  echo "[WinHood Docker] AVISO: Provedor nativo de cofre (macOS Keychain / Linux Secret Service) indisponível neste host." >&2
  echo "[WinHood Docker] Os segredos permanecem protegidos apenas em .env.docker (chmod 600) e NUNCA são gravados em texto aberto no volume Docker." >&2
fi

echo "[WinHood] Instalação pronta."
echo ""
echo "========================================================================"
echo "  WinHood Benchmarking Local-Web está pronto!"
echo "========================================================================"
echo "  Endereço Web:     http://localhost:${WINHOOD_PORT_VALUE}"
echo "  Scanner Worker:   ${WORKER_STATUS}"
if [[ -n "${SCANNER_SUMMARY}" ]]; then
  echo "  Scanners:         ${SCANNER_SUMMARY}"
fi
echo "  Bases SCA:        ${DB_BOOTSTRAP_STATUS}"
echo "  Cofre do Host:    ${VAULT_PROVIDER}"
if [[ "${WITH_SONAR}" == "true" ]]; then
  echo "  SonarQube Local:  http://localhost:9000"
fi
echo ""
echo "  Comandos úteis:"
echo "    Status:         docker compose ps"
echo "    Logs:           docker compose logs -f"
echo "    Reiniciar:      docker compose restart"
echo "    Rotacionar:     ./scripts/docker-up.sh --rotate-keystore-secret"
echo "    Encerrar:       ./scripts/docker-down.sh"
echo "    Bases offline:  ./scripts/docker-update-scanner-dbs.sh"
echo "========================================================================"
