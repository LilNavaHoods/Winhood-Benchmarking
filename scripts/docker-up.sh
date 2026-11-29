#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env.docker"

WITH_SONAR=false
SKIP_BUILD=false
SKIP_DB_UPDATE=false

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
    -h|--help)
      cat <<'USAGE'
Uso: ./scripts/docker-up.sh [--with-sonar] [--no-build] [--skip-db-update]

Opções:
  --with-sonar      Inicia também o perfil opcional sonar-local (http://localhost:9000)
  --no-build        Inicia os containers reutilizando imagens já construídas
  --skip-db-update  Pula o bootstrap automático das bases offline SCA (Grype + OSV-Scanner)
USAGE
      exit 0
      ;;
    *)
      echo "[WinHood Docker] Argumento desconhecido: ${arg}" >&2
      echo "Uso: ./scripts/docker-up.sh [--with-sonar] [--no-build] [--skip-db-update]" >&2
      exit 2
      ;;
  esac
done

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
  grep -E "^${key}=" "${ENV_FILE}" 2>/dev/null | tail -n 1 | cut -d'=' -f2- | tr -d '\r' || true
}

upsert_env_key() {
  local key="$1"
  local value="$2"
  local tmp_file="${ENV_FILE}.tmp.$$"
  umask 077
  if grep -qE "^${key}=" "${ENV_FILE}" 2>/dev/null; then
    awk -v k="${key}" -v v="${value}" '
      BEGIN { replaced=0 }
      $0 ~ ("^" k "=") && replaced==0 { print k "=" v; replaced=1; next }
      { print }
    ' "${ENV_FILE}" > "${tmp_file}"
    mv "${tmp_file}" "${ENV_FILE}"
  else
    printf '\n%s=%s\n' "${key}" "${value}" >> "${ENV_FILE}"
  fi
  chmod 600 "${ENV_FILE}"
}

check_port_available() {
  local port="$1"
  # Se o próprio container winhood-benchmarking já estiver ativo, compose recria/atualiza normalmente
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

# 1. Pré-requisitos Docker com diagnósticos específicos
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

# 2. Preparação segura e não-destrutiva do .env.docker
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[WinHood Docker] Criando ${ENV_FILE} com segredos criptográficos aleatórios (32 bytes)..."
  SECRET="$(generate_secret_hex32)"
  WORKER_TOKEN="$(generate_secret_hex32)"
  umask 077
  cat > "${ENV_FILE}" <<EOF
# Gerado automaticamente por scripts/docker-up.sh (não versione este arquivo)
WINHOOD_PORT=3000
WINHOOD_KEYSTORE_MASTER_SECRET=${SECRET}
WINHOOD_SCANNER_WORKER_TOKEN=${WORKER_TOKEN}
WINHOOD_AUTO_UPDATE_SCANNER_DATABASES=true
WINHOOD_SCANNER_DB_MAX_AGE_DAYS=30
WINHOOD_SONAR_DOCKER_IMAGE=sonarqube:25.1.0.102122-community
EOF
  chmod 600 "${ENV_FILE}"
fi

# 3. Validação de configuração sem sobrescrever customizações do usuário
WINHOOD_PORT_VALUE="$(read_env_value 'WINHOOD_PORT')"
WINHOOD_PORT_VALUE="${WINHOOD_PORT_VALUE:-3000}"
if ! [[ "${WINHOOD_PORT_VALUE}" =~ ^[0-9]+$ ]] || (( WINHOOD_PORT_VALUE < 1024 || WINHOOD_PORT_VALUE > 65535 )); then
  echo "[WinHood Docker] Erro [INVALID_CONFIG]: WINHOOD_PORT inválido ('${WINHOOD_PORT_VALUE}'). Utilize uma porta entre 1024 e 65535." >&2
  exit 1
fi

SECRET_VALUE="$(read_env_value 'WINHOOD_KEYSTORE_MASTER_SECRET')"
if [[ -z "${SECRET_VALUE}" || "${SECRET_VALUE}" == replace-with-* ]]; then
  echo "[WinHood Docker] Preenchendo WINHOOD_KEYSTORE_MASTER_SECRET em ${ENV_FILE} com segredo criptográfico aleatório..."
  upsert_env_key 'WINHOOD_KEYSTORE_MASTER_SECRET' "$(generate_secret_hex32)"
  SECRET_VALUE="$(read_env_value 'WINHOOD_KEYSTORE_MASTER_SECRET')"
fi
if [[ ${#SECRET_VALUE} -lt 32 ]]; then
  echo "[WinHood Docker] Erro [INVALID_CONFIG]: WINHOOD_KEYSTORE_MASTER_SECRET em .env.docker deve ter no mínimo 32 caracteres." >&2
  exit 1
fi

WORKER_TOKEN_VALUE="$(read_env_value 'WINHOOD_SCANNER_WORKER_TOKEN')"
if [[ -z "${WORKER_TOKEN_VALUE}" || "${WORKER_TOKEN_VALUE}" == replace-with-* ]]; then
  echo "[WinHood Docker] Preenchendo WINHOOD_SCANNER_WORKER_TOKEN em ${ENV_FILE} com token criptográfico aleatório..."
  upsert_env_key 'WINHOOD_SCANNER_WORKER_TOKEN' "$(generate_secret_hex32)"
  WORKER_TOKEN_VALUE="$(read_env_value 'WINHOOD_SCANNER_WORKER_TOKEN')"
fi
if [[ ${#WORKER_TOKEN_VALUE} -lt 32 ]]; then
  echo "[WinHood Docker] Erro [INVALID_CONFIG]: WINHOOD_SCANNER_WORKER_TOKEN em .env.docker deve ter no mínimo 32 caracteres." >&2
  exit 1
fi

AUTO_UPDATE_DBS="$(read_env_value 'WINHOOD_AUTO_UPDATE_SCANNER_DATABASES')"
AUTO_UPDATE_DBS="${WINHOOD_AUTO_UPDATE_SCANNER_DATABASES:-${AUTO_UPDATE_DBS:-true}}"

check_port_available "${WINHOOD_PORT_VALUE}"

# 4. Validação do manifesto Compose
COMPOSE_ARGS=(--env-file "${ENV_FILE}")
if [[ "${WITH_SONAR}" == "true" ]]; then
  COMPOSE_ARGS+=(--profile sonar)
fi

echo "[WinHood Docker] Validando configuração do docker-compose.yml..."
if ! (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" config -q); then
  echo "[WinHood Docker] Erro [INVALID_COMPOSE_CONFIG]: falha ao validar docker-compose.yml com ${ENV_FILE}." >&2
  exit 1
fi

# 5. Build das imagens (quando não --no-build) com diagnóstico claro de download/checksum
if [[ "${SKIP_BUILD}" != "true" ]]; then
  echo "[WinHood Docker] Construindo imagens winhood e winhood-scanner-worker (verificando SHA-256 de todos os binários)..."
  if ! (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" build); then
    echo "[WinHood Docker] Erro [IMAGE_BUILD_FAILED]: falha ao construir as imagens Docker." >&2
    echo "Verifique conectividade HTTPS para GitHub/PyPI/npm, integridade SHA-256 dos binários e espaço em disco." >&2
    exit 1
  fi
fi

# 6. Bootstrap automático controlado das bases offline SCA (container efêmero separado)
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
      echo "[WinHood Docker] A aplicação será iniciada normalmente; Grype e OSV-Scanner reportarão DATABASE_UNAVAILABLE até executar ./scripts/docker-update-scanner-dbs.sh." >&2
    fi
  fi
fi

# 7. Inicialização dos serviços
echo "[WinHood Docker] Iniciando serviços WinHood (127.0.0.1:${WINHOOD_PORT_VALUE})..."
if ! (cd "${ROOT_DIR}" && docker compose "${COMPOSE_ARGS[@]}" up -d --no-build); then
  echo "[WinHood Docker] Erro [COMPOSE_UP_FAILED]: falha ao iniciar containers." >&2
  echo "Consulte os logs com: docker compose logs --tail=80" >&2
  exit 1
fi

# 8. Aguarda healthchecks reais do backend e integração com o scanner worker
HEALTH_URL="http://127.0.0.1:${WINHOOD_PORT_VALUE}/api/health"
CAPS_URL="http://127.0.0.1:${WINHOOD_PORT_VALUE}/api/scanner-worker/capabilities"
echo "[WinHood Docker] Aguardando healthcheck da aplicação em ${HEALTH_URL}..."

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
  sleep 2
  ATTEMPT=$((ATTEMPT + 1))
done

if [[ "${HEALTHY}" != "true" ]]; then
  echo "[WinHood Docker] Erro [HEALTHCHECK_TIMEOUT]: ${HEALTH_URL} não respondeu dentro do tempo limite." >&2
  echo "Consulte os logs com: docker compose logs -f winhood winhood-scanner-worker" >&2
  exit 1
fi

WORKER_STATUS="não verificado"
SCANNER_SUMMARY=""
if CAPS_JSON="$(http_get "${CAPS_URL}" 2>/dev/null || true)"; then
  if echo "${CAPS_JSON}" | grep -q '"workerReachable":true'; then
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
if [[ "${WITH_SONAR}" == "true" ]]; then
  echo "  SonarQube Local:  http://localhost:9000"
fi
echo ""
echo "  Comandos úteis:"
echo "    Status:         docker compose ps"
echo "    Logs:           docker compose logs -f"
echo "    Reiniciar:      docker compose restart"
echo "    Encerrar:       ./scripts/docker-down.sh"
echo "    Bases offline:  ./scripts/docker-update-scanner-dbs.sh"
echo "========================================================================"
