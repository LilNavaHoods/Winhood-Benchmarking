#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# WinHood Docker — Atualização Controlada das Bases Offline (Grype + OSV-Scanner)
# Executa container efêmero separado do worker (com acesso externo restrito à
# atualização), valida integridade (ZIP + SHA-256 + autoteste offline real),
# registra manifest.json estrito com versão/data/expiração/tamanhos/hashes e
# aplica swap atômico com rollback automático no volume winhood_scanner_cache.
# Durante as análises, o winhood-scanner-worker monta este volume como read-only (:ro).
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env.docker"

CHECK_ONLY=false
QUIET=false

for arg in "$@"; do
  case "${arg}" in
    --check-only)
      CHECK_ONLY=true
      ;;
    --quiet)
      QUIET=true
      ;;
    -h|--help)
      cat <<'USAGE'
Uso: ./scripts/docker-update-scanner-dbs.sh [--check-only] [--quiet]

Opções:
  --check-only  Verifica se os manifestos offline do Grype e OSV-Scanner já
                existem no volume e estão íntegros e dentro da validade (sem rede).
  --quiet       Reduz a verbosidade de saída.
USAGE
      exit 0
      ;;
    *)
      echo "[WinHood Scanner DB] Argumento desconhecido: ${arg}" >&2
      exit 2
      ;;
  esac
done

log_info() {
  if [[ "${QUIET}" != "true" ]]; then
    echo "$@"
  fi
}

if ! command -v docker >/dev/null 2>&1; then
  echo "[WinHood Scanner DB] Erro: comando 'docker' não encontrado no PATH." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "[WinHood Scanner DB] Erro: Docker Engine/Desktop não está em execução." >&2
  exit 1
fi

read_env_value() {
  local key="$1"
  if [[ ! -f "${ENV_FILE}" ]]; then
    return 0
  fi
  grep -E "^${key}=" "${ENV_FILE}" 2>/dev/null | tail -n 1 | cut -d'=' -f2- | tr -d '\r' || true
}

resolve_compose_volume_name() {
  if [[ -n "${WINHOOD_SCANNER_CACHE_VOLUME:-}" ]]; then
    printf '%s' "${WINHOOD_SCANNER_CACHE_VOLUME}"
    return 0
  fi

  local resolved=""
  local compose_args=(compose)
  if [[ -f "${ENV_FILE}" ]]; then
    compose_args+=(--env-file "${ENV_FILE}")
  fi

  if resolved="$(cd "${ROOT_DIR}" && docker "${compose_args[@]}" config --format json 2>/dev/null | node -e "
    let data = '';
    process.stdin.on('data', (c) => data += c);
    process.stdin.on('end', () => {
      try {
        const cfg = JSON.parse(data);
        const name = cfg?.volumes?.winhood_scanner_cache?.name || (cfg?.name ? cfg.name + '_winhood_scanner_cache' : '');
        if (name) process.stdout.write(name);
      } catch {}
    });
  " 2>/dev/null || true)"; then
    if [[ -n "${resolved}" ]]; then
      printf '%s' "${resolved}"
      return 0
    fi
  fi

  local fallback_project
  fallback_project="$(basename "${ROOT_DIR}" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_-]//g')"
  fallback_project="${fallback_project:-winhood}"
  printf '%s_winhood_scanner_cache' "${fallback_project}"
}

VOLUME_NAME="$(resolve_compose_volume_name)"
ENV_ECOSYSTEMS="$(read_env_value 'WINHOOD_OSV_ECOSYSTEMS')"
ENV_TTL_DAYS="$(read_env_value 'WINHOOD_SCANNER_DB_MAX_AGE_DAYS')"
OSV_ECOSYSTEMS="${WINHOOD_OSV_ECOSYSTEMS:-${ENV_ECOSYSTEMS:-npm PyPI Go Maven NuGet crates.io}}"
DB_TTL_DAYS="${WINHOOD_SCANNER_DB_MAX_AGE_DAYS:-${ENV_TTL_DAYS:-30}}"
DOWNLOAD_TIMEOUT_SEC="${WINHOOD_DB_DOWNLOAD_TIMEOUT_SEC:-180}"

if ! [[ "${DB_TTL_DAYS}" =~ ^[0-9]+$ ]] || (( DB_TTL_DAYS < 1 || DB_TTL_DAYS > 365 )); then
  echo "[WinHood Scanner DB] Erro: WINHOOD_SCANNER_DB_MAX_AGE_DAYS inválido ('${DB_TTL_DAYS}'). Use 1..365." >&2
  exit 1
fi

if [[ "${CHECK_ONLY}" == "true" ]]; then
  if ! docker volume inspect "${VOLUME_NAME}" >/dev/null 2>&1; then
    exit 1
  fi
  if ! docker image inspect winhood-scanner-worker:4.4.0 >/dev/null 2>&1; then
    exit 1
  fi
  docker run --rm \
    --network none \
    --user winhood \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    -v "${VOLUME_NAME}:/data/scanner-cache:ro" \
    winhood-scanner-worker:4.4.0 \
    node -e '
      const fs = require("node:fs");
      const path = require("node:path");
      const crypto = require("node:crypto");
      function hashFileSha256Sync(filePath) {
        const hash = crypto.createHash("sha256");
        const chunk = Buffer.allocUnsafe(4 * 1024 * 1024);
        const fd = fs.openSync(filePath, "r");
        try {
          let bytesRead = 0;
          while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
            hash.update(chunk.subarray(0, bytesRead));
          }
        } finally {
          fs.closeSync(fd);
        }
        return hash.digest("hex");
      }
      function verify(dir, tool) {
        const mPath = path.join(dir, "manifest.json");
        if (!fs.existsSync(mPath)) return false;
        const m = JSON.parse(fs.readFileSync(mPath, "utf8"));
        if (m.schemaVersion !== "1.0.0" || m.tool !== tool) return false;
        const exp = Date.parse(m.expiresAt || "");
        if (!Number.isFinite(exp) || Date.now() >= exp) return false;
        if (!Array.isArray(m.artifacts) || m.artifacts.length === 0) return false;
        for (const a of m.artifacts) {
          if (!a || !a.relativePath || !a.sha256 || a.relativePath.includes("..")) return false;
          const full = path.resolve(dir, a.relativePath);
          if (!full.startsWith(path.resolve(dir) + path.sep) || !fs.existsSync(full)) return false;
          const st = fs.lstatSync(full);
          if (!st.isFile() || (typeof a.sizeBytes === "number" && st.size !== a.sizeBytes)) return false;
          const sha = hashFileSha256Sync(full);
          if (sha !== String(a.sha256).toLowerCase()) return false;
        }
        return true;
      }
      const ok = verify("/data/scanner-cache/grype", "grype") && verify("/data/scanner-cache/osv", "osv-scanner");
      process.exit(ok ? 0 : 1);
    ' >/dev/null 2>&1
  exit $?
fi

if ! docker volume inspect "${VOLUME_NAME}" >/dev/null 2>&1; then
  log_info "[WinHood Scanner DB] Criando volume ${VOLUME_NAME}..."
  docker volume create "${VOLUME_NAME}" >/dev/null
fi

if ! docker image inspect winhood-scanner-worker:4.4.0 >/dev/null 2>&1; then
  log_info "[WinHood Scanner DB] Construindo imagem winhood-scanner-worker:4.4.0..."
  (cd "${ROOT_DIR}" && docker compose build winhood-scanner-worker)
fi

log_info "[WinHood Scanner DB] Atualizando bases offline do Grype e OSV-Scanner no volume ${VOLUME_NAME}..."
log_info "[WinHood Scanner DB] Ecossistemas OSV: ${OSV_ECOSYSTEMS} | Validade: ${DB_TTL_DAYS} dias"

docker run --rm \
  --user winhood \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -e GRYPE_DB_CACHE_DIR=/data/scanner-cache/grype \
  -e GRYPE_DB_AUTO_UPDATE=true \
  -e WINHOOD_OSV_DB_DIR=/data/scanner-cache/osv \
  -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/data/scanner-cache/osv \
  -e OSV_ECOSYSTEMS="${OSV_ECOSYSTEMS}" \
  -e DB_TTL_DAYS="${DB_TTL_DAYS}" \
  -e DOWNLOAD_TIMEOUT_SEC="${DOWNLOAD_TIMEOUT_SEC}" \
  -v "${VOLUME_NAME}:/data/scanner-cache" \
  winhood-scanner-worker:4.4.0 \
  bash -euo pipefail -c '
    GRYPE_STAGE="/data/scanner-cache/.grype-stage-$$"
    OSV_STAGE="/data/scanner-cache/.osv-stage-$$"
    VERIFY_TMP="$(mktemp -d)"

    cleanup_on_exit() {
      local code=$?
      rm -rf "${VERIFY_TMP}" "${GRYPE_STAGE}" "${OSV_STAGE}"
      if [[ $code -ne 0 ]]; then
        if [[ ! -d /data/scanner-cache/grype && -d /data/scanner-cache/grype.prev ]]; then
          mv /data/scanner-cache/grype.prev /data/scanner-cache/grype || true
        fi
        if [[ ! -d /data/scanner-cache/osv && -d /data/scanner-cache/osv.prev ]]; then
          mv /data/scanner-cache/osv.prev /data/scanner-cache/osv || true
        fi
      fi
      exit $code
    }
    trap cleanup_on_exit EXIT

    cat > "${VERIFY_TMP}/package-lock.json" <<'"'"'LOCKJSON'"'"'
{
  "name": "winhood-db-verify",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": { "name": "winhood-db-verify", "version": "1.0.0", "dependencies": { "lodash": "4.17.15" } },
    "node_modules/lodash": { "version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz" }
  }
}
LOCKJSON

    # 1. Atualizar Grype DB em staging, validar offline real e instalar atomicamente
    echo "[1/2] Baixando e validando base offline do Grype..."
    rm -rf "${GRYPE_STAGE}"
    mkdir -p "${GRYPE_STAGE}" /data/scanner-cache/grype
    GRYPE_DB_CACHE_DIR="${GRYPE_STAGE}" /usr/local/bin/grype db update
    GRYPE_DB_CACHE_DIR="${GRYPE_STAGE}" /usr/local/bin/grype db status >/dev/null
    GRYPE_VERIFY_OUT="$(GRYPE_DB_CACHE_DIR="${GRYPE_STAGE}" GRYPE_DB_AUTO_UPDATE=false /usr/local/bin/grype "dir:${VERIFY_TMP}" -o json)"
    node -e "
      const parsed = JSON.parse(process.argv[1]);
      if (!parsed || !Array.isArray(parsed.matches) || parsed.matches.length < 1) {
        console.error(\"Autoteste offline do Grype falhou: nenhuma vulnerabilidade detectada para lodash@4.17.15\");
        process.exit(1);
      }
    " "${GRYPE_VERIFY_OUT}"

    node -e "
      const fs = require(\"node:fs\");
      const path = require(\"node:path\");
      const crypto = require(\"node:crypto\");
      const stage = process.argv[1];
      const ttlDays = Number(process.argv[2]) || 30;
      const hashFileSha256Sync = (filePath) => {
        const hash = crypto.createHash(\"sha256\");
        const chunk = Buffer.allocUnsafe(4 * 1024 * 1024);
        const fd = fs.openSync(filePath, \"r\");
        try {
          let bytesRead = 0;
          while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
            hash.update(chunk.subarray(0, bytesRead));
          }
        } finally {
          fs.closeSync(fd);
        }
        return hash.digest(\"hex\");
      };
      const artifacts = [];
      const walk = (dir) => {
        for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, e.name);
          if (e.isDirectory()) walk(full);
          else if (e.isFile() && e.name !== \"manifest.json\") {
            const st = fs.statSync(full);
            artifacts.push({
              relativePath: path.relative(stage, full).replace(/\\\\/g, \"/\"),
              sizeBytes: st.size,
              sha256: hashFileSha256Sync(full),
            });
          }
        }
      };
      walk(stage);
      if (artifacts.length === 0) process.exit(1);
      const now = new Date();
      const expiresAt = new Date(now.getTime() + ttlDays * 86400 * 1000).toISOString();
      const manifest = {
        schemaVersion: \"1.0.0\",
        tool: \"grype\",
        updatedAt: now.toISOString(),
        expiresAt,
        artifacts,
      };
      fs.writeFileSync(path.join(stage, \"manifest.json\"), JSON.stringify(manifest, null, 2));
    " "${GRYPE_STAGE}" "${DB_TTL_DAYS}"
    chmod -R a+rX "${GRYPE_STAGE}"
    rm -rf /data/scanner-cache/grype.prev
    if [ -d /data/scanner-cache/grype ]; then mv /data/scanner-cache/grype /data/scanner-cache/grype.prev; fi
    mv "${GRYPE_STAGE}" /data/scanner-cache/grype
    rm -rf /data/scanner-cache/grype.prev

    # 2. Atualizar OSV-Scanner v2 offline ZIPs em osv-scalibr/<eco>/all.zip com validação ZIP + SHA-256 + autoteste offline real
    echo "[2/2] Baixando e validando bases offline do OSV-Scanner (layout osv-scalibr)..."
    rm -rf "${OSV_STAGE}"
    mkdir -p "${OSV_STAGE}/osv-scalibr" /data/scanner-cache/osv
    for eco in ${OSV_ECOSYSTEMS}; do
      ECO_DIR="${OSV_STAGE}/osv-scalibr/${eco}"
      mkdir -p "${ECO_DIR}"
      ZIP_PATH="${ECO_DIR}/all.zip"
      curl --proto "=https" --tlsv1.2 -fsSL --retry 3 --retry-delay 2 \
        --connect-timeout 20 --max-time "${DOWNLOAD_TIMEOUT_SEC}" \
        "https://osv-vulnerabilities.storage.googleapis.com/${eco}/all.zip" \
        -o "${ZIP_PATH}"
      python3 -m zipfile -t "${ZIP_PATH}"
    done

    if [[ -f "${OSV_STAGE}/osv-scalibr/npm/all.zip" ]]; then
      set +e
      OSV_VERIFY_OUT="$(OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="${OSV_STAGE}" /usr/local/bin/osv-scanner scan source --format=json --offline --download-offline-databases=false -r "${VERIFY_TMP}")"
      OSV_EXIT=$?
      set -e
      if [[ "${OSV_EXIT}" -ne 1 ]]; then
        echo "Autoteste offline do OSV-Scanner falhou: exitCode esperado=1, obtido=${OSV_EXIT}" >&2
        exit 1
      fi
      node -e "
        const parsed = JSON.parse(process.argv[1]);
        const vulns = (parsed?.results || []).flatMap((r) => (r?.packages || []).flatMap((p) => p?.vulnerabilities || []));
        if (vulns.length < 1) {
          console.error(\"Autoteste offline do OSV-Scanner falhou: nenhuma vulnerabilidade detectada para lodash@4.17.15\");
          process.exit(1);
        }
      " "${OSV_VERIFY_OUT}"
    fi

    node -e "
      const fs = require(\"node:fs\");
      const path = require(\"node:path\");
      const crypto = require(\"node:crypto\");
      const stage = process.argv[1];
      const ttlDays = Number(process.argv[2]) || 30;
      const hashFileSha256Sync = (filePath) => {
        const hash = crypto.createHash(\"sha256\");
        const chunk = Buffer.allocUnsafe(4 * 1024 * 1024);
        const fd = fs.openSync(filePath, \"r\");
        try {
          let bytesRead = 0;
          while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
            hash.update(chunk.subarray(0, bytesRead));
          }
        } finally {
          fs.closeSync(fd);
        }
        return hash.digest(\"hex\");
      };
      const artifacts = [];
      const walk = (dir) => {
        for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, e.name);
          if (e.isDirectory()) walk(full);
          else if (e.isFile() && e.name.endsWith(\".zip\")) {
            const st = fs.statSync(full);
            artifacts.push({
              relativePath: path.relative(stage, full).replace(/\\\\/g, \"/\"),
              sizeBytes: st.size,
              sha256: hashFileSha256Sync(full),
            });
          }
        }
      };
      walk(stage);
      if (artifacts.length === 0) process.exit(1);
      const now = new Date();
      const expiresAt = new Date(now.getTime() + ttlDays * 86400 * 1000).toISOString();
      const ecosystems = artifacts.map((a) => {
        const parts = a.relativePath.split(\"/\");
        return parts[0] === \"osv-scalibr\" && parts[1] ? parts[1] : parts[0];
      });
      const manifest = {
        schemaVersion: \"1.0.0\",
        tool: \"osv-scanner\",
        updatedAt: now.toISOString(),
        expiresAt,
        ecosystems,
        artifacts,
      };
      fs.writeFileSync(path.join(stage, \"manifest.json\"), JSON.stringify(manifest, null, 2));
    " "${OSV_STAGE}" "${DB_TTL_DAYS}"
    chmod -R a+rX "${OSV_STAGE}"
    rm -rf /data/scanner-cache/osv.prev
    if [ -d /data/scanner-cache/osv ]; then mv /data/scanner-cache/osv /data/scanner-cache/osv.prev; fi
    mv "${OSV_STAGE}" /data/scanner-cache/osv
    rm -rf /data/scanner-cache/osv.prev
  '

log_info "[WinHood Scanner DB] Bases offline do Grype e OSV-Scanner atualizadas, testadas offline, validadas (SHA-256) e instaladas atomicamente em ${VOLUME_NAME}."
