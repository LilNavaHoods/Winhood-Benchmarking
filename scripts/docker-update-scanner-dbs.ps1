#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
$EnvFile = Join-Path $RootDir '.env.docker'

function Write-Info {
    param([string]$Message, [string]$Color = 'Cyan')
    if (-not $Quiet) {
        Write-Host $Message -ForegroundColor $Color
    }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error '[WinHood Scanner DB] Docker nao encontrado no PATH.'
    exit 1
}

& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error '[WinHood Scanner DB] Daemon Docker/Desktop nao esta em execucao.'
    exit 1
}

function Read-EnvValue {
    param([string]$Key)
    if (-not (Test-Path -LiteralPath $EnvFile)) { return '' }
    foreach ($line in Get-Content -LiteralPath $EnvFile) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
        $idx = $trimmed.IndexOf('=')
        if ($idx -gt 0 -and $trimmed.Substring(0, $idx).Trim() -eq $Key) {
            return $trimmed.Substring($idx + 1).Trim()
        }
    }
    return ''
}

function Resolve-ComposeVolumeName {
    if ($env:WINHOOD_SCANNER_CACHE_VOLUME) {
        return $env:WINHOOD_SCANNER_CACHE_VOLUME
    }
    Push-Location -LiteralPath $RootDir
    try {
        $cfgArgs = @('compose')
        if (Test-Path -LiteralPath $EnvFile) {
            $cfgArgs += @('--env-file', $EnvFile)
        }
        $cfgArgs += @('config', '--format', 'json')
        $rawJson = & docker @cfgArgs 2>$null
        if ($LASTEXITCODE -eq 0 -and $rawJson) {
            $cfg = ($rawJson -join "`n") | ConvertFrom-Json
            if ($cfg.volumes -and $cfg.volumes.winhood_scanner_cache -and $cfg.volumes.winhood_scanner_cache.name) {
                return [string]$cfg.volumes.winhood_scanner_cache.name
            }
            if ($cfg.name) {
                return "$($cfg.name)_winhood_scanner_cache"
            }
        }
    } catch {
        # fallback below
    } finally {
        Pop-Location
    }
    $projectName = ((Split-Path -Leaf $RootDir).ToLower() -replace '[^a-z0-9_-]', '')
    if (-not $projectName) { $projectName = 'winhood' }
    return "${projectName}_winhood_scanner_cache"
}

$volumeName = Resolve-ComposeVolumeName
$envEcosystems = Read-EnvValue -Key 'WINHOOD_OSV_ECOSYSTEMS'
$envTtlDays = Read-EnvValue -Key 'WINHOOD_SCANNER_DB_MAX_AGE_DAYS'
$osvEcosystems = if ($env:WINHOOD_OSV_ECOSYSTEMS) { $env:WINHOOD_OSV_ECOSYSTEMS } elseif ($envEcosystems) { $envEcosystems } else { 'npm PyPI Go Maven NuGet crates.io' }
$dbTtlDays = if ($env:WINHOOD_SCANNER_DB_MAX_AGE_DAYS) { $env:WINHOOD_SCANNER_DB_MAX_AGE_DAYS } elseif ($envTtlDays) { $envTtlDays } else { '30' }
$downloadTimeoutSec = if ($env:WINHOOD_DB_DOWNLOAD_TIMEOUT_SEC) { $env:WINHOOD_DB_DOWNLOAD_TIMEOUT_SEC } else { '180' }

$ttlInt = 0
if (-not [int]::TryParse($dbTtlDays, [ref]$ttlInt) -or $ttlInt -lt 1 -or $ttlInt -gt 365) {
    Write-Error "[WinHood Scanner DB] WINHOOD_SCANNER_DB_MAX_AGE_DAYS invalido ('$dbTtlDays'). Utilize 1..365."
    exit 1
}

if ($CheckOnly) {
    & docker volume inspect $volumeName *> $null
    if ($LASTEXITCODE -ne 0) { exit 1 }
    & docker image inspect winhood-scanner-worker:4.4.0 *> $null
    if ($LASTEXITCODE -ne 0) { exit 1 }

    $checkScript = @'
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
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
    const sha = crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex");
    if (sha !== String(a.sha256).toLowerCase()) return false;
  }
  return true;
}
const ok = verify("/data/scanner-cache/grype", "grype") && verify("/data/scanner-cache/osv", "osv-scanner");
process.exit(ok ? 0 : 1);
'@ -replace "`r`n", "`n"

    & docker run --rm `
        --network none `
        --user winhood `
        --cap-drop ALL `
        --security-opt no-new-privileges:true `
        -v "${volumeName}:/data/scanner-cache:ro" `
        winhood-scanner-worker:4.4.0 `
        node -e $checkScript *> $null
    exit $LASTEXITCODE
}

& docker volume inspect $volumeName *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Info "[WinHood Scanner DB] Criando volume $volumeName..."
    & docker volume create $volumeName | Out-Null
}

& docker image inspect winhood-scanner-worker:4.4.0 *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Info '[WinHood Scanner DB] Construindo imagem winhood-scanner-worker:4.4.0...'
    Push-Location -LiteralPath $RootDir
    try {
        & docker compose build winhood-scanner-worker
        if ($LASTEXITCODE -ne 0) { throw "Falha ao construir winhood-scanner-worker (codigo $LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

Write-Info "[WinHood Scanner DB] Atualizando bases offline do Grype e OSV-Scanner no volume $volumeName..."
Write-Info "[WinHood Scanner DB] Ecossistemas OSV: $osvEcosystems | Validade: $dbTtlDays dias"

$updateCmd = @'
set -euo pipefail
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

cat > "${VERIFY_TMP}/package-lock.json" <<'LOCKJSON'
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

echo "[1/2] Baixando e validando base offline do Grype..."
rm -rf "${GRYPE_STAGE}"
mkdir -p "${GRYPE_STAGE}" /data/scanner-cache/grype
GRYPE_DB_CACHE_DIR="${GRYPE_STAGE}" /usr/local/bin/grype db update
GRYPE_DB_CACHE_DIR="${GRYPE_STAGE}" /usr/local/bin/grype db status >/dev/null
GRYPE_VERIFY_OUT="$(GRYPE_DB_CACHE_DIR="${GRYPE_STAGE}" GRYPE_DB_AUTO_UPDATE=false /usr/local/bin/grype "dir:${VERIFY_TMP}" -o json)"
node -e '
  const parsed = JSON.parse(process.argv[1]);
  if (!parsed || !Array.isArray(parsed.matches) || parsed.matches.length < 1) {
    console.error("Autoteste offline do Grype falhou: nenhuma vulnerabilidade detectada para lodash@4.17.15");
    process.exit(1);
  }
' "${GRYPE_VERIFY_OUT}"

node -e '
  const fs = require("node:fs");
  const path = require("node:path");
  const crypto = require("node:crypto");
  const stage = process.argv[1];
  const ttlDays = Number(process.argv[2]) || 30;
  const artifacts = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && e.name !== "manifest.json") {
        const buf = fs.readFileSync(full);
        artifacts.push({
          relativePath: path.relative(stage, full).replace(/\\/g, "/"),
          sizeBytes: buf.length,
          sha256: crypto.createHash("sha256").update(buf).digest("hex"),
        });
      }
    }
  };
  walk(stage);
  if (artifacts.length === 0) process.exit(1);
  const now = new Date();
  const manifest = {
    schemaVersion: "1.0.0",
    tool: "grype",
    updatedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + ttlDays * 86400 * 1000).toISOString(),
    artifacts,
  };
  fs.writeFileSync(path.join(stage, "manifest.json"), JSON.stringify(manifest, null, 2));
' "${GRYPE_STAGE}" "${DB_TTL_DAYS}"
chmod -R a+rX "${GRYPE_STAGE}"
rm -rf /data/scanner-cache/grype.prev
if [ -d /data/scanner-cache/grype ]; then mv /data/scanner-cache/grype /data/scanner-cache/grype.prev; fi
mv "${GRYPE_STAGE}" /data/scanner-cache/grype
rm -rf /data/scanner-cache/grype.prev

echo "[2/2] Baixando e validando bases offline do OSV-Scanner (layout osv-scalibr)..."
rm -rf "${OSV_STAGE}"
mkdir -p "${OSV_STAGE}/osv-scalibr" /data/scanner-cache/osv
for eco in ${OSV_ECOSYSTEMS}; do
  ECO_DIR="${OSV_STAGE}/osv-scalibr/${eco}"
  mkdir -p "${ECO_DIR}"
  ZIP_PATH="${ECO_DIR}/all.zip"
  curl --proto "=https" --tlsv1.2 -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time "${DOWNLOAD_TIMEOUT_SEC}" "https://osv-vulnerabilities.storage.googleapis.com/${eco}/all.zip" -o "${ZIP_PATH}"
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
  node -e '
    const parsed = JSON.parse(process.argv[1]);
    const vulns = (parsed?.results || []).flatMap((r) => (r?.packages || []).flatMap((p) => p?.vulnerabilities || []));
    if (vulns.length < 1) {
      console.error("Autoteste offline do OSV-Scanner falhou: nenhuma vulnerabilidade detectada para lodash@4.17.15");
      process.exit(1);
    }
  ' "${OSV_VERIFY_OUT}"
fi

node -e '
  const fs = require("node:fs");
  const path = require("node:path");
  const crypto = require("node:crypto");
  const stage = process.argv[1];
  const ttlDays = Number(process.argv[2]) || 30;
  const artifacts = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && e.name.endsWith(".zip")) {
        const buf = fs.readFileSync(full);
        artifacts.push({
          relativePath: path.relative(stage, full).replace(/\\/g, "/"),
          sizeBytes: buf.length,
          sha256: crypto.createHash("sha256").update(buf).digest("hex"),
        });
      }
    }
  };
  walk(stage);
  if (artifacts.length === 0) process.exit(1);
  const now = new Date();
  const ecosystems = artifacts.map((a) => {
    const parts = a.relativePath.split("/");
    return parts[0] === "osv-scalibr" && parts[1] ? parts[1] : parts[0];
  });
  const manifest = {
    schemaVersion: "1.0.0",
    tool: "osv-scanner",
    updatedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + ttlDays * 86400 * 1000).toISOString(),
    ecosystems,
    artifacts,
  };
  fs.writeFileSync(path.join(stage, "manifest.json"), JSON.stringify(manifest, null, 2));
' "${OSV_STAGE}" "${DB_TTL_DAYS}"
chmod -R a+rX "${OSV_STAGE}"
rm -rf /data/scanner-cache/osv.prev
if [ -d /data/scanner-cache/osv ]; then mv /data/scanner-cache/osv /data/scanner-cache/osv.prev; fi
mv "${OSV_STAGE}" /data/scanner-cache/osv
rm -rf /data/scanner-cache/osv.prev
'@ -replace "`r`n", "`n"

& docker run --rm `
    --user winhood `
    --cap-drop ALL `
    --security-opt no-new-privileges:true `
    -e GRYPE_DB_CACHE_DIR=/data/scanner-cache/grype `
    -e GRYPE_DB_AUTO_UPDATE=true `
    -e WINHOOD_OSV_DB_DIR=/data/scanner-cache/osv `
    -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/data/scanner-cache/osv `
    -e "OSV_ECOSYSTEMS=$osvEcosystems" `
    -e "DB_TTL_DAYS=$dbTtlDays" `
    -e "DOWNLOAD_TIMEOUT_SEC=$downloadTimeoutSec" `
    -v "${volumeName}:/data/scanner-cache" `
    winhood-scanner-worker:4.4.0 `
    bash -c $updateCmd

if ($LASTEXITCODE -ne 0) {
    Write-Error "[WinHood Scanner DB] Falha ao atualizar bases offline (codigo $LASTEXITCODE)."
    exit 1
}

Write-Info "[WinHood Scanner DB] Bases offline do Grype e OSV-Scanner atualizadas, testadas offline, validadas (SHA-256) e instaladas atomicamente em $volumeName." 'Green'
