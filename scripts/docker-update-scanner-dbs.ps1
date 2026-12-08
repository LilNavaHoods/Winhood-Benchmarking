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
    param(
        [string]$Message,
        [string]$Color = 'Cyan'
    )
    if (-not $Quiet) {
        Write-Host $Message -ForegroundColor $Color
    }
}

function Invoke-DockerNative {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [switch]$StreamOutput
    )
    $prevPreference = $ErrorActionPreference
    $stdoutLines = New-Object System.Collections.Generic.List[string]
    $stderrLines = New-Object System.Collections.Generic.List[string]
    $allLines = New-Object System.Collections.Generic.List[string]
    $exitCode = 1

    try {
        $ErrorActionPreference = 'Continue'
        & docker @Arguments 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                $line = $_.ToString()
                $stderrLines.Add($line)
                $allLines.Add($line)
                if ($StreamOutput -and -not $Quiet) {
                    Write-Host $line -ForegroundColor Yellow
                }
            } else {
                $line = [string]$_
                $stdoutLines.Add($line)
                $allLines.Add($line)
                if ($StreamOutput -and -not $Quiet) {
                    Write-Host $line
                }
            }
        }
        $exitCode = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
    } finally {
        $ErrorActionPreference = $prevPreference
    }

    return [PSCustomObject]@{
        ExitCode = $exitCode
        StdOut   = ($stdoutLines -join "`n")
        StdErr   = ($stderrLines -join "`n")
        Combined = ($allLines -join "`n")
    }
}

function New-TempLfScriptFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FileName,
        [Parameter(Mandatory = $true)]
        [string]$Content
    )
    $tempBase = [System.IO.Path]::GetTempPath()
    $tempDir = Join-Path $tempBase ("winhood-scanner-db-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    $scriptPath = Join-Path $tempDir $FileName
    $normalized = ($Content -replace "`r`n", "`n") -replace "`r", "`n"
    if (-not $normalized.EndsWith("`n")) {
        $normalized += "`n"
    }
    [System.IO.File]::WriteAllText($scriptPath, $normalized, [System.Text.UTF8Encoding]::new($false))
    return [PSCustomObject]@{
        Directory  = $tempDir
        ScriptPath = $scriptPath
    }
}

function Remove-TempScriptDir {
    param([string]$DirectoryPath)
    if ($DirectoryPath -and (Test-Path -LiteralPath $DirectoryPath)) {
        Remove-Item -LiteralPath $DirectoryPath -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error '[WinHood Scanner DB] Erro [DOCKER_CLI_MISSING]: comando "docker" nao encontrado no PATH.'
    exit 1
}

$dockerInfo = Invoke-DockerNative -Arguments @('info')
if ($dockerInfo.ExitCode -ne 0) {
    $detail = if ($dockerInfo.Combined) { " Detalhe: $($dockerInfo.Combined.Trim())" } else { '' }
    Write-Error "[WinHood Scanner DB] Erro [DOCKER_ENGINE_UNAVAILABLE]: Daemon Docker/Desktop nao esta em execucao.$detail"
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
        $cfgRes = Invoke-DockerNative -Arguments $cfgArgs
        if ($cfgRes.ExitCode -eq 0 -and $cfgRes.StdOut) {
            $cfg = $cfgRes.StdOut | ConvertFrom-Json
            if ($cfg.volumes -and $cfg.volumes.winhood_scanner_cache -and $cfg.volumes.winhood_scanner_cache.name) {
                return [string]$cfg.volumes.winhood_scanner_cache.name
            }
            if ($cfg.name) {
                return "$($cfg.name)_winhood_scanner_cache"
            }
        }
    } catch {
        # Fallback deterministico abaixo quando o compose config nao estiver disponivel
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
    $volInspect = Invoke-DockerNative -Arguments @('volume', 'inspect', $volumeName)
    if ($volInspect.ExitCode -ne 0) {
        Write-Info "[WinHood Scanner DB] Cache offline ausente: volume '$volumeName' ainda nao existe." 'Yellow'
        exit 1
    }

    $imgInspect = Invoke-DockerNative -Arguments @('image', 'inspect', 'winhood-scanner-worker:4.4.0')
    if ($imgInspect.ExitCode -ne 0) {
        Write-Info '[WinHood Scanner DB] Imagem winhood-scanner-worker:4.4.0 ainda nao construida.' 'Yellow'
        exit 1
    }

    $checkScript = @'
'use strict';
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
  if (!fs.existsSync(mPath)) {
    return { ok: false, reason: "MANIFEST_MISSING", tool };
  }
  let m;
  try {
    m = JSON.parse(fs.readFileSync(mPath, "utf8"));
  } catch {
    return { ok: false, reason: "MANIFEST_INVALID_JSON", tool };
  }
  if (!m || m.schemaVersion !== "1.0.0" || m.tool !== tool) {
    return { ok: false, reason: "MANIFEST_SCHEMA_MISMATCH", tool };
  }
  const exp = Date.parse(m.expiresAt || "");
  if (!Number.isFinite(exp) || Date.now() >= exp) {
    return { ok: false, reason: "CACHE_EXPIRED", tool };
  }
  if (!Array.isArray(m.artifacts) || m.artifacts.length === 0) {
    return { ok: false, reason: "ARTIFACTS_EMPTY", tool };
  }
  const baseDir = path.resolve(dir);
  for (const a of m.artifacts) {
    if (!a || typeof a.relativePath !== "string" || typeof a.sha256 !== "string" || !a.relativePath || !a.sha256 || a.relativePath.includes("..")) {
      return { ok: false, reason: "ARTIFACT_ENTRY_INVALID", tool };
    }
    const full = path.resolve(baseDir, a.relativePath);
    if (!full.startsWith(baseDir + path.sep) || !fs.existsSync(full)) {
      return { ok: false, reason: "ARTIFACT_MISSING", tool, file: a.relativePath };
    }
    const st = fs.lstatSync(full);
    if (!st.isFile() || (typeof a.sizeBytes === "number" && st.size !== a.sizeBytes)) {
      return { ok: false, reason: "ARTIFACT_SIZE_MISMATCH", tool, file: a.relativePath };
    }
    const sha = hashFileSha256Sync(full);
    if (sha !== String(a.sha256).toLowerCase()) {
      return { ok: false, reason: "ARTIFACT_SHA256_MISMATCH", tool, file: a.relativePath };
    }
  }
  return { ok: true, reason: "VALID", tool };
}

const baseRoot = process.env.WINHOOD_SCANNER_CACHE_ROOT || "/data/scanner-cache";
const grypeRes = verify(path.join(baseRoot, "grype"), "grype");
const osvRes = verify(path.join(baseRoot, "osv"), "osv-scanner");
if (grypeRes.ok && osvRes.ok) {
  process.stdout.write("WINHOOD_CACHE_CHECK=VALID\n");
  process.exit(0);
}
const reasons = [grypeRes, osvRes]
  .filter((r) => !r.ok)
  .map((r) => `${r.tool}:${r.reason}`)
  .join(",");
process.stdout.write(`WINHOOD_CACHE_CHECK=INVALID (${reasons})\n`);
process.exit(1);
'@

    $tempCheck = New-TempLfScriptFile -FileName 'winhood-check-offline-cache.cjs' -Content $checkScript
    try {
        $checkArgs = @(
            'run', '--rm',
            '--network', 'none',
            '--user', 'winhood',
            '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges:true',
            '-v', "${volumeName}:/data/scanner-cache:ro",
            '-v', "$($tempCheck.ScriptPath):/tmp/winhood-check-offline-cache.cjs:ro",
            'winhood-scanner-worker:4.4.0',
            'node', '/tmp/winhood-check-offline-cache.cjs'
        )
        $checkRes = Invoke-DockerNative -Arguments $checkArgs
        if ($checkRes.ExitCode -eq 0) {
            Write-Info '[WinHood Scanner DB] Bases offline (Grype + OSV-Scanner) integras e dentro da validade.' 'Green'
            exit 0
        }
        if ($checkRes.ExitCode -eq 1 -and $checkRes.StdOut -match 'WINHOOD_CACHE_CHECK=INVALID') {
            Write-Info "[WinHood Scanner DB] Bases offline ausentes, expiradas ou invalidas: $($checkRes.StdOut.Trim())" 'Yellow'
            exit 1
        }
        $diag = if ($checkRes.Combined) { $checkRes.Combined.Trim() } else { "codigo $($checkRes.ExitCode)" }
        Write-Warning "[WinHood Scanner DB] Falha ao executar verificacao de cache no container Docker (exit $($checkRes.ExitCode)): $diag"
        exit $checkRes.ExitCode
    } finally {
        Remove-TempScriptDir -DirectoryPath $tempCheck.Directory
    }
}

$volCheck = Invoke-DockerNative -Arguments @('volume', 'inspect', $volumeName)
if ($volCheck.ExitCode -ne 0) {
    Write-Info "[WinHood Scanner DB] Criando volume $volumeName..."
    $volCreate = Invoke-DockerNative -Arguments @('volume', 'create', $volumeName)
    if ($volCreate.ExitCode -ne 0) {
        Write-Error "[WinHood Scanner DB] Falha ao criar volume '$volumeName' (codigo $($volCreate.ExitCode)): $($volCreate.Combined.Trim())"
        exit 1
    }
}

$imgCheck = Invoke-DockerNative -Arguments @('image', 'inspect', 'winhood-scanner-worker:4.4.0')
if ($imgCheck.ExitCode -ne 0) {
    Write-Info '[WinHood Scanner DB] Construindo imagem winhood-scanner-worker:4.4.0...'
    Push-Location -LiteralPath $RootDir
    try {
        $buildArgs = @('compose')
        if (Test-Path -LiteralPath $EnvFile) {
            $buildArgs += @('--env-file', $EnvFile)
        }
        $buildArgs += @('build', 'winhood-scanner-worker')
        $buildRes = Invoke-DockerNative -Arguments $buildArgs -StreamOutput
        if ($buildRes.ExitCode -ne 0) {
            throw "Falha ao construir winhood-scanner-worker (codigo $($buildRes.ExitCode)). $($buildRes.StdErr.Trim())"
        }
    } finally {
        Pop-Location
    }
}

Write-Info "[WinHood Scanner DB] Atualizando bases offline do Grype e OSV-Scanner no volume $volumeName..."
Write-Info "[WinHood Scanner DB] Ecossistemas OSV: $osvEcosystems | Validade: $dbTtlDays dias"

$updateScript = @'
#!/usr/bin/env bash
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
  const hashFileSha256Sync = (filePath) => {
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
  };
  const artifacts = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && e.name !== "manifest.json") {
        const st = fs.statSync(full);
        artifacts.push({
          relativePath: path.relative(stage, full).replace(/\\/g, "/"),
          sizeBytes: st.size,
          sha256: hashFileSha256Sync(full),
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
  const hashFileSha256Sync = (filePath) => {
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
  };
  const artifacts = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && e.name.endsWith(".zip")) {
        const st = fs.statSync(full);
        artifacts.push({
          relativePath: path.relative(stage, full).replace(/\\/g, "/"),
          sizeBytes: st.size,
          sha256: hashFileSha256Sync(full),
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
'@

$tempUpdate = New-TempLfScriptFile -FileName 'winhood-scanner-db-update.sh' -Content $updateScript
try {
    $runArgs = @(
        'run', '--rm',
        '--user', 'winhood',
        '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges:true',
        '-e', 'GRYPE_DB_CACHE_DIR=/data/scanner-cache/grype',
        '-e', 'GRYPE_DB_AUTO_UPDATE=true',
        '-e', 'WINHOOD_OSV_DB_DIR=/data/scanner-cache/osv',
        '-e', 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/data/scanner-cache/osv',
        '-e', "OSV_ECOSYSTEMS=$osvEcosystems",
        '-e', "DB_TTL_DAYS=$dbTtlDays",
        '-e', "DOWNLOAD_TIMEOUT_SEC=$downloadTimeoutSec",
        '-v', "${volumeName}:/data/scanner-cache",
        '-v', "$($tempUpdate.ScriptPath):/tmp/winhood-scanner-db-update.sh:ro",
        'winhood-scanner-worker:4.4.0',
        'bash', '/tmp/winhood-scanner-db-update.sh'
    )
    $updateRes = Invoke-DockerNative -Arguments $runArgs -StreamOutput
    if ($updateRes.ExitCode -ne 0) {
        $detail = if ($updateRes.StdErr) { " Detalhe: $($updateRes.StdErr.Trim())" } else { '' }
        Write-Error "[WinHood Scanner DB] Falha ao atualizar bases offline (codigo $($updateRes.ExitCode)).$detail"
        exit $updateRes.ExitCode
    }
} finally {
    Remove-TempScriptDir -DirectoryPath $tempUpdate.Directory
}

Write-Info "[WinHood Scanner DB] Bases offline do Grype e OSV-Scanner atualizadas, testadas offline, validadas (SHA-256) e instaladas atomicamente em $volumeName." 'Green'
exit 0
