#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$WithSonar,
    [switch]$NoBuild,
    [switch]$SkipDbUpdate,
    [switch]$RotateKeystoreSecret
)

$ErrorActionPreference = 'Stop'


$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
$VaultScript = Join-Path $ScriptDir 'docker-secret-vault.ps1'

if (-not (Test-Path -LiteralPath $VaultScript)) {
    Write-Error "[WinHood Docker] Erro [VAULT_SCRIPT_MISSING]: scripts/docker-secret-vault.ps1 nao encontrado."
    exit 1
}

. $VaultScript

# Define o caminho depois do carregamento do script auxiliar,
# evitando que seu parametro EnvFile sobrescreva esta variavel.
$EnvFile = Join-Path $RootDir '.env.docker'

function New-CryptographicHexSecret {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Set-EnvKeyInFile {
    param(
        [string]$Path,
        [string]$Key,
        [string]$Value
    )
    $lines = if (Test-Path -LiteralPath $Path) { @(Get-Content -LiteralPath $Path) } else { @() }
    $replaced = $false
    $updated = New-Object System.Collections.Generic.List[string]
    foreach ($line in $lines) {
        if (-not $replaced -and $line -match "^$([regex]::Escape($Key))=") {
            $updated.Add("$Key=$Value")
            $replaced = $true
        } else {
            $updated.Add($line)
        }
    }
    if (-not $replaced) {
        $updated.Add("$Key=$Value")
    }
    $content = ($updated -join "`n") + "`n"
    $tmpPath = "$Path.tmp-$PID-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    [System.IO.File]::WriteAllText($tmpPath, $content, [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmpPath -Destination $Path -Force
    Set-WinHoodRestrictiveAcl -TargetPath $Path
}

function Read-EnvMapFromFile {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $map }
    foreach ($line in Get-Content -LiteralPath $Path) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
        $idx = $trimmed.IndexOf('=')
        if ($idx -gt 0) {
            $k = $trimmed.Substring(0, $idx).Trim()
            $v = $trimmed.Substring($idx + 1).Trim()
            $map[$k] = $v
        }
    }
    return $map
}

function Invoke-DockerNative {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [switch]$StreamOutput,
        [string]$StandardInput = $null
    )
    $prevPreference = $ErrorActionPreference
    $stdoutLines = New-Object System.Collections.Generic.List[string]
    $stderrLines = New-Object System.Collections.Generic.List[string]
    $allLines = New-Object System.Collections.Generic.List[string]
    $exitCode = 1

    try {
        $ErrorActionPreference = 'Continue'
        if ($null -ne $StandardInput) {
            $StandardInput | & docker @Arguments 2>&1 | ForEach-Object {
                if ($_ -is [System.Management.Automation.ErrorRecord]) {
                    $line = $_.ToString()
                    $stderrLines.Add($line)
                    $allLines.Add($line)
                    if ($StreamOutput) { Write-Host $line }
                } else {
                    $line = [string]$_
                    $stdoutLines.Add($line)
                    $allLines.Add($line)
                    if ($StreamOutput) { Write-Host $line }
                }
            }
        } else {
            & docker @Arguments 2>&1 | ForEach-Object {
                if ($_ -is [System.Management.Automation.ErrorRecord]) {
                    $line = $_.ToString()
                    $stderrLines.Add($line)
                    $allLines.Add($line)
                    if ($StreamOutput) { Write-Host $line }
                } else {
                    $line = [string]$_
                    $stdoutLines.Add($line)
                    $allLines.Add($line)
                    if ($StreamOutput) { Write-Host $line }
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

function Find-WinHoodDataVolumeName {
    $byLabel = Invoke-DockerNative -Arguments @('volume', 'ls', '--filter', 'label=com.docker.compose.volume=winhood_data', '--format', '{{.Name}}')
    if ($byLabel.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($byLabel.StdOut)) {
        $first = ($byLabel.StdOut -split "`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1)
        if ($first) { return $first.Trim() }
    }
    $byName = Invoke-DockerNative -Arguments @('volume', 'ls', '--filter', 'name=winhood_data', '--format', '{{.Name}}')
    if ($byName.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($byName.StdOut)) {
        $exact = ($byName.StdOut -split "`n" | Where-Object { $_.Trim() -match '(^|_)winhood_data$' } | Select-Object -First 1)
        if ($exact) { return $exact.Trim() }
    }
    return $null
}

function Test-WinHoodVolumeHasPersistedCryptoState {
    param([string]$VolumeName)
    if ([string]::IsNullOrWhiteSpace($VolumeName)) { return $false }

    # Seleciona uma imagem local ja disponivel para inspecionar o volume em modo somente leitura (:ro)
    $probeImage = $null
    $candidates = @('winhood-benchmarking:4.4.0', 'node:22.21.1-bookworm-slim', 'alpine:latest', 'busybox:latest')
    foreach ($img in $candidates) {
        $imgCheck = Invoke-DockerNative -Arguments @('image', 'inspect', $img, '--format', '{{.Id}}')
        if ($imgCheck.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($imgCheck.StdOut)) {
            $probeImage = $img
            break
        }
    }
    if (-not $probeImage) {
        $anyImg = Invoke-DockerNative -Arguments @('images', '--format', '{{.Repository}}:{{.Tag}}')
        if ($anyImg.ExitCode -eq 0) {
            $probeImage = ($anyImg.StdOut -split "`n" | Where-Object { $_ -and $_ -notmatch '<none>' } | Select-Object -First 1)
        }
    }
    if (-not $probeImage) {
        # Fail-closed: volume ja existe mas nao foi possivel inspecionar com seguranca
        return $true
    }

    $probeRes = Invoke-DockerNative -Arguments @(
        'run', '--rm',
        '-v', "${VolumeName}:/data/winhood:ro",
        '--entrypoint', 'sh',
        $probeImage,
        '-c', 'if [ -f /data/winhood/keys/keystore.json ] || [ -f /data/winhood/keys/trust-store.json ]; then echo PERSISTED; else echo EMPTY; fi'
    )
    if ($probeRes.ExitCode -eq 0) {
        return ($probeRes.StdOut -match 'PERSISTED')
    }
    # Fail-closed: nunca assumir instalacao limpa se a inspecao de um volume existente falhar
    return $true
}

function Find-FatalStartupErrorInLogs {
    param([string]$LogsText)
    if ([string]::IsNullOrWhiteSpace($LogsText)) { return $null }
    $knownCodes = @(
        @{ Code = 'TRUST_STORE_SECRET_MISMATCH'; Detail = 'O WINHOOD_KEYSTORE_MASTER_SECRET atual diverge da chave que assinou /data/winhood/keys/trust-store.json.' },
        @{ Code = 'TRUST_STORE_INTEGRITY_VIOLATION'; Detail = 'A assinatura HMAC de /data/winhood/keys/trust-store.json falhou (possivel adulteracao ou segredo divergente em Trust Store legado).' },
        @{ Code = 'TRUST_STORE_CORRUPTED'; Detail = 'O arquivo /data/winhood/keys/trust-store.json esta corrompido.' },
        @{ Code = 'KEYSTORE_INTEGRITY_VIOLATION'; Detail = 'Checksum SHA-256 de /data/winhood/keys/keystore.json nao confere com keystore.json.sha256.' },
        @{ Code = 'KEYSTORE_PRODUCTION_PROVIDER_REQUIRED'; Detail = 'Segredo mestre de producao ausente no ambiente do container.' },
        @{ Code = 'KEYSTORE_KEK_CORRUPTED'; Detail = 'Material KEK auxiliar corrompido em /data/winhood/keys.' },
        @{ Code = 'KEYSTORE_WEAK_OR_PLACEHOLDER_SECRET'; Detail = 'Segredo placeholder ou de baixa entropia rejeitado em modo fail-closed.' },
        @{ Code = 'KEYSTORE_SECRET_DOMAIN_VIOLATION'; Detail = 'Violacao de separacao de dominios: WINHOOD_KEYSTORE_MASTER_SECRET nao pode coincidir com WINHOOD_SCANNER_WORKER_TOKEN.' },
        @{ Code = 'KEYSTORE_GCM_AUTH_FAILED'; Detail = 'Falha de autenticacao AES-256-GCM ao descriptografar a DEK do keystore.' },
        @{ Code = 'KEYSTORE_ROLLBACK_DETECTED'; Detail = 'Rollback detectado na sequencia monotonica do keystore.' }
    )
    foreach ($entry in $knownCodes) {
        if ($LogsText.Contains($entry.Code)) {
            return $entry
        }
    }
    return $null
}

function Show-FatalStartupDiagnosisAndExit {
    param(
        [string]$ErrorCode,
        [string]$Detail,
        [string]$VolumeName,
        [string[]]$ComposeArgs
    )
    Write-Host ''
    Write-Host "[WinHood Docker] ERRO: $ErrorCode" -ForegroundColor Red
    Write-Host ''
    Write-Host $Detail -ForegroundColor Yellow
    Write-Host ''
    Write-Host 'Os dados foram preservados.' -ForegroundColor Cyan
    Write-Host 'Nenhum volume foi removido ou reinicializado.' -ForegroundColor Cyan
    if ($VolumeName) {
        Write-Host "Volume preservado: $VolumeName (/data/winhood/keys e /data/winhood/keys/backups)" -ForegroundColor Cyan
    } else {
        Write-Host 'Caminho no volume: winhood_data (/data/winhood/keys e /data/winhood/keys/backups)' -ForegroundColor Cyan
    }
    Write-Host ''
    Push-Location -LiteralPath $RootDir
    try {
        Write-Host '[WinHood Docker] Estado atual dos servicos (docker compose ps):' -ForegroundColor Yellow
        $null = Invoke-DockerNative -Arguments ($ComposeArgs + @('ps')) -StreamOutput
    } finally {
        Pop-Location
    }
    exit 1
}

function Test-LocalPortAvailable {
    param([int]$Port)
    $psCheck = Invoke-DockerNative -Arguments @('ps', '--filter', 'name=^/winhood-benchmarking$', '--filter', 'status=running', '--format', '{{.Names}}')
    if ($psCheck.ExitCode -eq 0 -and ($psCheck.StdOut -split "`n" | Where-Object { $_.Trim() -eq 'winhood-benchmarking' })) {
        return
    }
    $listener = $null
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
        $listener.Start()
    } catch {
        Write-Error "[WinHood Docker] Erro [PORT_OCCUPIED]: a porta 127.0.0.1:$Port ja esta ocupada por outro processo. Altere WINHOOD_PORT em .env.docker ou libere a porta."
        exit 1
    } finally {
        if ($listener) { $listener.Stop() }
    }
}

# 0. Pré-requisitos Docker com diagnósticos específicos
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error '[WinHood Docker] Erro [DOCKER_CLI_MISSING]: comando "docker" nao encontrado no PATH. Instale o Docker Desktop: https://docs.docker.com/get-docker/'
    exit 1
}

$dockerInfo = Invoke-DockerNative -Arguments @('info')
if ($dockerInfo.ExitCode -ne 0) {
    Write-Error '[WinHood Docker] Erro [DOCKER_ENGINE_UNAVAILABLE]: o Docker Desktop/Engine nao esta em execucao. Inicie o Docker Desktop e aguarde ficar pronto.'
    exit 1
}

$composeVer = Invoke-DockerNative -Arguments @('compose', 'version')
if ($composeVer.ExitCode -ne 0) {
    Write-Error '[WinHood Docker] Erro [DOCKER_COMPOSE_MISSING]: Docker Compose v2 ("docker compose") nao encontrado. Atualize o Docker Desktop.'
    exit 1
}

# ==============================================================================
# ETAPA 1 — Verificar o armazenamento seguro (Windows DPAPI CurrentUser)
# ==============================================================================
$dpapiAvailable = Test-WinHoodDpapiAvailable
$vaultMaster = if ($dpapiAvailable) { Get-WinHoodVaultSecret -SlotName 'master' } else { $null }
$vaultWorker = if ($dpapiAvailable) { Get-WinHoodVaultSecret -SlotName 'worker' } else { $null }

# ==============================================================================
# ETAPA 2 — Verificar .env.docker existente
# ==============================================================================
$envExists = Test-Path -LiteralPath $EnvFile
$envMap = Read-EnvMapFromFile -Path $EnvFile
$envMaster = if ($envMap.ContainsKey('WINHOOD_KEYSTORE_MASTER_SECRET')) { $envMap['WINHOOD_KEYSTORE_MASTER_SECRET'].Trim() } else { '' }
$envWorker = if ($envMap.ContainsKey('WINHOOD_SCANNER_WORKER_TOKEN')) { $envMap['WINHOOD_SCANNER_WORKER_TOKEN'].Trim() } else { '' }
$envMasterIsPlaceholder = [string]::IsNullOrWhiteSpace($envMaster) -or $envMaster.StartsWith('replace-with-') -or (Test-WinHoodSecretIsWeakOrPlaceholder -Value $envMaster)
$envWorkerIsPlaceholder = [string]::IsNullOrWhiteSpace($envWorker) -or $envWorker.StartsWith('replace-with-') -or (Test-WinHoodSecretIsWeakOrPlaceholder -Value $envWorker)

# ==============================================================================
# ETAPA 4 (antecipada para proteção antes de qualquer geração) — Verificar volume Docker
# ==============================================================================
$dataVolumeName = Find-WinHoodDataVolumeName
$volumeHasPersistedKeys = Test-WinHoodVolumeHasPersistedCryptoState -VolumeName $dataVolumeName

$isFirstInstall = $false
$shouldPersistVaultAfterHealth = $false
$resolvedMaster = ''
$resolvedWorker = ''

# ==============================================================================
# ETAPA 3 & ETAPA 5 — Reconciliação determinística conforme matriz de segurança
# REGRA FUNDAMENTAL: Nunca gerar novo WINHOOD_KEYSTORE_MASTER_SECRET quando
#                    já existir keystore.json ou trust-store.json no volume.
# ==============================================================================
if ($vaultMaster) {
    Write-Host '[WinHood] Recuperando segredos protegidos...' -ForegroundColor Cyan
    $resolvedMaster = $vaultMaster
    if ($vaultWorker -and $vaultWorker -ne $resolvedMaster) {
        $resolvedWorker = $vaultWorker
    } elseif (-not $envWorkerIsPlaceholder -and $envWorker -ne $resolvedMaster) {
        $resolvedWorker = $envWorker
        $shouldPersistVaultAfterHealth = $true
    } else {
        $resolvedWorker = New-CryptographicHexSecret
        $shouldPersistVaultAfterHealth = $true
    }

    if (-not $envExists) {
        Write-Host '[WinHood] .env.docker ausente; reconstruindo a partir do cofre Windows DPAPI...' -ForegroundColor Cyan
        $null = Restore-WinHoodEnvFromVault -TargetEnvFile $EnvFile -FallbackWorkerSecret $resolvedWorker
    } elseif ($envMasterIsPlaceholder -or $envWorkerIsPlaceholder) {
        Write-Host '[WinHood] Placeholders detectados em .env.docker; restaurando segredos originais do cofre DPAPI...' -ForegroundColor Cyan
        $null = Restore-WinHoodEnvFromVault -TargetEnvFile $EnvFile -FallbackWorkerSecret $resolvedWorker
    } elseif (-not (Test-WinHoodVaultSecretMatch -SlotName 'master' -CandidateValue $envMaster)) {
        Write-Host '[WinHood] Divergencia detectada entre .env.docker e o cofre DPAPI; restaurando segredo canonico sem alterar o volume...' -ForegroundColor Yellow
        $null = Restore-WinHoodEnvFromVault -TargetEnvFile $EnvFile -FallbackWorkerSecret $resolvedWorker
    } else {
        if ($envWorker -ne $resolvedWorker) {
            Set-EnvKeyInFile -Path $EnvFile -Key 'WINHOOD_SCANNER_WORKER_TOKEN' -Value $resolvedWorker
        }
        Write-Host '[WinHood] Segredos validados...' -ForegroundColor Green
    }
} elseif ($volumeHasPersistedKeys) {
    if ($envExists -and -not $envMasterIsPlaceholder) {
        Write-Host '[WinHood] Instalacao persistida detectada com .env.docker valido (sincronizacao no cofre DPAPI ocorrera apos healthcheck)...' -ForegroundColor Cyan
        $resolvedMaster = $envMaster
        if (-not $envWorkerIsPlaceholder -and $envWorker -ne $resolvedMaster) {
            $resolvedWorker = $envWorker
        } else {
            $resolvedWorker = New-CryptographicHexSecret
            Set-EnvKeyInFile -Path $EnvFile -Key 'WINHOOD_SCANNER_WORKER_TOKEN' -Value $resolvedWorker
        }
        $shouldPersistVaultAfterHealth = $dpapiAvailable
    } else {
        Write-Host ''
        Write-Host '[WinHood Docker] ERRO: SECRET_RECOVERY_REQUIRED' -ForegroundColor Red
        Write-Host ''
        Write-Host 'A instalacao existente possui dados criptograficos persistidos,' -ForegroundColor Yellow
        Write-Host 'mas o segredo original nao foi localizado no armazenamento seguro (Windows DPAPI) nem em .env.docker.' -ForegroundColor Yellow
        Write-Host ''
        Write-Host 'Os dados foram preservados.' -ForegroundColor Cyan
        Write-Host 'Nenhum volume foi removido ou reinicializado.' -ForegroundColor Cyan
        if ($dataVolumeName) {
            Write-Host "Volume preservado: $dataVolumeName (/data/winhood/keys)" -ForegroundColor Cyan
        }
        Write-Host ''
        Write-Host 'O processo nao gerou uma nova chave para evitar perda de acesso' -ForegroundColor Yellow
        Write-Host 'aos dados criptografados. A recuperacao criptografica exige a chave original.' -ForegroundColor Yellow
        exit 1
    }
} else {
    $isFirstInstall = $true
    Write-Host '[WinHood] Gerando segredos criptograficos...' -ForegroundColor Cyan
    $resolvedMaster = if (-not $envMasterIsPlaceholder) { $envMaster } else { New-CryptographicHexSecret }
    $resolvedWorker = if (-not $envWorkerIsPlaceholder -and $envWorker -ne $resolvedMaster) { $envWorker } else { New-CryptographicHexSecret }
    while ($resolvedWorker -eq $resolvedMaster) {
        $resolvedWorker = New-CryptographicHexSecret
    }

    if (-not $envExists) {
        $content = @(
            '# Gerado automaticamente por scripts/docker-up.ps1 (nao versione este arquivo)'
            'WINHOOD_PORT=3000'
            "WINHOOD_KEYSTORE_MASTER_SECRET=$resolvedMaster"
            "WINHOOD_SCANNER_WORKER_TOKEN=$resolvedWorker"
            'WINHOOD_AUTO_UPDATE_SCANNER_DATABASES=true'
            'WINHOOD_SCANNER_DB_MAX_AGE_DAYS=30'
            'WINHOOD_SONAR_DOCKER_IMAGE=sonarqube:25.1.0.102122-community'
        ) -join "`n"
        $tmpEnv = "$EnvFile.tmp-$PID-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
        [System.IO.File]::WriteAllText($tmpEnv, "$content`n", [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmpEnv -Destination $EnvFile -Force
        Set-WinHoodRestrictiveAcl -TargetPath $EnvFile
    } else {
        Set-EnvKeyInFile -Path $EnvFile -Key 'WINHOOD_KEYSTORE_MASTER_SECRET' -Value $resolvedMaster
        Set-EnvKeyInFile -Path $EnvFile -Key 'WINHOOD_SCANNER_WORKER_TOKEN' -Value $resolvedWorker
    }
    $shouldPersistVaultAfterHealth = $dpapiAvailable
}

# Releitura validada de configuracoes nao secretas
$envMap = Read-EnvMapFromFile -Path $EnvFile
$portRaw = if ($envMap.ContainsKey('WINHOOD_PORT') -and $envMap['WINHOOD_PORT']) { $envMap['WINHOOD_PORT'] } else { '3000' }
$portInt = 0
if (-not [int]::TryParse($portRaw, [ref]$portInt) -or $portInt -lt 1024 -or $portInt -gt 65535) {
    Write-Error "[WinHood Docker] Erro [INVALID_CONFIG]: WINHOOD_PORT invalido ('$portRaw'). Utilize uma porta entre 1024 e 65535."
    exit 1
}

if ($resolvedMaster.Length -lt 32 -or $resolvedWorker.Length -lt 32) {
    Write-Error '[WinHood Docker] Erro [INVALID_CONFIG]: Segredos criptograficos em .env.docker devem ter no minimo 32 caracteres.'
    exit 1
}
if ($resolvedMaster -eq $resolvedWorker) {
    Write-Error '[WinHood Docker] Erro [KEYSTORE_SECRET_DOMAIN_VIOLATION]: WINHOOD_KEYSTORE_MASTER_SECRET e WINHOOD_SCANNER_WORKER_TOKEN devem ser distintos.'
    exit 1
}

$autoUpdateDbs = if ($env:WINHOOD_AUTO_UPDATE_SCANNER_DATABASES) {
    $env:WINHOOD_AUTO_UPDATE_SCANNER_DATABASES
} elseif ($envMap.ContainsKey('WINHOOD_AUTO_UPDATE_SCANNER_DATABASES') -and $envMap['WINHOOD_AUTO_UPDATE_SCANNER_DATABASES']) {
    $envMap['WINHOOD_AUTO_UPDATE_SCANNER_DATABASES']
} else {
    'true'
}

Test-LocalPortAvailable -Port $portInt

# ==============================================================================
# ETAPA 6 — Validação do manifesto Compose e build
# ==============================================================================
$baseComposeArgs = @('compose', '--env-file', $EnvFile)
if ($WithSonar) {
    $baseComposeArgs += @('--profile', 'sonar')
}

Push-Location -LiteralPath $RootDir
try {
    $cfgCheck = Invoke-DockerNative -Arguments ($baseComposeArgs + @('config', '-q'))
    if ($cfgCheck.ExitCode -ne 0) {
        throw "[INVALID_COMPOSE_CONFIG] Validacao de docker-compose.yml falhou com codigo $($cfgCheck.ExitCode). $($cfgCheck.Combined.Trim())"
    }

    if (-not $NoBuild) {
        Write-Host '[WinHood Docker] Construindo imagens winhood e winhood-scanner-worker (verificando SHA-256 de todos os binarios)...' -ForegroundColor Cyan
        $buildRes = Invoke-DockerNative -Arguments ($baseComposeArgs + @('build')) -StreamOutput
        if ($buildRes.ExitCode -ne 0) {
            throw "[IMAGE_BUILD_FAILED] Falha ao construir imagens Docker (codigo $($buildRes.ExitCode)). Verifique conectividade HTTPS, integridade SHA-256 e espaco em disco."
        }
    }

    # ==========================================================================
    # ROTAÇÃO CRIPTOGRÁFICA CONTROLADA (OPCIONAL: -RotateKeystoreSecret)
    # ==========================================================================
    if ($RotateKeystoreSecret) {
        if (-not $volumeHasPersistedKeys) {
            throw '[KEYSTORE_ROTATION_NO_INSTALLATION] Nenhuma instalacao persistida encontrada no volume winhood_data para rotacionar.'
        }
        Write-Host '[WinHood] Iniciando rotacao criptografica controlada de WINHOOD_KEYSTORE_MASTER_SECRET...' -ForegroundColor Cyan
        $null = Invoke-DockerNative -Arguments ($baseComposeArgs + @('stop', 'winhood'))

        $newMasterSecret = New-CryptographicHexSecret
        while ($newMasterSecret -eq $resolvedMaster -or $newMasterSecret -eq $resolvedWorker) {
            $newMasterSecret = New-CryptographicHexSecret
        }
        $rotPayload = ([ordered]@{
            currentMasterSecret = $resolvedMaster
            newMasterSecret     = $newMasterSecret
        } | ConvertTo-Json -Compress)

        $rotRes = Invoke-DockerNative -Arguments (
            $baseComposeArgs + @(
                'run', '--rm', '-T', '--no-deps',
                '--entrypoint', 'node',
                'winhood',
                'dist-server/keystore-tool.mjs', 'rotate-master-secret', '--data-dir', '/data/winhood'
            )
        ) -StandardInput $rotPayload

        if ($rotRes.ExitCode -ne 0) {
            throw "[KEYSTORE_ROTATION_FAILED] Rotacao abortada e estado original preservado via rollback transacional. $($rotRes.StdErr.Trim())"
        }

        Set-EnvKeyInFile -Path $EnvFile -Key 'WINHOOD_KEYSTORE_MASTER_SECRET' -Value $newMasterSecret
        if ($dpapiAvailable) {
            $null = Set-WinHoodVaultSecret -SlotName 'master' -SecretValue $newMasterSecret -AllowOverwrite
        }
        $resolvedMaster = $newMasterSecret
        Write-Host '[WinHood] Rotacao concluida, backup preservado no volume e cofre Windows DPAPI atualizado.' -ForegroundColor Green
    }
} finally {
    Pop-Location
}

# Bootstrap automático controlado das bases offline SCA (container efêmero separado)
$dbBootstrapStatus = 'ignorado'
$dbUpdaterScript = Join-Path $ScriptDir 'docker-update-scanner-dbs.ps1'
if ($SkipDbUpdate -or $autoUpdateDbs -eq 'false' -or $autoUpdateDbs -eq '0') {
    $dbBootstrapStatus = 'desativado (modo offline / -SkipDbUpdate)'
} else {
    $checkExitCode = 1
    try {
        & $dbUpdaterScript -CheckOnly -Quiet
        $checkExitCode = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
    } catch {
        $checkExitCode = 1
        Write-Warning "[WinHood Docker] Aviso ao verificar cache offline SCA: $($_.Exception.Message)"
    }

    if ($checkExitCode -eq 0) {
        $dbBootstrapStatus = 'bases offline validas e atualizadas (cache existente preservado)'
    } else {
        Write-Host '[WinHood Docker] Bases offline SCA (Grype + OSV-Scanner) ausentes ou expiradas.' -ForegroundColor Yellow
        Write-Host '[WinHood Docker] Iniciando atualizacao controlada em container efemero isolado...' -ForegroundColor Cyan
        try {
            & $dbUpdaterScript
            $updateExitCode = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
            if ($updateExitCode -eq 0) {
                $dbBootstrapStatus = 'atualizadas e validadas (SHA-256 + autoteste offline)'
            } else {
                $dbBootstrapStatus = 'indisponivel (falha de rede/download - Grype e OSV-Scanner operarao em DATABASE_UNAVAILABLE)'
                Write-Warning '[WinHood Docker] Nao foi possivel baixar as bases offline do Grype/OSV-Scanner agora. A aplicacao iniciara normalmente e reportara DATABASE_UNAVAILABLE ate executar .\scripts\docker-update-scanner-dbs.ps1.'
            }
        } catch {
            $dbBootstrapStatus = 'indisponivel (falha de rede/download - Grype e OSV-Scanner operarao em DATABASE_UNAVAILABLE)'
            Write-Warning "[WinHood Docker] Falha ao atualizar bases offline: $($_.Exception.Message)"
        }
    }
}

if ($isFirstInstall) {
    Write-Host '[WinHood] Inicializando armazenamento persistente...' -ForegroundColor Cyan
} else {
    Write-Host '[WinHood] Reutilizando armazenamento persistente...' -ForegroundColor Cyan
}
Write-Host '[WinHood] Iniciando backend...' -ForegroundColor Cyan

Push-Location -LiteralPath $RootDir
try {
    $upRes = Invoke-DockerNative -Arguments ($baseComposeArgs + @('up', '-d', '--no-build')) -StreamOutput
    if ($upRes.ExitCode -ne 0) {
        throw "[COMPOSE_UP_FAILED] docker compose up falhou com codigo $($upRes.ExitCode). $($upRes.StdErr.Trim())"
    }
} finally {
    Pop-Location
}

# ==============================================================================
# ETAPA 7 — Healthcheck com diagnóstico imediato de falhas fatais do backend
# ==============================================================================
$healthUrl = "http://127.0.0.1:$portInt/api/health"
$capsUrl = "http://127.0.0.1:$portInt/api/scanner-worker/capabilities"

$healthy = $false
for ($attempt = 1; $attempt -le 60; $attempt++) {
    try {
        $resp = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 6
        if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300) {
            $healthy = $true
            break
        }
    } catch {
        # Inspeciona estado e logs reais do backend para interromper imediatamente em caso de erro fatal conhecido
        if ($attempt -ge 2) {
            $inspectRes = Invoke-DockerNative -Arguments @('inspect', '--format', '{{.State.Status}}|{{.State.ExitCode}}|{{.RestartCount}}', 'winhood-benchmarking')
            $isLooping = ($inspectRes.ExitCode -eq 0 -and ($inspectRes.StdOut -match 'restarting|exited' -or $inspectRes.StdOut -match '\|[1-9]\d*$'))
            if ($isLooping -or ($attempt % 3 -eq 0)) {
                Push-Location -LiteralPath $RootDir
                try {
                    $logsRes = Invoke-DockerNative -Arguments ($baseComposeArgs + @('logs', '--tail=80', 'winhood'))
                } finally {
                    Pop-Location
                }
                $fatal = Find-FatalStartupErrorInLogs -LogsText $logsRes.Combined
                if ($null -ne $fatal) {
                    Show-FatalStartupDiagnosisAndExit -ErrorCode $fatal.Code -Detail $fatal.Detail -VolumeName $dataVolumeName -ComposeArgs $baseComposeArgs
                }
            }
        }
        Start-Sleep -Seconds 2
    }
}

if (-not $healthy) {
    Push-Location -LiteralPath $RootDir
    try {
        $logsRes = Invoke-DockerNative -Arguments ($baseComposeArgs + @('logs', '--tail=100', 'winhood'))
        $fatal = Find-FatalStartupErrorInLogs -LogsText $logsRes.Combined
        if ($null -ne $fatal) {
            Show-FatalStartupDiagnosisAndExit -ErrorCode $fatal.Code -Detail $fatal.Detail -VolumeName $dataVolumeName -ComposeArgs $baseComposeArgs
        }
        Write-Error '[WinHood Docker] Erro [HEALTHCHECK_TIMEOUT]: healthcheck nao respondeu no tempo limite. Nenhum volume foi removido. Execute: docker compose logs -f winhood winhood-scanner-worker'
        $null = Invoke-DockerNative -Arguments ($baseComposeArgs + @('ps')) -StreamOutput
    } finally {
        Pop-Location
    }
    exit 1
}

if ($isFirstInstall) {
    Write-Host '[WinHood] Validando Trust Store...' -ForegroundColor Green
} else {
    Write-Host '[WinHood] Trust Store integro...' -ForegroundColor Green
}
Write-Host '[WinHood] Backend saudavel...' -ForegroundColor Green

$workerStatus = 'nao verificado'
$scannerSummary = ''
try {
    $capsResp = Invoke-WebRequest -Uri $capsUrl -UseBasicParsing -TimeoutSec 15
    $capsObj = $capsResp.Content | ConvertFrom-Json
    if ($capsObj.workerReachable -eq $true) {
        Write-Host '[WinHood] Scanner Worker saudavel...' -ForegroundColor Green
        $workerStatus = 'conectado e autenticado'
        if ($capsObj.capabilities) {
            $op = @($capsObj.capabilities | Where-Object { $_.finalState -eq 'OPERATIONAL' } | ForEach-Object { $_.toolId })
            $dbMiss = @($capsObj.capabilities | Where-Object { $_.finalState -eq 'DATABASE_UNAVAILABLE' } | ForEach-Object { $_.toolId })
            $parts = @("operacionais=$(if ($op.Count -gt 0) { $op -join ', ' } else { 'nenhum' })")
            if ($dbMiss.Count -gt 0) { $parts += "base_offline_pendente=$($dbMiss -join ', ')" }
            $scannerSummary = $parts -join ' | '
        }
    } else {
        $workerStatus = 'indisponivel (verifique logs do winhood-scanner-worker)'
    }
} catch {
    $workerStatus = 'nao verificado'
}

# ==============================================================================
# ETAPA 8 — Persistência do cofre SOMENTE após inicialização validada
# ==============================================================================
if ($shouldPersistVaultAfterHealth) {
    if ($dpapiAvailable) {
        Write-Host '[WinHood] Protegendo segredos com Windows DPAPI...' -ForegroundColor Cyan
        $null = Set-WinHoodVaultSecret -SlotName 'master' -SecretValue $resolvedMaster
        $null = Set-WinHoodVaultSecret -SlotName 'worker' -SecretValue $resolvedWorker
    } else {
        Write-Warning '[WinHood Docker] Windows DPAPI indisponivel; preserve .env.docker em local seguro (segredos nunca sao gravados em texto aberto no volume Docker).'
    }
}

Write-Host '[WinHood] Instalacao pronta.' -ForegroundColor Green
Write-Host ''
Write-Host '========================================================================' -ForegroundColor Green
Write-Host '  WinHood Benchmarking Local-Web esta pronto!' -ForegroundColor Green
Write-Host '========================================================================' -ForegroundColor Green
Write-Host "  Endereco Web:     http://localhost:$portInt" -ForegroundColor Green
Write-Host "  Scanner Worker:   $workerStatus" -ForegroundColor Cyan
if ($scannerSummary) {
    Write-Host "  Scanners:         $scannerSummary" -ForegroundColor Cyan
}
Write-Host "  Bases SCA:        $dbBootstrapStatus" -ForegroundColor Cyan
Write-Host "  Cofre do Host:    $(if ($dpapiAvailable) { 'Windows DPAPI (CurrentUser)' } else { 'indisponivel' })" -ForegroundColor Cyan
if ($WithSonar) {
    Write-Host '  SonarQube Local:  http://localhost:9000' -ForegroundColor Green
}
Write-Host ''
Write-Host '  Comandos uteis:'
Write-Host '    Status:         docker compose ps'
Write-Host '    Logs:           docker compose logs -f'
Write-Host '    Reiniciar:      docker compose restart'
Write-Host '    Rotacionar:     .\scripts\docker-up.ps1 -RotateKeystoreSecret'
Write-Host '    Encerrar:       .\scripts\docker-down.ps1'
Write-Host '    Bases offline:  .\scripts\docker-update-scanner-dbs.ps1'
Write-Host '========================================================================' -ForegroundColor Green
