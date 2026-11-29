#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$WithSonar,
    [switch]$NoBuild,
    [switch]$SkipDbUpdate
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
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
    [System.IO.File]::WriteAllText($Path, $content, [System.Text.UTF8Encoding]::new($false))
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
                if ($StreamOutput) { Write-Host $line }
            } else {
                $line = [string]$_
                $stdoutLines.Add($line)
                $allLines.Add($line)
                if ($StreamOutput) { Write-Host $line }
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

# 1. Pré-requisitos Docker com diagnósticos específicos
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

# 2. Preparação segura e não-destrutiva do .env.docker
if (-not (Test-Path -LiteralPath $EnvFile)) {
    Write-Host '[WinHood Docker] Criando .env.docker com segredos criptograficos aleatorios (32 bytes)...' -ForegroundColor Cyan
    $secret = New-CryptographicHexSecret
    $workerToken = New-CryptographicHexSecret
    $content = @(
        '# Gerado automaticamente por scripts/docker-up.ps1 (nao versione este arquivo)'
        'WINHOOD_PORT=3000'
        "WINHOOD_KEYSTORE_MASTER_SECRET=$secret"
        "WINHOOD_SCANNER_WORKER_TOKEN=$workerToken"
        'WINHOOD_AUTO_UPDATE_SCANNER_DATABASES=true'
        'WINHOOD_SCANNER_DB_MAX_AGE_DAYS=30'
        'WINHOOD_SONAR_DOCKER_IMAGE=sonarqube:25.1.0.102122-community'
    ) -join "`n"
    [System.IO.File]::WriteAllText($EnvFile, "$content`n", [System.Text.UTF8Encoding]::new($false))
}

$envMap = @{}
foreach ($line in Get-Content -LiteralPath $EnvFile) {
    $trimmed = $line.Trim()
    if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
    $idx = $trimmed.IndexOf('=')
    if ($idx -gt 0) {
        $k = $trimmed.Substring(0, $idx).Trim()
        $v = $trimmed.Substring($idx + 1).Trim()
        $envMap[$k] = $v
    }
}

# 3. Validação de configuração sem sobrescrever customizações do usuário
$portRaw = if ($envMap.ContainsKey('WINHOOD_PORT') -and $envMap['WINHOOD_PORT']) { $envMap['WINHOOD_PORT'] } else { '3000' }
$portInt = 0
if (-not [int]::TryParse($portRaw, [ref]$portInt) -or $portInt -lt 1024 -or $portInt -gt 65535) {
    Write-Error "[WinHood Docker] Erro [INVALID_CONFIG]: WINHOOD_PORT invalido ('$portRaw'). Utilize uma porta entre 1024 e 65535."
    exit 1
}

$masterSecret = if ($envMap.ContainsKey('WINHOOD_KEYSTORE_MASTER_SECRET')) { $envMap['WINHOOD_KEYSTORE_MASTER_SECRET'] } else { '' }
if ([string]::IsNullOrWhiteSpace($masterSecret) -or $masterSecret.StartsWith('replace-with-')) {
    Write-Host '[WinHood Docker] Preenchendo WINHOOD_KEYSTORE_MASTER_SECRET em .env.docker com segredo criptografico aleatorio...' -ForegroundColor Cyan
    $masterSecret = New-CryptographicHexSecret
    Set-EnvKeyInFile -Path $EnvFile -Key 'WINHOOD_KEYSTORE_MASTER_SECRET' -Value $masterSecret
}
if ($masterSecret.Length -lt 32) {
    Write-Error '[WinHood Docker] Erro [INVALID_CONFIG]: WINHOOD_KEYSTORE_MASTER_SECRET em .env.docker deve ter no minimo 32 caracteres.'
    exit 1
}

$workerTokenVal = if ($envMap.ContainsKey('WINHOOD_SCANNER_WORKER_TOKEN')) { $envMap['WINHOOD_SCANNER_WORKER_TOKEN'] } else { '' }
if ([string]::IsNullOrWhiteSpace($workerTokenVal) -or $workerTokenVal.StartsWith('replace-with-')) {
    Write-Host '[WinHood Docker] Preenchendo WINHOOD_SCANNER_WORKER_TOKEN em .env.docker com token criptografico aleatorio...' -ForegroundColor Cyan
    $workerTokenVal = New-CryptographicHexSecret
    Set-EnvKeyInFile -Path $EnvFile -Key 'WINHOOD_SCANNER_WORKER_TOKEN' -Value $workerTokenVal
}
if ($workerTokenVal.Length -lt 32) {
    Write-Error '[WinHood Docker] Erro [INVALID_CONFIG]: WINHOOD_SCANNER_WORKER_TOKEN em .env.docker deve ter no minimo 32 caracteres.'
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

# 4. Validação do manifesto Compose e build
$baseComposeArgs = @('compose', '--env-file', $EnvFile)
if ($WithSonar) {
    $baseComposeArgs += @('--profile', 'sonar')
}

Write-Host '[WinHood Docker] Validando configuracao do docker-compose.yml...' -ForegroundColor Cyan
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
} finally {
    Pop-Location
}

# 5. Bootstrap automático controlado das bases offline SCA (container efêmero separado)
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

# 6. Inicialização dos serviços
Write-Host "[WinHood Docker] Iniciando servicos WinHood (127.0.0.1:$portInt)..." -ForegroundColor Cyan
Push-Location -LiteralPath $RootDir
try {
    $upRes = Invoke-DockerNative -Arguments ($baseComposeArgs + @('up', '-d', '--no-build')) -StreamOutput
    if ($upRes.ExitCode -ne 0) {
        throw "[COMPOSE_UP_FAILED] docker compose up falhou com codigo $($upRes.ExitCode). $($upRes.StdErr.Trim())"
    }
} finally {
    Pop-Location
}

# 7. Aguarda healthchecks reais do backend e integração com o scanner worker
$healthUrl = "http://127.0.0.1:$portInt/api/health"
$capsUrl = "http://127.0.0.1:$portInt/api/scanner-worker/capabilities"
Write-Host "[WinHood Docker] Aguardando healthcheck em $healthUrl..." -ForegroundColor Cyan

$healthy = $false
for ($attempt = 1; $attempt -le 60; $attempt++) {
    try {
        $resp = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 6
        if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300) {
            $healthy = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 2
    }
}

if (-not $healthy) {
    Write-Error '[WinHood Docker] Erro [HEALTHCHECK_TIMEOUT]: healthcheck nao respondeu no tempo limite. Execute: docker compose logs -f winhood winhood-scanner-worker'
    exit 1
}

$workerStatus = 'nao verificado'
$scannerSummary = ''
try {
    $capsResp = Invoke-WebRequest -Uri $capsUrl -UseBasicParsing -TimeoutSec 15
    $capsObj = $capsResp.Content | ConvertFrom-Json
    if ($capsObj.workerReachable -eq $true) {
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
if ($WithSonar) {
    Write-Host '  SonarQube Local:  http://localhost:9000' -ForegroundColor Green
}
Write-Host ''
Write-Host '  Comandos uteis:'
Write-Host '    Status:         docker compose ps'
Write-Host '    Logs:           docker compose logs -f'
Write-Host '    Reiniciar:      docker compose restart'
Write-Host '    Encerrar:       .\scripts\docker-down.ps1'
Write-Host '    Bases offline:  .\scripts\docker-update-scanner-dbs.ps1'
Write-Host '========================================================================' -ForegroundColor Green
