#Requires -Version 5.1
<#
.SYNOPSIS
    WinHood Benchmarking — Cofre de Segredos do Host via Windows DPAPI (CurrentUser).
.DESCRIPTION
    Protege WINHOOD_KEYSTORE_MASTER_SECRET e WINHOOD_SCANNER_WORKER_TOKEN fora dos volumes Docker,
    em %LOCALAPPDATA%\WinHood\Docker\Secrets\, usando System.Security.Cryptography.ProtectedData
    com DataProtectionScope.CurrentUser e ACLs restritivas ao usuario atual.
    Nunca grava segredos em texto aberto no volume Docker e nunca imprime valores sensiveis em logs.
#>
[CmdletBinding()]
param(
    [ValidateSet('GET', 'STORE', 'VERIFY', 'RESTORE', 'STATUS')]
    [string]$Action,
    [ValidateSet('master', 'worker')]
    [string]$Slot = 'master',
    [string]$EnvFile = '',
    [switch]$AllowOverwrite,
    [string]$VaultDir = ''
)

$ErrorActionPreference = 'Stop'

$Script:WinHoodVaultAppId = 'winhood-benchmarking'
$Script:WinHoodVaultServiceName = 'winhood-benchmarking-docker'

function Get-WinHoodVaultDirectory {
    param([string]$OverrideDir = '')
    if (-not [string]::IsNullOrWhiteSpace($OverrideDir)) {
        return $OverrideDir
    }
    if (-not [string]::IsNullOrWhiteSpace($env:WINHOOD_VAULT_DIR)) {
        return $env:WINHOOD_VAULT_DIR.Trim()
    }
    $localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME 'AppData\Local' }
    return (Join-Path (Join-Path (Join-Path $localAppData 'WinHood') 'Docker') 'Secrets')
}

function Get-WinHoodVaultSlotPath {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('master', 'worker')]
        [string]$SlotName,
        [string]$OverrideDir = ''
    )
    $dir = Get-WinHoodVaultDirectory -OverrideDir $OverrideDir
    return (Join-Path $dir "$($Script:WinHoodVaultAppId).$SlotName.dpapi")
}

function Get-WinHoodVaultEntropyBytes {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('master', 'worker')]
        [string]$SlotName
    )
    return [System.Text.Encoding]::UTF8.GetBytes("$($Script:WinHoodVaultAppId):docker-vault:v1:$SlotName")
}

function Test-WinHoodSecretIsWeakOrPlaceholder {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $true }
    $trimmed = $Value.Trim()
    if ($trimmed.Length -lt 32) { return $true }
    $lower = $trimmed.ToLowerInvariant()
    $prefixes = @(
        'replace-with', 'replace_with', 'replace-me', 'replace_me',
        'your-secret', 'your_secret', 'changeme', 'change-me', 'change_me',
        'placeholder', 'example-secret', 'example_secret', 'todo-secret',
        'dummy-secret', 'insecure-'
    )
    foreach ($p in $prefixes) {
        if ($lower.StartsWith($p)) { return $true }
    }
    if ($lower.Contains('generated-by-docker-up-script')) { return $true }
    $uniqueChars = [System.Collections.Generic.HashSet[char]]::new()
    foreach ($ch in $trimmed.ToCharArray()) {
        [void]$uniqueChars.Add($ch)
    }
    return ($uniqueChars.Count -lt 4)
}

function Get-WinHoodNonSecretKeyId {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('master', 'worker')]
        [string]$SlotName,
        [Parameter(Mandatory = $true)]
        [string]$SecretValue
    )
    $keyBytes = [System.Text.Encoding]::UTF8.GetBytes("$($Script:WinHoodVaultAppId):vault-id:${SlotName}:v1")
    $hmac = [System.Security.Cryptography.HMACSHA256]::new($keyBytes)
    try {
        $hash = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($SecretValue.Trim()))
        $hex = (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
        return "$SlotName-$($hex.Substring(0, 16))"
    } finally {
        $hmac.Dispose()
    }
}

function Set-WinHoodRestrictiveAcl {
    param([Parameter(Mandatory = $true)][string]$TargetPath)
    if (-not (Test-Path -LiteralPath $TargetPath)) { return }
    $currentUser = if ($env:USERDOMAIN -and $env:USERNAME) { "$($env:USERDOMAIN)\$($env:USERNAME)" } else { $env:USERNAME }
    if ([string]::IsNullOrWhiteSpace($currentUser)) { return }
    $icaclsExe = Join-Path (Join-Path $env:SystemRoot 'System32') 'icacls.exe'
    if (Test-Path -LiteralPath $icaclsExe) {
        & $icaclsExe $TargetPath /inheritance:r /grant:r "${currentUser}:(F)" | Out-Null
    }
}

function Update-WinHoodVaultMetadata {
    param(
        [Parameter(Mandatory = $true)][string]$VaultDirectory,
        [Parameter(Mandatory = $true)][ValidateSet('master', 'worker')][string]$SlotName,
        [Parameter(Mandatory = $true)][string]$SecretValue
    )
    $metaPath = Join-Path $VaultDirectory 'metadata.json'
    $now = (Get-Date).ToUniversalTime().ToString('o')
    $slotsObj = @{}
    if (Test-Path -LiteralPath $metaPath) {
        try {
            $existing = Get-Content -LiteralPath $metaPath -Raw | ConvertFrom-Json
            if ($existing.slots) {
                foreach ($prop in $existing.slots.PSObject.Properties) {
                    $slotsObj[$prop.Name] = @{
                        keyFingerprintId = $prop.Value.keyFingerprintId
                        updatedAt        = $prop.Value.updatedAt
                    }
                }
            }
        } catch {
            $slotsObj = @{}
        }
    }
    $slotsObj[$SlotName] = @{
        keyFingerprintId = (Get-WinHoodNonSecretKeyId -SlotName $SlotName -SecretValue $SecretValue)
        updatedAt        = $now
    }
    $meta = [ordered]@{
        schemaVersion = 1
        appId         = $Script:WinHoodVaultAppId
        serviceName   = $Script:WinHoodVaultServiceName
        provider      = 'WINDOWS_DPAPI'
        updatedAt     = $now
        slots         = $slotsObj
    }
    $json = ($meta | ConvertTo-Json -Depth 5) + "`n"
    $tmpPath = "$metaPath.tmp-$PID-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    [System.IO.File]::WriteAllText($tmpPath, $json, [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmpPath -Destination $metaPath -Force
    Set-WinHoodRestrictiveAcl -TargetPath $metaPath
}

function Test-WinHoodDpapiAvailable {
    if ($env:WINHOOD_SIMULATE_DPAPI_UNAVAILABLE -eq 'true') { return $false }
    try {
        Add-Type -AssemblyName System.Security -ErrorAction Stop
        $null = [System.Security.Cryptography.ProtectedData]
        return $true
    } catch {
        return $false
    }
}

function Get-WinHoodVaultSecret {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('master', 'worker')]
        [string]$SlotName,
        [string]$OverrideDir = ''
    )
    if (-not (Test-WinHoodDpapiAvailable)) { return $null }
    $filePath = Get-WinHoodVaultSlotPath -SlotName $SlotName -OverrideDir $OverrideDir
    if (-not (Test-Path -LiteralPath $filePath)) { return $null }
    $protectedB64 = (Get-Content -LiteralPath $filePath -Raw).Trim()
    if ([string]::IsNullOrWhiteSpace($protectedB64)) { return $null }

    Add-Type -AssemblyName System.Security
    $cipherBytes = [Convert]::FromBase64String($protectedB64)
    $entropy = Get-WinHoodVaultEntropyBytes -SlotName $SlotName
    $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
        $cipherBytes,
        $entropy,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )
    $value = [System.Text.Encoding]::UTF8.GetString($plainBytes).Trim()
    [Array]::Clear($plainBytes, 0, $plainBytes.Length)
    if (Test-WinHoodSecretIsWeakOrPlaceholder -Value $value) { return $null }
    return $value
}

function Set-WinHoodVaultSecret {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('master', 'worker')]
        [string]$SlotName,
        [Parameter(Mandatory = $true)]
        [string]$SecretValue,
        [switch]$AllowOverwrite,
        [string]$OverrideDir = ''
    )
    if (-not (Test-WinHoodDpapiAvailable)) {
        throw 'VAULT_PROVIDER_UNAVAILABLE: Windows DPAPI indisponivel neste ambiente.'
    }
    $clean = $SecretValue.Trim()
    if (Test-WinHoodSecretIsWeakOrPlaceholder -Value $clean) {
        throw "VAULT_WEAK_OR_PLACEHOLDER_SECRET: O segredo '$SlotName' deve possuir alta entropia (>= 32 caracteres) e nao pode ser placeholder."
    }

    $otherSlot = if ($SlotName -eq 'master') { 'worker' } else { 'master' }
    $otherVal = Get-WinHoodVaultSecret -SlotName $otherSlot -OverrideDir $OverrideDir
    if ($otherVal -and [string]::Equals($otherVal, $clean, [System.StringComparison]::Ordinal)) {
        throw 'VAULT_SECRET_DOMAIN_VIOLATION: WINHOOD_KEYSTORE_MASTER_SECRET e WINHOOD_SCANNER_WORKER_TOKEN devem ser distintos.'
    }

    $existing = Get-WinHoodVaultSecret -SlotName $SlotName -OverrideDir $OverrideDir
    if ($existing) {
        if ([string]::Equals($existing, $clean, [System.StringComparison]::Ordinal)) {
            return (Get-WinHoodNonSecretKeyId -SlotName $SlotName -SecretValue $clean)
        }
        if (-not $AllowOverwrite) {
            throw "VAULT_OVERWRITE_BLOCKED: Segredo '$SlotName' ja existe no cofre DPAPI. Use -AllowOverwrite apenas durante rotacao controlada."
        }
    }

    $dir = Get-WinHoodVaultDirectory -OverrideDir $OverrideDir
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    Set-WinHoodRestrictiveAcl -TargetPath $dir

    Add-Type -AssemblyName System.Security
    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($clean)
    $entropy = Get-WinHoodVaultEntropyBytes -SlotName $SlotName
    $protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect(
        $plainBytes,
        $entropy,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )
    [Array]::Clear($plainBytes, 0, $plainBytes.Length)

    $filePath = Get-WinHoodVaultSlotPath -SlotName $SlotName -OverrideDir $OverrideDir
    $tmpPath = "$filePath.tmp-$PID-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    [System.IO.File]::WriteAllText($tmpPath, ([Convert]::ToBase64String($protectedBytes) + "`n"), [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmpPath -Destination $filePath -Force
    Set-WinHoodRestrictiveAcl -TargetPath $filePath
    Update-WinHoodVaultMetadata -VaultDirectory $dir -SlotName $SlotName -SecretValue $clean

    return (Get-WinHoodNonSecretKeyId -SlotName $SlotName -SecretValue $clean)
}

function Test-WinHoodVaultSecretMatch {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('master', 'worker')]
        [string]$SlotName,
        [string]$CandidateValue,
        [string]$OverrideDir = ''
    )
    $stored = Get-WinHoodVaultSecret -SlotName $SlotName -OverrideDir $OverrideDir
    if (-not $stored -or (Test-WinHoodSecretIsWeakOrPlaceholder -Value $CandidateValue)) {
        return $false
    }
    $a = [System.Text.Encoding]::UTF8.GetBytes($stored)
    $b = [System.Text.Encoding]::UTF8.GetBytes($CandidateValue.Trim())
    if ($a.Length -ne $b.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $a.Length; $i++) {
        $diff = $diff -bor ($a[$i] -bxor $b[$i])
    }
    return ($diff -eq 0)
}

function Restore-WinHoodEnvFromVault {
    param(
        [Parameter(Mandatory = $true)][string]$TargetEnvFile,
        [int]$DefaultPort = 3000,
        [string]$FallbackWorkerSecret = '',
        [string]$OverrideDir = ''
    )
    $master = Get-WinHoodVaultSecret -SlotName 'master' -OverrideDir $OverrideDir
    if (-not $master) {
        throw 'SECRET_RECOVERY_REQUIRED: WINHOOD_KEYSTORE_MASTER_SECRET nao encontrado no cofre Windows DPAPI.'
    }
    $worker = Get-WinHoodVaultSecret -SlotName 'worker' -OverrideDir $OverrideDir
    if (-not $worker) {
        if (-not (Test-WinHoodSecretIsWeakOrPlaceholder -Value $FallbackWorkerSecret) -and $FallbackWorkerSecret.Trim() -ne $master) {
            $worker = $FallbackWorkerSecret.Trim()
        } else {
            $bytes = New-Object byte[] 32
            $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
            $worker = (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
        }
    }

    $existingLines = if (Test-Path -LiteralPath $TargetEnvFile) {
        @(Get-Content -LiteralPath $TargetEnvFile)
    } else {
        @(
            '# Restaurado automaticamente pelo cofre Windows DPAPI do WinHood (nao versione este arquivo)'
            "WINHOOD_PORT=$DefaultPort"
            'WINHOOD_AUTO_UPDATE_SCANNER_DATABASES=true'
            'WINHOOD_SCANNER_DB_MAX_AGE_DAYS=30'
            'WINHOOD_SONAR_DOCKER_IMAGE=sonarqube:25.1.0.102122-community'
        )
    }

    $updates = @{
        'WINHOOD_KEYSTORE_MASTER_SECRET' = $master
        'WINHOOD_SCANNER_WORKER_TOKEN'   = $worker
    }
    $remaining = [System.Collections.Generic.HashSet[string]]::new([string[]]$updates.Keys)
    $outLines = New-Object System.Collections.Generic.List[string]
    foreach ($line in $existingLines) {
        $matchedKey = $null
        foreach ($k in @($remaining)) {
            if ($line -match "^$([regex]::Escape($k))=") {
                $matchedKey = $k
                break
            }
        }
        if ($matchedKey) {
            $outLines.Add("$matchedKey=$($updates[$matchedKey])")
            [void]$remaining.Remove($matchedKey)
        } else {
            $outLines.Add($line)
        }
    }
    foreach ($k in $remaining) {
        $outLines.Add("$k=$($updates[$k])")
    }

    $tmpEnv = "$TargetEnvFile.tmp-$PID-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    [System.IO.File]::WriteAllText($tmpEnv, (($outLines -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmpEnv -Destination $TargetEnvFile -Force
    Set-WinHoodRestrictiveAcl -TargetPath $TargetEnvFile

    return [PSCustomObject]@{
        Restored    = $true
        MasterKeyId = (Get-WinHoodNonSecretKeyId -SlotName 'master' -SecretValue $master)
        WorkerKeyId = (Get-WinHoodNonSecretKeyId -SlotName 'worker' -SecretValue $worker)
    }
}

# Execução direta quando invocado como CLI (não quando dot-sourced)
if ($MyInvocation.InvocationName -ne '.' -and -not [string]::IsNullOrWhiteSpace($Action)) {
    switch ($Action) {
        'STATUS' {
            $dir = Get-WinHoodVaultDirectory -OverrideDir $VaultDir
            $m = Get-WinHoodVaultSecret -SlotName 'master' -OverrideDir $VaultDir
            $w = Get-WinHoodVaultSecret -SlotName 'worker' -OverrideDir $VaultDir
            [ordered]@{
                provider  = 'WINDOWS_DPAPI'
                available = (Test-WinHoodDpapiAvailable)
                location  = $dir
                hasMaster = [bool]$m
                hasWorker = [bool]$w
            } | ConvertTo-Json -Compress
        }
        'GET' {
            $val = Get-WinHoodVaultSecret -SlotName $Slot -OverrideDir $VaultDir
            if (-not $val) { exit 3 }
            [Console]::Out.Write($val)
        }
        'STORE' {
            $secretIn = [Console]::In.ReadToEnd().Trim()
            $kid = Set-WinHoodVaultSecret -SlotName $Slot -SecretValue $secretIn -AllowOverwrite:$AllowOverwrite -OverrideDir $VaultDir
            [ordered]@{ stored = $true; slot = $Slot; keyId = $kid } | ConvertTo-Json -Compress
        }
        'VERIFY' {
            $cand = [Console]::In.ReadToEnd().Trim()
            $ok = Test-WinHoodVaultSecretMatch -SlotName $Slot -CandidateValue $cand -OverrideDir $VaultDir
            [ordered]@{ slot = $Slot; matches = $ok } | ConvertTo-Json -Compress
            if (-not $ok) { exit 2 }
        }
        'RESTORE' {
            $target = if (-not [string]::IsNullOrWhiteSpace($EnvFile)) { $EnvFile } else { Join-Path (Split-Path -Parent $PSScriptRoot) '.env.docker' }
            $res = Restore-WinHoodEnvFromVault -TargetEnvFile $target -OverrideDir $VaultDir
            $res | ConvertTo-Json -Compress
        }
    }
}
