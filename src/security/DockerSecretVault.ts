import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  KeyManagementService,
  isWeakOrPlaceholderSecret,
  type MasterSecretRotationResult,
} from './KeyManagementService';

export const DOCKER_VAULT_APP_ID = 'winhood-benchmarking';
export const DOCKER_VAULT_SERVICE_NAME = 'winhood-benchmarking-docker';

export type DockerSecretSlot = 'master' | 'worker';

export type DockerSecretVaultProviderId =
  | 'WINDOWS_DPAPI'
  | 'MACOS_KEYCHAIN'
  | 'LINUX_SECRET_SERVICE'
  | 'MEMORY_TEST';

export interface DockerVaultMetadata {
  schemaVersion: 1;
  appId: string;
  serviceName: string;
  provider: DockerSecretVaultProviderId;
  updatedAt: string;
  slots: Partial<
    Record<
      DockerSecretSlot,
      {
        keyFingerprintId: string;
        updatedAt: string;
      }
    >
  >;
}

export interface SecretVaultProvider {
  readonly providerId: DockerSecretVaultProviderId;
  isAvailable(): boolean;
  getSecret(slot: DockerSecretSlot): string | null;
  storeSecret(slot: DockerSecretSlot, value: string): void;
  getStorageLocation(): string;
}

export interface SecretVerificationOutcome {
  slot: DockerSecretSlot;
  provider: DockerSecretVaultProviderId;
  vaultHasSecret: boolean;
  candidateValid: boolean;
  matches: boolean;
  vaultKeyId: string | null;
  candidateKeyId: string | null;
}

export type StartupReconciliationAction =
  | 'FIRST_INSTALL_GENERATED'
  | 'REUSED_EXISTING_VALID'
  | 'RECOVERED_MISSING_ENV'
  | 'RECOVERED_PLACEHOLDER_ENV'
  | 'RESTORED_DIVERGENT_ENV'
  | 'ADOPTED_EXISTING_ENV_PENDING_VAULT_SYNC'
  | 'RECOVERY_REQUIRED';

export interface StartupReconciliationOptions {
  envFilePath: string;
  volumeHasPersistedKeys: boolean;
  vault: DockerSecretVault;
  defaultPort?: number;
}

export interface StartupReconciliationResult {
  action: StartupReconciliationAction;
  canProceed: boolean;
  provider: DockerSecretVaultProviderId;
  vaultAvailable: boolean;
  shouldPersistVaultAfterHealth: boolean;
  envFilePath: string;
  masterKeyId: string | null;
  workerKeyId: string | null;
  errorCode: string | null;
  messages: string[];
}

export interface DockerStartupFailureDiagnosis {
  fatal: boolean;
  errorCode: string;
  title: string;
  explanation: string;
  recommendedAction: string;
  preservedDataNotice: string;
}

export const SLOT_TO_ENV_KEY: Record<DockerSecretSlot, string> = {
  master: 'WINHOOD_KEYSTORE_MASTER_SECRET',
  worker: 'WINHOOD_SCANNER_WORKER_TOKEN',
};

export function generateCryptographicHexSecret(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('hex');
}

export function computeNonSecretKeyId(slot: DockerSecretSlot, secretValue: string): string {
  const digest = crypto
    .createHmac('sha256', Buffer.from(`${DOCKER_VAULT_APP_ID}:vault-id:${slot}:v1`, 'utf8'))
    .update(secretValue.trim(), 'utf8')
    .digest('hex');
  return `${slot}-${digest.slice(0, 16)}`;
}

export function isValidStrongSecret(value: string | null | undefined): boolean {
  if (!value) return false;
  const trimmed = value.trim();
  return trimmed.length >= 32 && !isWeakOrPlaceholderSecret(trimmed);
}

function constantTimeStringEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}

export function parseEnvFileContent(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.replaceAll('\r\n', '\n').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();
    if (key) out[key] = val;
  }
  return out;
}

export function writeEnvFileAtomically(
  envFilePath: string,
  updates: Record<string, string>,
  defaultPort = 3000
): void {
  const existingLines = fs.existsSync(envFilePath)
    ? fs.readFileSync(envFilePath, 'utf8').replaceAll('\r\n', '\n').split('\n')
    : [
        '# Gerado automaticamente pelo WinHood Docker Secret Vault (nao versione este arquivo)',
        `WINHOOD_PORT=${defaultPort}`,
        'WINHOOD_AUTO_UPDATE_SCANNER_DATABASES=true',
        'WINHOOD_SCANNER_DB_MAX_AGE_DAYS=30',
        'WINHOOD_SONAR_DOCKER_IMAGE=sonarqube:25.1.0.102122-community',
      ];

  const remaining = new Set(Object.keys(updates));
  const outLines: string[] = [];

  for (const line of existingLines) {
    const trimmed = line.trim();
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx > 0 && !trimmed.startsWith('#')) {
      const key = trimmed.slice(0, eqIdx).trim();
      if (remaining.has(key)) {
        outLines.push(`${key}=${updates[key]}`);
        remaining.delete(key);
        continue;
      }
    }
    if (line.length > 0 || outLines.length > 0) {
      outLines.push(line);
    }
  }

  for (const key of remaining) {
    outLines.push(`${key}=${updates[key]}`);
  }

  while (outLines.length > 0 && outLines[outLines.length - 1] === '') {
    outLines.pop();
  }

  fs.mkdirSync(path.dirname(envFilePath), { recursive: true });
  const tmpPath = `${envFilePath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const fd = fs.openSync(tmpPath, 'w', 0o600);
  try {
    fs.writeFileSync(fd, `${outLines.join('\n')}\n`, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, envFilePath);
  try {
    fs.chmodSync(envFilePath, 0o600);
  } catch {
    // Windows ACLs govern file access
  }
}

function resolveWindowsSystemPaths(): { powershellExe: string; icaclsExe: string; safeEnv: NodeJS.ProcessEnv } {
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  const sys32 = path.win32.join(sysRoot, 'System32');
  return {
    powershellExe: path.win32.join(sys32, 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    icaclsExe: path.win32.join(sys32, 'icacls.exe'),
    safeEnv: {
      SystemRoot: sysRoot,
      LOCALAPPDATA: process.env.LOCALAPPDATA || '',
      USERPROFILE: process.env.USERPROFILE || '',
      USERNAME: process.env.USERNAME || '',
      PATH: sys32,
    },
  };
}

export class WindowsDpapiVaultProvider implements SecretVaultProvider {
  public readonly providerId: DockerSecretVaultProviderId = 'WINDOWS_DPAPI';
  private readonly vaultDir: string;

  public constructor(customVaultDir?: string) {
    if (customVaultDir) {
      this.vaultDir = path.resolve(customVaultDir);
    } else if (process.env.WINHOOD_VAULT_DIR && process.env.WINHOOD_VAULT_DIR.trim()) {
      this.vaultDir = path.resolve(process.env.WINHOOD_VAULT_DIR.trim());
    } else {
      const localAppData =
        process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
      this.vaultDir = path.join(localAppData, 'WinHood', 'Docker', 'Secrets');
    }
  }

  public getStorageLocation(): string {
    return this.vaultDir;
  }

  public getSlotFilePath(slot: DockerSecretSlot): string {
    return path.join(this.vaultDir, `${DOCKER_VAULT_APP_ID}.${slot}.dpapi`);
  }

  public getMetadataFilePath(): string {
    return path.join(this.vaultDir, 'metadata.json');
  }

  public isAvailable(): boolean {
    if (process.env.WINHOOD_SIMULATE_DPAPI_UNAVAILABLE === 'true') return false;
    return os.platform() === 'win32';
  }

  private getEntropyBase64(slot: DockerSecretSlot): string {
    return Buffer.from(`${DOCKER_VAULT_APP_ID}:docker-vault:v1:${slot}`, 'utf8').toString('base64');
  }

  private applyRestrictiveAcl(targetPath: string): void {
    const username = (process.env.USERNAME || '').trim();
    if (!username || os.platform() !== 'win32') return;
    const { icaclsExe, safeEnv } = resolveWindowsSystemPaths();
    spawnSync(icaclsExe, [targetPath, '/inheritance:r', '/grant:r', `${username}:(F)`], {
      shell: false,
      encoding: 'utf8',
      timeout: 5000,
      env: safeEnv,
    });
  }

  private updateMetadata(slot: DockerSecretSlot, secretValue: string): void {
    const metaPath = this.getMetadataFilePath();
    let metadata: DockerVaultMetadata = {
      schemaVersion: 1,
      appId: DOCKER_VAULT_APP_ID,
      serviceName: DOCKER_VAULT_SERVICE_NAME,
      provider: 'WINDOWS_DPAPI',
      updatedAt: new Date().toISOString(),
      slots: {},
    };
    if (fs.existsSync(metaPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as DockerVaultMetadata;
        if (parsed && parsed.slots && typeof parsed.slots === 'object') {
          metadata = parsed;
        }
      } catch {
        // Recreate clean metadata
      }
    }
    const now = new Date().toISOString();
    metadata.updatedAt = now;
    metadata.slots[slot] = {
      keyFingerprintId: computeNonSecretKeyId(slot, secretValue),
      updatedAt: now,
    };
    const tmpMeta = `${metaPath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmpMeta, `${JSON.stringify(metadata, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpMeta, metaPath);
    this.applyRestrictiveAcl(metaPath);
  }

  public getSecret(slot: DockerSecretSlot): string | null {
    if (!this.isAvailable()) return null;
    const filePath = this.getSlotFilePath(slot);
    if (!fs.existsSync(filePath)) return null;
    const protectedB64 = fs.readFileSync(filePath, 'utf8').trim();
    if (!protectedB64) return null;

    const entropyB64 = this.getEntropyBase64(slot);
    const ps = [
      'Add-Type -AssemblyName System.Security;',
      '$inB64 = [Console]::In.ReadToEnd().Trim();',
      '$bytes = [Convert]::FromBase64String($inB64);',
      `$entropy = [Convert]::FromBase64String('${entropyB64}');`,
      '$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);',
      '[System.Text.Encoding]::UTF8.GetString($plain)',
    ].join(' ');
    const { powershellExe, safeEnv } = resolveWindowsSystemPaths();
    const res = spawnSync(powershellExe, ['-NoProfile', '-NonInteractive', '-Command', ps], {
      shell: false,
      input: protectedB64,
      encoding: 'utf8',
      timeout: 8000,
      env: safeEnv,
    });
    if (res.status !== 0 || !res.stdout) {
      throw new Error(
        `VAULT_DPAPI_UNPROTECT_FAILED: Falha ao descriptografar o segredo '${slot}' via Windows DPAPI.`
      );
    }
    return res.stdout.trim();
  }

  public storeSecret(slot: DockerSecretSlot, value: string): void {
    if (!this.isAvailable()) {
      throw new Error('VAULT_PROVIDER_UNAVAILABLE: Windows DPAPI indisponível neste ambiente.');
    }
    fs.mkdirSync(this.vaultDir, { recursive: true, mode: 0o700 });
    this.applyRestrictiveAcl(this.vaultDir);

    const entropyB64 = this.getEntropyBase64(slot);
    const ps = [
      'Add-Type -AssemblyName System.Security;',
      '$plainStr = [Console]::In.ReadToEnd().Trim();',
      '$plain = [System.Text.Encoding]::UTF8.GetBytes($plainStr);',
      `$entropy = [Convert]::FromBase64String('${entropyB64}');`,
      '$prot = [System.Security.Cryptography.ProtectedData]::Protect($plain, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);',
      '[Convert]::ToBase64String($prot)',
    ].join(' ');
    const { powershellExe, safeEnv } = resolveWindowsSystemPaths();
    const res = spawnSync(powershellExe, ['-NoProfile', '-NonInteractive', '-Command', ps], {
      shell: false,
      input: value.trim(),
      encoding: 'utf8',
      timeout: 8000,
      env: safeEnv,
    });
    if (res.status !== 0 || !res.stdout || !res.stdout.trim()) {
      throw new Error(`VAULT_DPAPI_PROTECT_FAILED: Falha ao proteger segredo '${slot}' via Windows DPAPI.`);
    }

    const filePath = this.getSlotFilePath(slot);
    const tmpPath = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmpPath, `${res.stdout.trim()}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
    this.applyRestrictiveAcl(filePath);
    this.updateMetadata(slot, value.trim());
  }
}

export class MacosKeychainVaultProvider implements SecretVaultProvider {
  public readonly providerId: DockerSecretVaultProviderId = 'MACOS_KEYCHAIN';
  private readonly securityBin = '/usr/bin/security';

  public getStorageLocation(): string {
    return `macOS Keychain (service=${DOCKER_VAULT_SERVICE_NAME})`;
  }

  public isAvailable(): boolean {
    if (process.env.WINHOOD_SIMULATE_KEYRING_UNAVAILABLE === 'true') return false;
    return os.platform() === 'darwin' && fs.existsSync(this.securityBin);
  }

  private getAccountName(slot: DockerSecretSlot): string {
    return `${DOCKER_VAULT_APP_ID}.${slot}`;
  }

  public getSecret(slot: DockerSecretSlot): string | null {
    if (!this.isAvailable()) return null;
    const res = spawnSync(
      this.securityBin,
      ['find-generic-password', '-s', DOCKER_VAULT_SERVICE_NAME, '-a', this.getAccountName(slot), '-w'],
      { shell: false, encoding: 'utf8', timeout: 5000 }
    );
    if (res.status !== 0 || !res.stdout) return null;
    const trimmed = res.stdout.trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  public storeSecret(slot: DockerSecretSlot, value: string): void {
    if (!this.isAvailable()) {
      throw new Error('VAULT_PROVIDER_UNAVAILABLE: macOS Keychain (/usr/bin/security) indisponível.');
    }
    const clean = value.trim();
    if (!/^[A-Za-z0-9._-]+$/.test(clean)) {
      throw new Error('VAULT_INVALID_SECRET_CHARSET: Segredo contém caracteres inválidos para armazenamento no Keychain.');
    }
    const interactiveCmd = `add-generic-password -U -s "${DOCKER_VAULT_SERVICE_NAME}" -a "${this.getAccountName(slot)}" -l "WinHood Benchmarking Docker (${slot})" -w "${clean}"\n`;
    const res = spawnSync(this.securityBin, ['-i'], {
      shell: false,
      input: interactiveCmd,
      encoding: 'utf8',
      timeout: 5000,
    });
    if (res.status !== 0) {
      throw new Error(`VAULT_KEYCHAIN_STORE_FAILED: Falha ao gravar segredo '${slot}' no macOS Keychain.`);
    }
  }
}

export class LinuxSecretServiceVaultProvider implements SecretVaultProvider {
  public readonly providerId: DockerSecretVaultProviderId = 'LINUX_SECRET_SERVICE';

  private resolveSecretToolPath(): string | null {
    const candidates = ['/usr/bin/secret-tool', '/bin/secret-tool', '/usr/local/bin/secret-tool'];
    return candidates.find((p) => fs.existsSync(p)) ?? null;
  }

  public getStorageLocation(): string {
    return `Linux Secret Service (application=${DOCKER_VAULT_APP_ID}, service=${DOCKER_VAULT_SERVICE_NAME})`;
  }

  public isAvailable(): boolean {
    if (process.env.WINHOOD_SIMULATE_KEYRING_UNAVAILABLE === 'true') return false;
    if (os.platform() !== 'linux') return false;
    if (!process.env.DBUS_SESSION_BUS_ADDRESS) return false;
    return this.resolveSecretToolPath() !== null;
  }

  private getSafeEnv(): NodeJS.ProcessEnv {
    return {
      ...process.env,
      PATH: '/usr/bin:/bin:/usr/local/bin',
    };
  }

  public getSecret(slot: DockerSecretSlot): string | null {
    const bin = this.resolveSecretToolPath();
    if (!bin || !this.isAvailable()) return null;
    const res = spawnSync(
      bin,
      [
        'lookup',
        'application',
        DOCKER_VAULT_APP_ID,
        'service',
        DOCKER_VAULT_SERVICE_NAME,
        'account',
        `${DOCKER_VAULT_APP_ID}.${slot}`,
      ],
      { shell: false, encoding: 'utf8', timeout: 5000, env: this.getSafeEnv() }
    );
    if (res.status !== 0 || !res.stdout) return null;
    const trimmed = res.stdout.trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  public storeSecret(slot: DockerSecretSlot, value: string): void {
    const bin = this.resolveSecretToolPath();
    if (!bin || !this.isAvailable()) {
      throw new Error(
        'VAULT_PROVIDER_UNAVAILABLE: Linux Secret Service (secret-tool + DBUS_SESSION_BUS_ADDRESS) indisponível. Os segredos nunca são gravados em texto aberto dentro do volume Docker.'
      );
    }
    const res = spawnSync(
      bin,
      [
        'store',
        `--label=WinHood Benchmarking Docker (${slot})`,
        'application',
        DOCKER_VAULT_APP_ID,
        'service',
        DOCKER_VAULT_SERVICE_NAME,
        'account',
        `${DOCKER_VAULT_APP_ID}.${slot}`,
      ],
      {
        shell: false,
        input: value.trim(),
        encoding: 'utf8',
        timeout: 5000,
        env: this.getSafeEnv(),
      }
    );
    if (res.status !== 0) {
      throw new Error(`VAULT_SECRET_SERVICE_STORE_FAILED: Falha ao gravar segredo '${slot}' no Secret Service.`);
    }
  }
}

export class InMemoryTestVaultProvider implements SecretVaultProvider {
  public readonly providerId: DockerSecretVaultProviderId = 'MEMORY_TEST';
  private readonly secrets = new Map<DockerSecretSlot, string>();
  private available: boolean;

  public constructor(options?: { available?: boolean; initialSecrets?: Partial<Record<DockerSecretSlot, string>> }) {
    this.available = options?.available ?? true;
    if (options?.initialSecrets?.master) {
      this.secrets.set('master', options.initialSecrets.master);
    }
    if (options?.initialSecrets?.worker) {
      this.secrets.set('worker', options.initialSecrets.worker);
    }
  }

  public setAvailable(available: boolean): void {
    this.available = available;
  }

  public isAvailable(): boolean {
    return this.available;
  }

  public getStorageLocation(): string {
    return 'memory://winhood-test-secret-vault';
  }

  public getSecret(slot: DockerSecretSlot): string | null {
    if (!this.available) return null;
    return this.secrets.get(slot) ?? null;
  }

  public storeSecret(slot: DockerSecretSlot, value: string): void {
    if (!this.available) {
      throw new Error('VAULT_PROVIDER_UNAVAILABLE: Provedor de cofre indisponível.');
    }
    this.secrets.set(slot, value.trim());
  }
}

export function createHostSecretVaultProvider(customVaultDir?: string): SecretVaultProvider {
  const platform = os.platform();
  if (platform === 'win32') {
    return new WindowsDpapiVaultProvider(customVaultDir);
  }
  if (platform === 'darwin') {
    return new MacosKeychainVaultProvider();
  }
  return new LinuxSecretServiceVaultProvider();
}

export class DockerSecretVault {
  private readonly provider: SecretVaultProvider;

  public constructor(provider?: SecretVaultProvider) {
    this.provider = provider ?? createHostSecretVaultProvider();
  }

  public getProviderId(): DockerSecretVaultProviderId {
    return this.provider.providerId;
  }

  public getStorageLocation(): string {
    return this.provider.getStorageLocation();
  }

  public isAvailable(): boolean {
    return this.provider.isAvailable();
  }

  public get(slot: DockerSecretSlot): string | null {
    if (!this.provider.isAvailable()) return null;
    const val = this.provider.getSecret(slot);
    if (!val || !isValidStrongSecret(val)) return null;
    return val.trim();
  }

  public store(slot: DockerSecretSlot, value: string, options?: { allowOverwrite?: boolean }): { keyId: string; updated: boolean } {
    if (!this.provider.isAvailable()) {
      throw new Error(
        `VAULT_PROVIDER_UNAVAILABLE: Provedor seguro do host (${this.provider.providerId}) indisponível.`
      );
    }
    const clean = (value || '').trim();
    if (!isValidStrongSecret(clean)) {
      throw new Error(
        `VAULT_WEAK_OR_PLACEHOLDER_SECRET: O segredo '${slot}' deve ter no mínimo 32 caracteres de alta entropia e não pode ser um placeholder.`
      );
    }

    const otherSlot: DockerSecretSlot = slot === 'master' ? 'worker' : 'master';
    const otherSecret = this.provider.getSecret(otherSlot);
    if (otherSecret && constantTimeStringEqual(otherSecret.trim(), clean)) {
      throw new Error(
        'VAULT_SECRET_DOMAIN_VIOLATION: WINHOOD_KEYSTORE_MASTER_SECRET e WINHOOD_SCANNER_WORKER_TOKEN nunca podem ter o mesmo valor.'
      );
    }

    const existing = this.provider.getSecret(slot);
    if (existing && isValidStrongSecret(existing)) {
      if (constantTimeStringEqual(existing.trim(), clean)) {
        return { keyId: computeNonSecretKeyId(slot, clean), updated: false };
      }
      if (!options?.allowOverwrite) {
        throw new Error(
          `VAULT_OVERWRITE_BLOCKED: Já existe um segredo '${slot}' registrado no cofre (${computeNonSecretKeyId(slot, existing)}). Sobrescrita exige rotação controlada explícita.`
        );
      }
    }

    this.provider.storeSecret(slot, clean);
    return { keyId: computeNonSecretKeyId(slot, clean), updated: true };
  }

  public verify(slot: DockerSecretSlot, candidateValue: string | null | undefined): SecretVerificationOutcome {
    const stored = this.get(slot);
    const candidate = (candidateValue || '').trim();
    const candidateValid = isValidStrongSecret(candidate);
    const matches = Boolean(stored && candidateValid && constantTimeStringEqual(stored, candidate));
    return {
      slot,
      provider: this.provider.providerId,
      vaultHasSecret: Boolean(stored),
      candidateValid,
      matches,
      vaultKeyId: stored ? computeNonSecretKeyId(slot, stored) : null,
      candidateKeyId: candidateValid ? computeNonSecretKeyId(slot, candidate) : null,
    };
  }

  public restoreEnvFile(
    envFilePath: string,
    options?: { defaultPort?: number; fallbackWorkerSecret?: string }
  ): { restored: boolean; masterKeyId: string; workerKeyId: string } {
    const master = this.get('master');
    if (!master) {
      throw new Error(
        'SECRET_RECOVERY_REQUIRED: WINHOOD_KEYSTORE_MASTER_SECRET não encontrado no cofre seguro do host.'
      );
    }
    let worker = this.get('worker');
    if (!worker) {
      const candidateWorker = options?.fallbackWorkerSecret?.trim();
      worker =
        candidateWorker && isValidStrongSecret(candidateWorker) && candidateWorker !== master
          ? candidateWorker
          : generateCryptographicHexSecret(32);
    }
    writeEnvFileAtomically(
      envFilePath,
      {
        WINHOOD_KEYSTORE_MASTER_SECRET: master,
        WINHOOD_SCANNER_WORKER_TOKEN: worker,
      },
      options?.defaultPort ?? 3000
    );
    return {
      restored: true,
      masterKeyId: computeNonSecretKeyId('master', master),
      workerKeyId: computeNonSecretKeyId('worker', worker),
    };
  }

  public rotateMasterSecretWithVault(options: {
    storePath?: string;
    envFilePath?: string;
    currentMasterSecret?: string;
    newMasterSecret?: string;
    backupBaseDir?: string;
  }): MasterSecretRotationResult & { vaultUpdated: boolean; envUpdated: boolean } {
    const currentFromVault = this.get('master');
    const currentSecret = (options.currentMasterSecret || currentFromVault || '').trim();
    if (!isValidStrongSecret(currentSecret)) {
      throw new Error(
        'KEYSTORE_ROTATION_CURRENT_SECRET_UNAVAILABLE: Segredo atual ausente no cofre e não fornecido para rotação.'
      );
    }

    const rotated = KeyManagementService.rotateMasterSecret({
      currentMasterSecret: currentSecret,
      newMasterSecret: options.newMasterSecret,
      storePath: options.storePath,
      backupBaseDir: options.backupBaseDir,
    });

    let vaultUpdated = false;
    let envUpdated = false;
    try {
      if (this.isAvailable()) {
        this.store('master', rotated.newMasterSecret, { allowOverwrite: true });
        vaultUpdated = true;
      }
      if (options.envFilePath) {
        writeEnvFileAtomically(options.envFilePath, {
          WINHOOD_KEYSTORE_MASTER_SECRET: rotated.newMasterSecret,
        });
        envUpdated = true;
      }
    } catch (err: unknown) {
      // Roll back vault if env write failed after vault update
      if (vaultUpdated && currentFromVault) {
        try {
          this.store('master', currentFromVault, { allowOverwrite: true });
        } catch {
          // Best-effort rollback of vault entry
        }
      }
      throw err;
    }

    return {
      ...rotated,
      vaultUpdated,
      envUpdated,
    };
  }
}

function resolveWorkerSecretForEnv(
  vaultWorker: string | null,
  envWorker: string,
  masterSecret: string
): { value: string; needsVaultPersist: boolean } {
  if (vaultWorker && isValidStrongSecret(vaultWorker) && vaultWorker !== masterSecret) {
    return { value: vaultWorker, needsVaultPersist: false };
  }
  if (isValidStrongSecret(envWorker) && envWorker !== masterSecret) {
    return { value: envWorker, needsVaultPersist: true };
  }
  let generated = generateCryptographicHexSecret(32);
  while (generated === masterSecret) {
    generated = generateCryptographicHexSecret(32);
  }
  return { value: generated, needsVaultPersist: true };
}

function reconcileWithVaultMaster(params: {
  envFilePath: string;
  envExists: boolean;
  rawEnvMaster: string;
  rawEnvWorker: string;
  envMasterValid: boolean;
  envMasterIsPlaceholder: boolean;
  vaultMaster: string;
  vaultWorker: string | null;
  provider: DockerSecretVaultProviderId;
  vaultAvailable: boolean;
  defaultPort: number;
}): StartupReconciliationResult {
  const {
    envFilePath,
    envExists,
    rawEnvMaster,
    rawEnvWorker,
    envMasterValid,
    envMasterIsPlaceholder,
    vaultMaster,
    vaultWorker,
    provider,
    vaultAvailable,
    defaultPort,
  } = params;
  const workerChoice = resolveWorkerSecretForEnv(vaultWorker, rawEnvWorker, vaultMaster);
  const workerMatchesEnv =
    isValidStrongSecret(rawEnvWorker) && constantTimeStringEqual(rawEnvWorker, workerChoice.value);

  if (envExists && envMasterValid && constantTimeStringEqual(rawEnvMaster, vaultMaster) && workerMatchesEnv) {
    return {
      action: 'REUSED_EXISTING_VALID',
      canProceed: true,
      provider,
      vaultAvailable,
      shouldPersistVaultAfterHealth: workerChoice.needsVaultPersist && vaultAvailable,
      envFilePath,
      masterKeyId: computeNonSecretKeyId('master', vaultMaster),
      workerKeyId: computeNonSecretKeyId('worker', workerChoice.value),
      errorCode: null,
      messages: [
        'Segredos em .env.docker correspondem ao cofre seguro do host; reutilizando instalação sem regenerar chaves.',
      ],
    };
  }

  writeEnvFileAtomically(
    envFilePath,
    {
      WINHOOD_KEYSTORE_MASTER_SECRET: vaultMaster,
      WINHOOD_SCANNER_WORKER_TOKEN: workerChoice.value,
    },
    defaultPort
  );

  let action: StartupReconciliationAction = 'RESTORED_DIVERGENT_ENV';
  let detail =
    'Divergência detectada entre .env.docker e o cofre seguro; segredo canônico restaurado sem alterar o volume persistido.';
  if (!envExists || !rawEnvMaster) {
    action = 'RECOVERED_MISSING_ENV';
    detail = '.env.docker ausente; segredos originais recuperados do cofre seguro do host.';
  } else if (envMasterIsPlaceholder) {
    action = 'RECOVERED_PLACEHOLDER_ENV';
    detail = 'Placeholders detectados em .env.docker; segredos originais restaurados do cofre seguro do host.';
  }

  return {
    action,
    canProceed: true,
    provider,
    vaultAvailable,
    shouldPersistVaultAfterHealth: workerChoice.needsVaultPersist && vaultAvailable,
    envFilePath,
    masterKeyId: computeNonSecretKeyId('master', vaultMaster),
    workerKeyId: computeNonSecretKeyId('worker', workerChoice.value),
    errorCode: null,
    messages: [detail],
  };
}

function reconcilePersistedVolumeWithoutVault(params: {
  envFilePath: string;
  envExists: boolean;
  rawEnvMaster: string;
  rawEnvWorker: string;
  envMasterValid: boolean;
  provider: DockerSecretVaultProviderId;
  vaultAvailable: boolean;
  defaultPort: number;
}): StartupReconciliationResult {
  const { envFilePath, envExists, rawEnvMaster, rawEnvWorker, envMasterValid, provider, vaultAvailable, defaultPort } =
    params;
  if (envExists && envMasterValid) {
    const workerChoice = resolveWorkerSecretForEnv(null, rawEnvWorker, rawEnvMaster);
    if (!isValidStrongSecret(rawEnvWorker) || rawEnvWorker === rawEnvMaster) {
      writeEnvFileAtomically(envFilePath, { WINHOOD_SCANNER_WORKER_TOKEN: workerChoice.value }, defaultPort);
    }
    return {
      action: 'ADOPTED_EXISTING_ENV_PENDING_VAULT_SYNC',
      canProceed: true,
      provider,
      vaultAvailable,
      shouldPersistVaultAfterHealth: vaultAvailable,
      envFilePath,
      masterKeyId: computeNonSecretKeyId('master', rawEnvMaster),
      workerKeyId: computeNonSecretKeyId('worker', workerChoice.value),
      errorCode: null,
      messages: [
        'Volume persistido e .env.docker válido encontrados sem cópia no cofre; sincronização no cofre ocorrerá somente após validação de integridade do backend.',
      ],
    };
  }

  return {
    action: 'RECOVERY_REQUIRED',
    canProceed: false,
    provider,
    vaultAvailable,
    shouldPersistVaultAfterHealth: false,
    envFilePath,
    masterKeyId: null,
    workerKeyId: null,
    errorCode: 'SECRET_RECOVERY_REQUIRED',
    messages: [
      'A instalação existente possui dados criptográficos persistidos (/data/winhood/keys), mas o segredo original não foi localizado em .env.docker nem no cofre seguro do host.',
      'Os dados foram preservados. Nenhum volume foi removido e nenhuma nova chave mestra foi gerada.',
    ],
  };
}

function reconcileFirstInstallation(params: {
  envFilePath: string;
  envExists: boolean;
  rawEnvMaster: string;
  rawEnvWorker: string;
  envMasterValid: boolean;
  provider: DockerSecretVaultProviderId;
  vaultAvailable: boolean;
  defaultPort: number;
}): StartupReconciliationResult {
  const { envFilePath, envExists, rawEnvMaster, rawEnvWorker, envMasterValid, provider, vaultAvailable, defaultPort } =
    params;
  const masterSecret = envMasterValid ? rawEnvMaster : generateCryptographicHexSecret(32);
  const workerChoice = resolveWorkerSecretForEnv(null, rawEnvWorker, masterSecret);
  const needsEnvWrite =
    !envExists || !envMasterValid || !isValidStrongSecret(rawEnvWorker) || rawEnvWorker === masterSecret;
  if (needsEnvWrite) {
    writeEnvFileAtomically(
      envFilePath,
      {
        WINHOOD_KEYSTORE_MASTER_SECRET: masterSecret,
        WINHOOD_SCANNER_WORKER_TOKEN: workerChoice.value,
      },
      defaultPort
    );
  }
  return {
    action: 'FIRST_INSTALL_GENERATED',
    canProceed: true,
    provider,
    vaultAvailable,
    shouldPersistVaultAfterHealth: vaultAvailable,
    envFilePath,
    masterKeyId: computeNonSecretKeyId('master', masterSecret),
    workerKeyId: computeNonSecretKeyId('worker', workerChoice.value),
    errorCode: null,
    messages: [
      'Primeira inicialização detectada: segredos criptográficos de 32 bytes preparados; persistência no cofre seguro ocorrerá após validação do healthcheck.',
    ],
  };
}

/**
 * Deterministic startup secret reconciliation matrix (Sections 3 & 4).
 * Never generates a new WINHOOD_KEYSTORE_MASTER_SECRET when a persisted volume already exists.
 */
export function reconcileDockerStartupSecrets(
  options: StartupReconciliationOptions
): StartupReconciliationResult {
  const { envFilePath, volumeHasPersistedKeys, vault, defaultPort = 3000 } = options;
  const provider = vault.getProviderId();
  const vaultAvailable = vault.isAvailable();
  const vaultMaster = vaultAvailable ? vault.get('master') : null;
  const vaultWorker = vaultAvailable ? vault.get('worker') : null;

  const envExists = fs.existsSync(envFilePath);
  const envMap = envExists ? parseEnvFileContent(fs.readFileSync(envFilePath, 'utf8')) : {};
  const rawEnvMaster = (envMap.WINHOOD_KEYSTORE_MASTER_SECRET || '').trim();
  const rawEnvWorker = (envMap.WINHOOD_SCANNER_WORKER_TOKEN || '').trim();
  const envMasterValid = isValidStrongSecret(rawEnvMaster);
  const envMasterIsPlaceholder = rawEnvMaster.length > 0 && isWeakOrPlaceholderSecret(rawEnvMaster);

  if (vaultMaster) {
    return reconcileWithVaultMaster({
      envFilePath,
      envExists,
      rawEnvMaster,
      rawEnvWorker,
      envMasterValid,
      envMasterIsPlaceholder,
      vaultMaster,
      vaultWorker,
      provider,
      vaultAvailable,
      defaultPort,
    });
  }

  if (volumeHasPersistedKeys) {
    return reconcilePersistedVolumeWithoutVault({
      envFilePath,
      envExists,
      rawEnvMaster,
      rawEnvWorker,
      envMasterValid,
      provider,
      vaultAvailable,
      defaultPort,
    });
  }

  return reconcileFirstInstallation({
    envFilePath,
    envExists,
    rawEnvMaster,
    rawEnvWorker,
    envMasterValid,
    provider,
    vaultAvailable,
    defaultPort,
  });
}

const KNOWN_FATAL_PATTERNS: Array<{
  code: string;
  title: string;
  explanation: string;
  recommendedAction: string;
}> = [
  {
    code: 'TRUST_STORE_SECRET_MISMATCH',
    title: 'Incompatibilidade de segredo com o Trust Store persistido',
    explanation:
      'O WINHOOD_KEYSTORE_MASTER_SECRET atual não corresponde à chave usada na assinatura HMAC do trust-store.json persistido no volume winhood_data.',
    recommendedAction:
      'Restaure o segredo original no cofre seguro do host ou forneça o segredo original em .env.docker antes de iniciar. Para trocar o segredo de forma segura, use a rotação controlada (-RotateKeystoreSecret / --rotate-keystore-secret).',
  },
  {
    code: 'TRUST_STORE_INTEGRITY_VIOLATION',
    title: 'Falha de integridade HMAC do Trust Store',
    explanation:
      'A assinatura HMAC-SHA256 de /data/winhood/keys/trust-store.json falhou na validação (possível adulteração do arquivo ou Trust Store legado aberto com segredo divergente).',
    recommendedAction:
      'Verifique se o segredo original do cofre está em uso e inspecione os backups em /data/winhood/keys/backups/. Não exclua o volume sem auditoria.',
  },
  {
    code: 'TRUST_STORE_CORRUPTED',
    title: 'Arquivo trust-store.json corrompido',
    explanation: 'O arquivo /data/winhood/keys/trust-store.json não contém JSON válido.',
    recommendedAction: 'Inspecione o volume winhood_data e restaure o último snapshot íntegro de backup.',
  },
  {
    code: 'KEYSTORE_INTEGRITY_VIOLATION',
    title: 'Falha de checksum SHA-256 do Keystore',
    explanation: 'O checksum de /data/winhood/keys/keystore.json não confere com keystore.json.sha256.',
    recommendedAction: 'Preservar o volume para perícia e restaurar a partir de um backup íntegro.',
  },
  {
    code: 'KEYSTORE_PRODUCTION_PROVIDER_REQUIRED',
    title: 'Segredo mestre de produção ausente',
    explanation:
      'O backend em PRODUCTION_SECURE exige WINHOOD_KEYSTORE_MASTER_SECRET válido (>= 32 caracteres) e recusa fallback inseguro.',
    recommendedAction:
      'Execute scripts/docker-up.ps1 ou scripts/docker-up.sh para recuperar o segredo do cofre do host.',
  },
  {
    code: 'KEYSTORE_KEK_CORRUPTED',
    title: 'Material KEK local corrompido',
    explanation: 'O arquivo KEK auxiliar do keystore encontra-se truncado ou corrompido.',
    recommendedAction: 'Restaure o diretório /data/winhood/keys a partir de um backup íntegro.',
  },
  {
    code: 'KEYSTORE_WEAK_OR_PLACEHOLDER_SECRET',
    title: 'Segredo placeholder ou de baixa entropia rejeitado',
    explanation:
      'WINHOOD_KEYSTORE_MASTER_SECRET contém um valor de exemplo (replace-with-*) ou entropia insuficiente.',
    recommendedAction:
      'Execute scripts/docker-up.ps1 ou scripts/docker-up.sh para restaurar o segredo real do cofre do host.',
  },
  {
    code: 'KEYSTORE_SECRET_DOMAIN_VIOLATION',
    title: 'Violação de separação de domínios de segredos',
    explanation:
      'WINHOOD_KEYSTORE_MASTER_SECRET não pode ser igual a WINHOOD_SCANNER_WORKER_TOKEN nem a segredos de outros domínios.',
    recommendedAction: 'Garanta segredos independentes no cofre do host e em .env.docker.',
  },
  {
    code: 'KEYSTORE_GCM_AUTH_FAILED',
    title: 'Falha de autenticação AES-256-GCM ao abrir o Keystore',
    explanation:
      'A DEK do keystore não pôde ser descriptografada com o WINHOOD_KEYSTORE_MASTER_SECRET fornecido.',
    recommendedAction:
      'A recuperação dos dados criptografados exige o WINHOOD_KEYSTORE_MASTER_SECRET original.',
  },
  {
    code: 'KEYSTORE_ROLLBACK_DETECTED',
    title: 'Rollback da sequência monotônica do Keystore detectado',
    explanation:
      'A versão persistida de keystore.json possui sequência monotônica menor que keystore.json.seq.',
    recommendedAction: 'Verifique restaurações parciais do volume winhood_data antes de prosseguir.',
  },
];

export function classifyDockerStartupFailure(logsText: string): DockerStartupFailureDiagnosis | null {
  if (!logsText) return null;
  for (const item of KNOWN_FATAL_PATTERNS) {
    if (logsText.includes(item.code)) {
      return {
        fatal: true,
        errorCode: item.code,
        title: item.title,
        explanation: item.explanation,
        recommendedAction: item.recommendedAction,
        preservedDataNotice:
          'Os dados persistidos no volume winhood_data (/data/winhood/keys e backups) foram preservados intactos. Nenhum volume foi removido ou reinicializado.',
      };
    }
  }
  return null;
}
