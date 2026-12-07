import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { KeyManagementService } from './KeyManagementService';
import {
  DockerSecretVault,
  classifyDockerStartupFailure,
  reconcileDockerStartupSecrets,
  type DockerSecretSlot,
  type SecretVaultProvider,
} from './DockerSecretVault';

export interface KeystoreToolIo {
  stdinText?: string;
  vaultProvider?: SecretVaultProvider;
}

export interface KeystoreToolResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

function parseArgValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  const prefix = `${flag}=`;
  const hit = args.find((a) => a.startsWith(prefix));
  return hit ? hit.slice(prefix.length) : undefined;
}

function readStdinUtf8(io?: KeystoreToolIo): string {
  if (io?.stdinText !== undefined) return io.stdinText;
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function parseSlot(raw: string | undefined): DockerSecretSlot {
  if (raw === 'master' || raw === 'worker') return raw;
  throw new Error(`INVALID_SLOT: Slot inválido '${raw ?? ''}'. Use 'master' ou 'worker'.`);
}

function handleVerifyCommand(args: string[]): KeystoreToolResult {
  const dataDir = parseArgValue(args, '--data-dir') || process.env.WINHOOD_DATA_DIR || '/data/winhood';
  const customPath = parseArgValue(args, '--keystore-path') || path.join(dataDir, 'keys', 'keystore.json');
  const recoveredFlag = args.includes('--recovered-from-vault');
  const report = KeyManagementService.verifyExistingKeystore({
    customPath,
    secretRecoveredFromVault: recoveredFlag,
  });
  return {
    exitCode: report.canProceed ? 0 : 2,
    stdout: `${JSON.stringify(report, null, 2)}\n`,
    stderr: '',
  };
}

function handleRotateMasterSecretCommand(args: string[], io?: KeystoreToolIo): KeystoreToolResult {
  const dataDir = parseArgValue(args, '--data-dir') || process.env.WINHOOD_DATA_DIR || '/data/winhood';
  const storePath = parseArgValue(args, '--keystore-path') || path.join(dataDir, 'keys', 'keystore.json');
  const stdinText = readStdinUtf8(io).trim();
  if (!stdinText) {
    throw new Error('ROTATION_STDIN_REQUIRED: Forneça JSON { currentMasterSecret, newMasterSecret? } via stdin.');
  }
  const payload = JSON.parse(stdinText) as {
    currentMasterSecret?: string;
    newMasterSecret?: string;
    backupBaseDir?: string;
  };
  const result = KeyManagementService.rotateMasterSecret({
    currentMasterSecret: payload.currentMasterSecret || '',
    newMasterSecret: payload.newMasterSecret,
    storePath,
    backupBaseDir: payload.backupBaseDir,
  });
  return {
    exitCode: 0,
    stdout: `${JSON.stringify(
      {
        rotated: result.rotated,
        storePath: result.storePath,
        trustStorePath: result.trustStorePath,
        backupDir: result.backupDir,
        previousIntegrityKeyId: result.previousIntegrityKeyId,
        newIntegrityKeyId: result.newIntegrityKeyId,
        monotonicSequence: result.monotonicSequence,
        verifiedAfterRotation: result.verifiedAfterRotation,
      },
      null,
      2
    )}\n`,
    stderr: '',
  };
}

type VaultSubcommandHandler = (vault: DockerSecretVault, args: string[], io?: KeystoreToolIo) => KeystoreToolResult;

const VAULT_SUBCOMMANDS: Record<string, VaultSubcommandHandler> = {
  status: (vault) => ({
    exitCode: 0,
    stdout: `${JSON.stringify({
      provider: vault.getProviderId(),
      available: vault.isAvailable(),
      location: vault.getStorageLocation(),
      hasMaster: Boolean(vault.get('master')),
      hasWorker: Boolean(vault.get('worker')),
    })}\n`,
    stderr: '',
  }),
  get: (vault, args) => {
    const slot = parseSlot(parseArgValue(args, '--slot') || args[1]);
    const val = vault.get(slot);
    return val ? { exitCode: 0, stdout: val, stderr: '' } : { exitCode: 3, stdout: '', stderr: '' };
  },
  store: (vault, args, io) => {
    const slot = parseSlot(parseArgValue(args, '--slot') || args[1]);
    const allowOverwrite = args.includes('--allow-overwrite');
    const res = vault.store(slot, readStdinUtf8(io).trim(), { allowOverwrite });
    return { exitCode: 0, stdout: `${JSON.stringify(res)}\n`, stderr: '' };
  },
  verify: (vault, args, io) => {
    const slot = parseSlot(parseArgValue(args, '--slot') || args[1]);
    const res = vault.verify(slot, readStdinUtf8(io).trim());
    return { exitCode: res.matches ? 0 : 2, stdout: `${JSON.stringify(res)}\n`, stderr: '' };
  },
  restore: (vault, args) => {
    const envFilePath = parseArgValue(args, '--env-file') || path.resolve(process.cwd(), '.env.docker');
    const portRaw = parseArgValue(args, '--port');
    const defaultPort = portRaw ? Number.parseInt(portRaw, 10) : 3000;
    const res = vault.restoreEnvFile(envFilePath, {
      defaultPort: Number.isFinite(defaultPort) ? defaultPort : 3000,
    });
    return { exitCode: 0, stdout: `${JSON.stringify(res)}\n`, stderr: '' };
  },
  reconcile: (vault, args) => {
    const envFilePath = parseArgValue(args, '--env-file') || path.resolve(process.cwd(), '.env.docker');
    const volumeHasPersistedKeys = args.includes('--volume-has-keys');
    const res = reconcileDockerStartupSecrets({ envFilePath, volumeHasPersistedKeys, vault });
    return { exitCode: res.canProceed ? 0 : 2, stdout: `${JSON.stringify(res)}\n`, stderr: '' };
  },
  'diagnose-logs': (_vault, _args, io) => {
    const diagnosis = classifyDockerStartupFailure(readStdinUtf8(io));
    return { exitCode: diagnosis ? 0 : 1, stdout: `${JSON.stringify(diagnosis)}\n`, stderr: '' };
  },
};

function handleVaultCommand(args: string[], io?: KeystoreToolIo): KeystoreToolResult {
  const subcommand = (args[0] || '').toLowerCase();
  const handler = VAULT_SUBCOMMANDS[subcommand];
  if (!handler) {
    throw new Error(
      `UNKNOWN_VAULT_COMMAND: Subcomando desconhecido '${subcommand}'. Use status, get, store, verify, restore, reconcile ou diagnose-logs.`
    );
  }
  return handler(new DockerSecretVault(io?.vaultProvider), args, io);
}

export function runKeystoreToolCli(argv: string[], io?: KeystoreToolIo): KeystoreToolResult {
  try {
    const cmd = (argv[0] || '').toLowerCase();
    if (cmd === 'verify') {
      return handleVerifyCommand(argv.slice(1));
    }
    if (cmd === 'rotate-master-secret') {
      return handleRotateMasterSecretCommand(argv.slice(1), io);
    }
    if (cmd === 'vault') {
      return handleVaultCommand(argv.slice(1), io);
    }
    return {
      exitCode: 2,
      stdout: '',
      stderr:
        'Uso: keystore-tool <verify | rotate-master-secret | vault <status|get|store|verify|restore|reconcile|diagnose-logs>>\n',
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { exitCode: 1, stdout: '', stderr: `${msg}\n` };
  }
}

const isEntrypoint =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntrypoint) {
  const res = runKeystoreToolCli(process.argv.slice(2));
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exit(res.exitCode);
}
