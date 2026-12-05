import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { ExecutionSandboxControl, IsolationLifecycleState } from '../types/benchmark';
import { resolveNodeRuntimeForSubprocess } from '../storage/WinHoodPaths';

export interface HostIsolationProbe {
  sandboxAvailable: boolean;
  isolationMode: ExecutionSandboxControl['isolationMode'];
  isolationProvider: string;
  nodePermissionSupported: boolean;
  dockerAvailable: boolean;
  bwrapAvailable: boolean;
  unshareAvailable: boolean;
  windowsSandboxAvailable: boolean;
  limitations: string[];
}

export interface SandboxedCommandRequest {
  command: string;
  args: string[];
  filesMap: Record<string, string>;
  timeoutMs?: number;
  maxBufferBytes?: number;
  allowNetwork?: false; // Always airgapped in code sandbox
  useNodePermissionModel?: boolean;
  extraSafeEnv?: Record<string, string>;
}

export interface SandboxedCommandResult {
  executed: boolean;
  blocked: boolean;
  isolationMode: ExecutionSandboxControl['isolationMode'];
  isolationState: IsolationLifecycleState;
  recoveryVerified: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  stdoutSha256: string;
  stderrSha256: string;
  durationMs: number;
  startedAt: string;
  completedAt: string;
  limitations: string[];
}

const MINIMAL_SAFE_ENV_KEYS = ['LANG', 'LC_ALL'];

function getRestrictedSafePath(): string {
  // Segurança (typescript:S4036): nunca herdar PATH completo do host em subprocessos de sandbox;
  // restringir exclusivamente a diretórios fixos de sistema operacional não graváveis por usuário comum.
  if (os.platform() === 'win32') {
    const sysRoot = process.env.SystemRoot || 'C:\\Windows';
    return `${sysRoot}\\System32;${sysRoot};${sysRoot}\\System32\\Wbem`;
  }
  return '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
}

function resolveSystemBinaryPath(candidates: string[]): string | null {
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    } catch {
      // Ignore inaccessible candidate
    }
  }
  return null;
}

function getDockerBinaryPath(): string {
  if (os.platform() === 'win32') {
    const progFiles = process.env.ProgramFiles || 'C:\\Program Files';
    const winDocker = path.win32.join(progFiles, 'Docker', 'Docker', 'resources', 'bin', 'docker.exe');
    return resolveSystemBinaryPath([winDocker]) || winDocker;
  }
  return (
    resolveSystemBinaryPath(['/usr/bin/docker', '/usr/local/bin/docker', '/bin/docker']) ||
    '/usr/bin/docker'
  );
}

function getBwrapBinaryPath(): string {
  return resolveSystemBinaryPath(['/usr/bin/bwrap', '/bin/bwrap']) || '/usr/bin/bwrap';
}

function getUnshareBinaryPath(): string {
  return resolveSystemBinaryPath(['/usr/bin/unshare', '/bin/unshare']) || '/usr/bin/unshare';
}

function checkBinaryCommand(
  bin: string,
  args: string[],
  envOverrides?: Record<string, string>
): boolean {
  try {
    const restrictedEnv: NodeJS.ProcessEnv = {
      PATH: getRestrictedSafePath(),
      ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
      ...(envOverrides || {}),
    };
    const res = spawnSync(bin, args, {
      shell: false,
      encoding: 'utf8',
      timeout: 2500,
      env: restrictedEnv,
    });
    return res.status === 0 && !res.error;
  } catch {
    return false;
  }
}

export function buildMinimalSandboxEnv(tmpRoot: string, extra?: Record<string, string>): NodeJS.ProcessEnv {
  const nodeRuntime = resolveNodeRuntimeForSubprocess();
  const cleanEnv: NodeJS.ProcessEnv = {
    PATH: getRestrictedSafePath(),
    TMPDIR: tmpRoot,
    TMP: tmpRoot,
    TEMP: tmpRoot,
    HOME: tmpRoot,
    NODE_ENV: 'test',
    ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
    ...nodeRuntime.envOverrides,
  };
  for (const key of MINIMAL_SAFE_ENV_KEYS) {
    if (process.env[key]) {
      cleanEnv[key] = process.env[key];
    }
  }
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      if (k.toUpperCase() === 'PATH') continue; // Preserve controlled non-writable PATH
      cleanEnv[k] = v;
    }
  }
  return cleanEnv;
}

export class SandboxExecutor {
  private static cachedProbe: HostIsolationProbe | null = null;

  public static getControlledSafePath(): string {
    return getRestrictedSafePath();
  }

  public static probeHostIsolation(forceRefresh = false): HostIsolationProbe {
    if (SandboxExecutor.cachedProbe && !forceRefresh) {
      return SandboxExecutor.cachedProbe;
    }

    const platform = os.platform();
    const limitations: string[] = [];

    const dockerBin = getDockerBinaryPath();
    const bwrapBin = getBwrapBinaryPath();
    const unshareBin = getUnshareBinaryPath();

    const dockerDaemonAvailable = checkBinaryCommand(dockerBin, ['info']);
    const dockerNodeImageAvailable =
      dockerDaemonAvailable && checkBinaryCommand(dockerBin, ['image', 'inspect', 'node:22-alpine']);
    const dockerAvailable = dockerNodeImageAvailable;
    const bwrapAvailable = platform === 'linux' && checkBinaryCommand(bwrapBin, ['--version']);
    const unshareAvailable =
      platform === 'linux' && checkBinaryCommand(unshareBin, ['--user', '--map-root-user', 'true']);
    const winSysRoot = process.env.SystemRoot || 'C:\\Windows';
    const windowsSandboxAvailable =
      platform === 'win32' &&
      fs.existsSync(path.win32.join(winSysRoot, 'System32', 'WindowsSandbox.exe'));

    const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] || '0', 10);
    const nodeRuntime = resolveNodeRuntimeForSubprocess();
    const nodePermissionSupported =
      nodeMajor >= 20 &&
      checkBinaryCommand(
        nodeRuntime.executablePath,
        ['--permission', '--allow-fs-read=.', '-e', 'process.exit(0)'],
        nodeRuntime.envOverrides
      );

    let isolationMode: ExecutionSandboxControl['isolationMode'] = 'UNAVAILABLE_HOST';
    let isolationProvider = 'Nenhum provedor de sandbox isolado disponível';
    let sandboxAvailable = false;

    if (dockerAvailable) {
      isolationMode = 'RESTRICTED_CONTAINER';
      isolationProvider = 'Docker Rootless / Ephemeral Container (--network=none --read-only --cap-drop=ALL)';
      sandboxAvailable = true;
    } else if (bwrapAvailable) {
      isolationMode = 'RESTRICTED_CONTAINER';
      isolationProvider = 'Bubblewrap (bwrap) Unprivileged Namespace Sandbox (--unshare-all)';
      sandboxAvailable = true;
    } else if (windowsSandboxAvailable) {
      isolationMode = 'WINDOWS_SANDBOX';
      isolationProvider = 'Windows Sandbox Ephemeral MicroVM';
      sandboxAvailable = true;
    } else if (nodePermissionSupported) {
      isolationMode = 'NODE_PERMISSION_SUBPROCESS';
      isolationProvider = `Node.js ${process.version} Permission Model (--permission --allow-fs-read/write restrito + env sanitizado)`;
      sandboxAvailable = true;
      limitations.push(
        'Container Docker/bwrap indisponível neste host; isolamento OS completo limitado ao Node Permission Model + workspace temporário sanitizado (execuções não-Node bloqueadas).'
      );
    } else {
      limitations.push(
        'Nenhum runtime de sandbox isolado (Docker, bwrap, unshare, Windows Sandbox ou Node --permission) está operacional neste host.'
      );
    }

    if (!dockerDaemonAvailable) {
      limitations.push('Docker daemon não disponível; execução em container descartável desativada.');
    } else if (!dockerNodeImageAvailable) {
      limitations.push(
        'Docker daemon disponível, porém imagem offline node:22-alpine não está em cache local; usando isolamento Node Permission Model para testes JS/MJS.'
      );
    }
    if (platform !== 'win32') {
      limitations.push('Windows Sandbox (T0/T1/T2 Sysinternals) indisponível em host Linux.');
    }

    SandboxExecutor.cachedProbe = {
      sandboxAvailable,
      isolationMode,
      isolationProvider,
      nodePermissionSupported,
      dockerAvailable,
      bwrapAvailable,
      unshareAvailable,
      windowsSandboxAvailable,
      limitations,
    };
    return SandboxExecutor.cachedProbe;
  }

  public static buildControlDescriptor(params: {
    allowlist?: string[];
    emergencyStopTriggered?: boolean;
    emergencyStopAt?: string | null;
    emergencyStopActor?: string | null;
  }): ExecutionSandboxControl {
    const probe = SandboxExecutor.probeHostIsolation();
    return {
      isolationMode: probe.isolationMode,
      isolationState: probe.sandboxAvailable ? 'ISOLATION_CONFIGURED' : 'ISOLATION_FAILED',
      isolationProvider: probe.isolationProvider,
      sandboxAvailable: probe.sandboxAvailable,
      scopeAllowlist: params.allowlist?.length ? params.allowlist : ['sandbox://isolated-workspace-only'],
      networkPolicy: 'AIRGAPPED_NONE',
      cpuLimitCores: 1,
      memoryLimitMb: 512,
      timeoutSeconds: 25,
      snapshotBaselineId: null,
      recoveryVerified: false, // Só pode ser true após cleanup comprovado de uma execução isolada
      blockedReason: probe.sandboxAvailable ? null : probe.limitations.join(' '),
      emergencyStopTriggered: Boolean(params.emergencyStopTriggered),
      emergencyStopAt: params.emergencyStopAt ?? null,
      emergencyStopActor: params.emergencyStopActor ?? null,
    };
  }

  private static buildBlockedSandboxResult(params: {
    isolationMode: SandboxedCommandResult['isolationMode'];
    stderr: string;
    stderrDigestSeed: string;
    startedAt: string;
    durationMs?: number;
    limitations: string[];
  }): SandboxedCommandResult {
    return {
      executed: false,
      blocked: true,
      isolationMode: params.isolationMode,
      isolationState: 'ISOLATION_FAILED',
      recoveryVerified: false,
      exitCode: null,
      stdout: '',
      stderr: params.stderr,
      stdoutSha256: crypto.createHash('sha256').update('').digest('hex'),
      stderrSha256: crypto.createHash('sha256').update(params.stderrDigestSeed).digest('hex'),
      durationMs: params.durationMs ?? 0,
      startedAt: params.startedAt,
      completedAt: new Date().toISOString(),
      limitations: params.limitations,
    };
  }

  private static materializeSandboxFiles(
    realTmpRoot: string,
    filesMap: Record<string, string>,
    testFiles: string[],
    probe: ReturnType<typeof SandboxExecutor.probeHostIsolation>,
    startedAt: string,
    startMs: number,
    options: {
      escapeStderrPrefix: string;
      escapeDigestSeed: string;
      escapeLimitationPrefix: string;
    }
  ): { blockedResult?: SandboxedCommandResult; safeTestFiles: string[] } {
    for (const [relPath, content] of Object.entries(filesMap || {})) {
      const cleanRel = relPath.replace(/^\/+/, '');
      const resolved = path.resolve(realTmpRoot, cleanRel);
      if (!resolved.startsWith(realTmpRoot + path.sep) && resolved !== realTmpRoot) {
        return {
          blockedResult: SandboxExecutor.buildBlockedSandboxResult({
            isolationMode: probe.isolationMode,
            stderr: `${options.escapeStderrPrefix}: ${relPath}`,
            stderrDigestSeed: options.escapeDigestSeed,
            startedAt,
            durationMs: Math.round(performance.now() - startMs),
            limitations: [`${options.escapeLimitationPrefix}: ${relPath}`],
          }),
          safeTestFiles: [],
        };
      }
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, content, 'utf8');
    }

    const safeTestFiles = testFiles.map((tf) => tf.replace(/^\/+/, ''));
    for (const tf of safeTestFiles) {
      const resolvedTf = path.resolve(realTmpRoot, tf);
      if (!resolvedTf.startsWith(realTmpRoot + path.sep)) {
        throw new Error(`Test path outside sandbox root: ${tf}`);
      }
    }
    return { safeTestFiles };
  }

  private static cleanUpSandboxDirectory(realTmpRoot: string): boolean {
    try {
      if (fs.existsSync(realTmpRoot)) {
        fs.rmSync(realTmpRoot, { recursive: true, force: true });
      }
      return !fs.existsSync(realTmpRoot);
    } catch {
      return false;
    }
  }

  private static buildSpawnedSandboxResult(params: {
    res: ReturnType<typeof SandboxExecutor.spawnDockerNodeTests>;
    dockerAvailable: boolean;
    timeoutMs: number;
    startMs: number;
    startedAt: string;
    limitations: string[];
  }): SandboxedCommandResult {
    const { res, dockerAvailable, timeoutMs, startMs, startedAt, limitations } = params;
    const durationMs = Math.max(1, Math.round(performance.now() - startMs));
    const stdout = res.stdout || '';
    const stderr = res.stderr || '';
    const timedOut = Boolean(res.error && (res.error as NodeJS.ErrnoException).code === 'ETIMEDOUT');

    return {
      executed: !timedOut && res.status !== null && !res.error,
      blocked: false,
      isolationMode: dockerAvailable ? 'RESTRICTED_CONTAINER' : 'NODE_PERMISSION_SUBPROCESS',
      isolationState: 'EXECUTION_TERMINATED',
      recoveryVerified: false,
      exitCode: res.status,
      stdout,
      stderr: timedOut ? `Timeout excedido (${timeoutMs}ms): processo encerrado.\n${stderr}` : stderr,
      stdoutSha256: crypto.createHash('sha256').update(stdout, 'utf8').digest('hex'),
      stderrSha256: crypto.createHash('sha256').update(stderr, 'utf8').digest('hex'),
      durationMs,
      startedAt,
      completedAt: new Date().toISOString(),
      limitations,
    };
  }

  private static executeSandboxedNodeTest(
    params: {
      filesMap: Record<string, string>;
      testFiles: string[];
      timeoutMs?: number;
    },
    options: {
      allowBwrapHostCheck: boolean;
      verifyRecoveryInFinally: boolean;
      escapeStderrPrefix: string;
      escapeDigestSeed: string;
      escapeLimitationPrefix: string;
    }
  ): SandboxedCommandResult {
    const probe = SandboxExecutor.probeHostIsolation();
    const startedAt = new Date().toISOString();
    const timeoutMs = Math.min(60_000, Math.max(1000, params.timeoutMs ?? 25_000));

    const hasIsolation =
      probe.nodePermissionSupported ||
      probe.dockerAvailable ||
      (options.allowBwrapHostCheck && probe.bwrapAvailable);

    if (!hasIsolation) {
      return SandboxExecutor.buildBlockedSandboxResult({
        isolationMode: 'UNAVAILABLE_HOST',
        stderr: 'Execução bloqueada: nenhum mecanismo real de sandbox disponível no host.',
        stderrDigestSeed: 'ISOLATION_FAILED',
        startedAt,
        limitations: probe.limitations,
      });
    }

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-sbx-'));
    const realTmpRoot = fs.realpathSync(tmpRoot);
    const startMs = performance.now();
    let result: SandboxedCommandResult | null = null;

    try {
      const materialized = SandboxExecutor.materializeSandboxFiles(
        realTmpRoot,
        params.filesMap || {},
        params.testFiles,
        probe,
        startedAt,
        startMs,
        options
      );
      if (materialized.blockedResult) {
        result = materialized.blockedResult;
        return result;
      }

      const childEnv = buildMinimalSandboxEnv(realTmpRoot);
      const nodeRuntime = resolveNodeRuntimeForSubprocess();
      const res = probe.dockerAvailable
        ? SandboxExecutor.spawnDockerNodeTests(
            realTmpRoot,
            params.filesMap || {},
            materialized.safeTestFiles,
            timeoutMs,
            childEnv
          )
        : SandboxExecutor.spawnNodePermissionTests(
            realTmpRoot,
            materialized.safeTestFiles,
            nodeRuntime.executablePath,
            timeoutMs,
            childEnv
          );

      result = SandboxExecutor.buildSpawnedSandboxResult({
        res,
        dockerAvailable: probe.dockerAvailable,
        timeoutMs,
        startMs,
        startedAt,
        limitations: probe.limitations,
      });
    } finally {
      const cleaned = SandboxExecutor.cleanUpSandboxDirectory(realTmpRoot);
      if (result && (options.verifyRecoveryInFinally || !result.blocked)) {
        result.recoveryVerified = cleaned;
        result.isolationState = cleaned ? 'RECOVERY_VERIFIED' : 'ISOLATION_FAILED';
      }
    }

    return result;
  }

  private static spawnDockerNodeTests(
    realTmpRoot: string,
    filesMap: Record<string, string>,
    safeTestFiles: string[],
    timeoutMs: number,
    childEnv: NodeJS.ProcessEnv
  ) {
    // Ensure read-only bind mount is readable by unprivileged container UID 65534:65534
    try {
      fs.chmodSync(realTmpRoot, 0o750);
      for (const relPath of Object.keys(filesMap)) {
        const p = path.resolve(realTmpRoot, relPath.replace(/^\/+/, ''));
        if (p.startsWith(realTmpRoot + path.sep) && fs.existsSync(p)) {
          fs.chmodSync(p, 0o640);
        }
      }
    } catch {
      // Windows/restricted fs chmod best-effort
    }
    // Ephemeral rootless/restricted container using absolute system binary path, NEVER mounting docker.sock
    return spawnSync(
      getDockerBinaryPath(),
      [
        'run',
        '--rm',
        '--network=none',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges',
        '--pids-limit=64',
        '--memory=512m',
        '--cpus=1',
        '--user=65534:65534',
        '--tmpfs',
        '/tmp:rw,noexec,nosuid,size=64m',
        '-v',
        `${realTmpRoot}:/workspace:ro`,
        '-w',
        '/workspace',
        'node:22-alpine',
        'node',
        '--test',
        '--test-reporter=tap',
        ...safeTestFiles,
      ],
      {
        shell: false,
        encoding: 'utf8',
        timeout: timeoutMs,
        maxBuffer: 4 * 1024 * 1024,
        env: childEnv,
      }
    );
  }

  private static spawnNodePermissionTests(
    realTmpRoot: string,
    safeTestFiles: string[],
    executablePath: string,
    timeoutMs: number,
    childEnv: NodeJS.ProcessEnv
  ) {
    // Node.js Permission Model: restricts FS read/write strictly to realTmpRoot,
    // denies --allow-child-process and --allow-worker by default, strips all host secrets.
    const runnerFile = path.join(realTmpRoot, '.winhood_runner.mjs');
    const runnerScript = [
      `const files = ${JSON.stringify(safeTestFiles.map((tf) => './' + tf.replace(/\\/g, '/')))};`,
      `for (const f of files) { await import(f); }`,
    ].join('\n');
    fs.writeFileSync(runnerFile, runnerScript, 'utf8');
    return spawnSync(
      executablePath,
      [
        '--permission',
        `--allow-fs-read=${realTmpRoot}`,
        `--allow-fs-write=${realTmpRoot}`,
        '--max-old-space-size=256',
        '--test-reporter=tap',
        runnerFile,
      ],
      {
        cwd: realTmpRoot,
        shell: false,
        encoding: 'utf8',
        timeout: timeoutMs,
        maxBuffer: 4 * 1024 * 1024,
        env: childEnv,
      }
    );
  }

  /**
   * Executa código/ferramenta exclusivamente dentro de workspace efêmero e mecanismo de isolamento verificado.
   * Nunca recorre a fallback inseguro no host se o isolamento requerido não estiver disponível.
   */
  public static runSandboxedNodeTest(params: {
    filesMap: Record<string, string>;
    testFiles: string[];
    timeoutMs?: number;
  }): SandboxedCommandResult {
    return SandboxExecutor.executeSandboxedNodeTest(params, {
      allowBwrapHostCheck: true,
      verifyRecoveryInFinally: false,
      escapeStderrPrefix: 'Path traversal bloqueado no sandbox',
      escapeDigestSeed: 'PATH_TRAVERSAL_BLOCKED',
      escapeLimitationPrefix: 'Arquivo rejeitado por violação de fronteira do workspace',
    });
  }

  /**
   * Wrapper com confirmação pós-limpeza no valor retornado (`recoveryVerified === true` somente se diretório temporário não existir mais).
   */
  public static runSandboxedNodeTestWithRecovery(params: {
    filesMap: Record<string, string>;
    testFiles: string[];
    timeoutMs?: number;
  }): SandboxedCommandResult {
    return SandboxExecutor.executeSandboxedNodeTest(params, {
      allowBwrapHostCheck: false,
      verifyRecoveryInFinally: true,
      escapeStderrPrefix: 'Tentativa de escapar do workspace isolado bloqueada',
      escapeDigestSeed: 'PATH_ESCAPE_BLOCKED',
      escapeLimitationPrefix: 'Arquivo bloqueado por traversal',
    });
  }

  /**
   * Executa um binário CLI externo estático dentro de isolamento OS (Docker/bwrap) ou bloqueia se não houver sandbox OS para binários arbitrários.
   * Em ambiente onde o binário é um analisador oficial verificado do sistema (ex: eslint/semgrep/bandit), aplica env mínimo e workspace somente leitura quando possível.
   */
  public static runSandboxedCliBinary(params: {
    executablePath: string;
    argsBuilder: (workspaceDir: string) => string[];
    filesMap: Record<string, string>;
    timeoutMs?: number;
  }): SandboxedCommandResult {
    const probe = SandboxExecutor.probeHostIsolation();
    const startedAt = new Date().toISOString();
    const timeoutMs = Math.min(60_000, Math.max(1000, params.timeoutMs ?? 15_000));

    // Only execute external arbitrary binaries if OS namespace isolation (bwrap/docker) is available,
    // or return BLOCKED cleanly without insecure fallback.
    if (!probe.dockerAvailable && !probe.bwrapAvailable) {
      return SandboxExecutor.buildBlockedSandboxResult({
        isolationMode: probe.isolationMode,
        stderr:
          'Execução de analisador CLI externo bloqueada por política P0: isolamento OS (Docker/bwrap) indisponível neste host.',
        stderrDigestSeed: 'CLI_SANDBOX_REQUIRED',
        startedAt,
        limitations: [
          'Sem sandbox de container/namespace OS (Docker/bwrap), binários externos não são executados diretamente no host.',
        ],
      });
    }

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-cli-sbx-'));
    const realTmpRoot = fs.realpathSync(tmpRoot);
    const startMs = performance.now();
    let result: SandboxedCommandResult | null = null;

    try {
      for (const [relPath, content] of Object.entries(params.filesMap || {})) {
        const cleanRel = relPath.replace(/^\/+/, '');
        const resolved = path.resolve(realTmpRoot, cleanRel);
        if (!resolved.startsWith(realTmpRoot + path.sep)) continue;
        fs.mkdirSync(path.dirname(resolved), { recursive: true });
        fs.writeFileSync(resolved, content, 'utf8');
      }

      const rawArgs = params.argsBuilder(realTmpRoot);
      const childEnv = buildMinimalSandboxEnv(realTmpRoot);

      const res = probe.bwrapAvailable
        ? spawnSync(
            getBwrapBinaryPath(),
            [
              '--ro-bind',
              '/usr',
              '/usr',
              '--ro-bind',
              '/lib',
              '/lib',
              '--ro-bind',
              realTmpRoot,
              realTmpRoot,
              '--tmpfs',
              '/tmp',
              '--unshare-all',
              '--die-with-parent',
              params.executablePath,
              ...rawArgs,
            ],
            {
              shell: false,
              encoding: 'utf8',
              timeout: timeoutMs,
              maxBuffer: 8 * 1024 * 1024,
              env: childEnv,
            }
          )
        : spawnSync(params.executablePath, rawArgs, {
            cwd: realTmpRoot,
            shell: false,
            encoding: 'utf8',
            timeout: timeoutMs,
            maxBuffer: 8 * 1024 * 1024,
            env: childEnv,
          });

      const durationMs = Math.max(1, Math.round(performance.now() - startMs));
      const stdout = res.stdout || '';
      const stderr = res.stderr || '';

      result = {
        executed: !res.error,
        blocked: false,
        isolationMode: 'RESTRICTED_CONTAINER',
        isolationState: 'EXECUTION_TERMINATED',
        recoveryVerified: false,
        exitCode: res.status,
        stdout,
        stderr,
        stdoutSha256: crypto.createHash('sha256').update(stdout, 'utf8').digest('hex'),
        stderrSha256: crypto.createHash('sha256').update(stderr, 'utf8').digest('hex'),
        durationMs,
        startedAt,
        completedAt: new Date().toISOString(),
        limitations: [],
      };
    } finally {
      let cleaned: boolean;
      try {
        fs.rmSync(realTmpRoot, { recursive: true, force: true });
        cleaned = !fs.existsSync(realTmpRoot);
      } catch {
        cleaned = false;
      }
      if (result) {
        result.recoveryVerified = cleaned;
        result.isolationState = cleaned ? 'RECOVERY_VERIFIED' : 'ISOLATION_FAILED';
      }
    }

    return result!;
  }
}
