import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export type DockerAuditStatus = 'PASSED' | 'FAILED' | 'NOT_EXECUTED' | 'NOT_MEASURED';

export interface DockerSecurityControlResult {
  controlId: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  status: 'PASSED' | 'FAILED';
  evidence: string[];
  findings: string[];
}

export interface DockerManifestDigest {
  file: string;
  exists: boolean;
  bytes: number;
  sha256: string | null;
}

export interface DockerStaticSecurityAuditReport {
  schemaVersion: '1.0.0';
  auditedRoot: string;
  auditedAt: string;
  overallStatus: 'PASSED' | 'FAILED';
  totalControls: number;
  passedControls: number;
  failedControls: number;
  manifests: DockerManifestDigest[];
  controls: DockerSecurityControlResult[];
  reportSha256: string;
}

export interface DockerRuntimeBenchmarkSample {
  tier: 'SMALL' | 'MEDIUM' | 'LARGE';
  fileCount: number;
  durationMs: number;
  findingsCount: number;
  peakRssMb: number;
  cpuUserMs: number;
  cpuSystemMs: number;
  status: 'PASSED' | 'FAILED';
}

export interface DockerProductionFullAuditReport {
  schemaVersion: '1.0.0';
  auditedAt: string;
  staticSecurityAudit: DockerStaticSecurityAuditReport;
  dockerDaemonExecution: {
    status: DockerAuditStatus;
    dockerVersion: string | null;
    composeVersion: string | null;
    reason: string;
  };
  selfHostedRuntimeAudit: {
    status: DockerAuditStatus;
    workerStartupMs: number | null;
    serverStartupMs: number | null;
    projectBenchmarks: DockerRuntimeBenchmarkSample[];
    concurrencyTest: {
      status: DockerAuditStatus;
      parallelRuns: number;
      succeededRuns: number;
      failedRuns: number;
      totalDurationMs: number | null;
    };
    workerFailureRecoveryTest: {
      status: DockerAuditStatus;
      serverRemainedHealthyDuringOutage: boolean;
      outageDetectedByApi: boolean;
      recoveredAfterRespawn: boolean;
    };
    scaOfflineDbAudit: {
      status: DockerAuditStatus;
      workerReachable: boolean;
      availableScanners: string[];
      offlineDbWarnings: string[];
    };
    gracefulShutdownAndPersistence: {
      status: DockerAuditStatus;
      serverExitCode: number | null;
      workerExitCode: number | null;
      persistedProjectVerifiedAfterRestart: boolean;
      plaintextAuditClean: boolean;
    };
    failureRate: number | 'NOT_MEASURED';
  };
  reportSha256: string;
}

interface LoadedManifests {
  dockerfile: string | null;
  workerDockerfile: string | null;
  compose: string | null;
  envExample: string | null;
  digests: DockerManifestDigest[];
}

function sha256Text(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function readManifest(rootDir: string, relativePath: string): { content: string | null; digest: DockerManifestDigest } {
  const fullPath = path.resolve(rootDir, relativePath);
  if (!fs.existsSync(fullPath)) {
    return {
      content: null,
      digest: { file: relativePath, exists: false, bytes: 0, sha256: null },
    };
  }
  const content = fs.readFileSync(fullPath, 'utf8');
  return {
    content,
    digest: {
      file: relativePath,
      exists: true,
      bytes: Buffer.byteLength(content, 'utf8'),
      sha256: sha256Text(content),
    },
  };
}

function loadDockerManifests(rootDir: string): LoadedManifests {
  const dockerfile = readManifest(rootDir, 'Dockerfile');
  const workerDockerfile = readManifest(rootDir, 'Dockerfile.scanner-worker');
  const compose = readManifest(rootDir, 'docker-compose.yml');
  const envExample = readManifest(rootDir, '.env.docker.example');

  return {
    dockerfile: dockerfile.content,
    workerDockerfile: workerDockerfile.content,
    compose: compose.content,
    envExample: envExample.content,
    digests: [dockerfile.digest, workerDockerfile.digest, compose.digest, envExample.digest],
  };
}

function buildControl(
  controlId: string,
  title: string,
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM',
  evidence: string[],
  findings: string[],
): DockerSecurityControlResult {
  return {
    controlId,
    title,
    severity,
    status: findings.length === 0 ? 'PASSED' : 'FAILED',
    evidence,
    findings,
  };
}

function checkNonRootExecution(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  const files: Array<{ name: string; content: string | null }> = [
    { name: 'Dockerfile', content: manifests.dockerfile },
    { name: 'Dockerfile.scanner-worker', content: manifests.workerDockerfile },
  ];

  for (const item of files) {
    if (!item.content) {
      findings.push(`${item.name} ausente.`);
      continue;
    }
    const userMatches = Array.from(item.content.matchAll(/^\s*USER\s+(\S+)/gm)).map((m) => m[1]);
    const lastUser = userMatches[userMatches.length - 1];
    const hasUid1001 = /--uid\s+1001/.test(item.content) && /--gid\s+1001/.test(item.content);
    if (!lastUser || lastUser === 'root' || lastUser === '0') {
      findings.push(`${item.name} não termina com USER não-root (último USER=${lastUser ?? 'ausente'}).`);
    } else {
      evidence.push(`${item.name}: USER ${lastUser}`);
    }
    if (!hasUid1001) {
      findings.push(`${item.name} não fixa UID/GID 1001 explicitamente.`);
    } else {
      evidence.push(`${item.name}: UID/GID 1001 fixado`);
    }
  }

  return buildControl(
    'DOCKER-SEC-01',
    'Execução não-root com UID/GID 1001 em todos os containers',
    'CRITICAL',
    evidence,
    findings,
  );
}

function checkNoDockerSocketMount(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  const sources: Array<{ name: string; content: string | null }> = [
    { name: 'Dockerfile', content: manifests.dockerfile },
    { name: 'Dockerfile.scanner-worker', content: manifests.workerDockerfile },
    { name: 'docker-compose.yml', content: manifests.compose },
  ];

  for (const src of sources) {
    if (!src.content) {
      findings.push(`${src.name} ausente para auditoria de docker.sock.`);
      continue;
    }
    const nonCommentLines = src.content
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('#'));
    const hasSockMount = nonCommentLines.some((line) => /docker\.sock/i.test(line));
    if (hasSockMount) {
      findings.push(`${src.name} referencia/monta docker.sock fora de comentários.`);
    } else {
      evidence.push(`${src.name}: sem montagem de docker.sock`);
    }
  }

  return buildControl(
    'DOCKER-SEC-02',
    'Ausência de montagem de /var/run/docker.sock',
    'CRITICAL',
    evidence,
    findings,
  );
}

function checkLoopbackOnlyPorts(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  if (!manifests.compose) {
    findings.push('docker-compose.yml ausente.');
    return buildControl('DOCKER-SEC-03', 'Exposição de portas restrita a 127.0.0.1', 'CRITICAL', evidence, findings);
  }

  const portMappings = Array.from(
    manifests.compose.matchAll(/^\s*-\s*["']?([^"'\n]+:\d+)["']?\s*$/gm),
  )
    .map((m) => m[1].trim())
    .filter((entry) => !entry.startsWith('/') && !entry.includes(':/') && !entry.includes(':ro') && !entry.includes(':rw'));

  if (portMappings.length === 0) {
    findings.push('Nenhum mapeamento de porta encontrado em docker-compose.yml.');
  }

  for (const mapping of portMappings) {
    if (mapping.startsWith('127.0.0.1:')) {
      evidence.push(`porta loopback validada: ${mapping}`);
    } else {
      findings.push(`Porta exposta fora de loopback 127.0.0.1: ${mapping}`);
    }
  }

  return buildControl(
    'DOCKER-SEC-03',
    'Exposição de portas restrita a 127.0.0.1 (Local-First)',
    'CRITICAL',
    evidence,
    findings,
  );
}

function checkWorkerNetworkIsolation(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  if (!manifests.compose) {
    findings.push('docker-compose.yml ausente.');
    return buildControl('DOCKER-SEC-04', 'Rede interna isolada para scanner-worker', 'CRITICAL', evidence, findings);
  }

  const hasInternalNetwork = /winhood_scanner_internal:\s*\n(?:\s+\w+:\s+\S+\n)*?\s+internal:\s*true/.test(manifests.compose);
  if (hasInternalNetwork) {
    evidence.push('rede winhood_scanner_internal configurada com internal: true');
  } else {
    findings.push('Rede winhood_scanner_internal sem internal: true.');
  }

  const workerSection = manifests.compose.split(/^\s{2}winhood-scanner-worker:/m)[1]?.split(/^\s{2}[a-z0-9_-]+:/m)[0] ?? '';
  if (!workerSection) {
    findings.push('Serviço winhood-scanner-worker não encontrado em docker-compose.yml.');
  } else {
    if (/^\s+ports:/m.test(workerSection)) {
      findings.push('winhood-scanner-worker não deve expor portas ao host.');
    } else {
      evidence.push('winhood-scanner-worker sem publicação de portas no host');
    }
    if (/winhood_public/.test(workerSection)) {
      findings.push('winhood-scanner-worker conectado indevidamente à rede pública.');
    } else {
      evidence.push('winhood-scanner-worker restrito à rede interna');
    }
  }

  return buildControl(
    'DOCKER-SEC-04',
    'Isolamento de rede interna (internal: true) para winhood-scanner-worker',
    'CRITICAL',
    evidence,
    findings,
  );
}

function checkReadOnlyAndTmpfs(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  if (!manifests.compose) {
    findings.push('docker-compose.yml ausente.');
    return buildControl('DOCKER-SEC-05', 'Filesystem read-only no worker e tmpfs endurecido', 'HIGH', evidence, findings);
  }

  const workerSection = manifests.compose.split(/^\s{2}winhood-scanner-worker:/m)[1]?.split(/^\s{2}[a-z0-9_-]+:/m)[0] ?? '';
  if (/^\s+read_only:\s*true/m.test(workerSection)) {
    evidence.push('winhood-scanner-worker com read_only: true');
  } else {
    findings.push('winhood-scanner-worker sem read_only: true.');
  }

  const tmpfsEntries = Array.from(manifests.compose.matchAll(/^\s*-\s*(\/[^:\s]+:[^\n]+)$/gm))
    .map((m) => m[1])
    .filter((entry) => entry.includes('noexec') || entry.includes('size='));

  if (tmpfsEntries.length < 2) {
    findings.push('Montagens tmpfs endurecidas insuficientes (esperado app + worker).');
  } else {
    for (const entry of tmpfsEntries) {
      if (!entry.includes('noexec') || !entry.includes('nosuid')) {
        findings.push(`tmpfs sem noexec/nosuid: ${entry}`);
      } else {
        evidence.push(`tmpfs endurecido: ${entry}`);
      }
    }
  }

  return buildControl(
    'DOCKER-SEC-05',
    'Rootfs read_only no scanner-worker e tmpfs noexec,nosuid',
    'HIGH',
    evidence,
    findings,
  );
}

function checkCapabilitiesAndNoNewPrivs(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  if (!manifests.compose) {
    findings.push('docker-compose.yml ausente.');
    return buildControl('DOCKER-SEC-06', 'cap_drop ALL e no-new-privileges', 'CRITICAL', evidence, findings);
  }

  const capDropMatches = manifests.compose.match(/cap_drop:\s*\n\s*-\s*ALL/g) ?? [];
  const noNewPrivsMatches = manifests.compose.match(/no-new-privileges:true/g) ?? [];

  if (capDropMatches.length >= 2) {
    evidence.push(`cap_drop: [ALL] aplicado em ${capDropMatches.length} serviços core`);
  } else {
    findings.push(`cap_drop: [ALL] encontrado em apenas ${capDropMatches.length} serviço(s) (esperado >= 2).`);
  }

  if (noNewPrivsMatches.length >= 2) {
    evidence.push(`no-new-privileges:true aplicado em ${noNewPrivsMatches.length} serviços`);
  } else {
    findings.push(`no-new-privileges:true encontrado em apenas ${noNewPrivsMatches.length} serviço(s).`);
  }

  return buildControl(
    'DOCKER-SEC-06',
    'Remoção total de capabilities (cap_drop: ALL) e no-new-privileges:true',
    'CRITICAL',
    evidence,
    findings,
  );
}

function checkResourceLimits(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  if (!manifests.compose) {
    findings.push('docker-compose.yml ausente.');
    return buildControl('DOCKER-SEC-07', 'Limites de memória, PIDs e CPU', 'HIGH', evidence, findings);
  }

  const memLimits = manifests.compose.match(/^\s+mem_limit:\s*\S+/gm) ?? [];
  const pidsLimits = manifests.compose.match(/^\s+pids_limit:\s*\d+/gm) ?? [];
  const cpuLimits = manifests.compose.match(/^\s+cpus:\s*["']?[\d.]+["']?/gm) ?? [];

  if (memLimits.length >= 2) {
    evidence.push(`mem_limit definido (${memLimits.length} serviços)`);
  } else {
    findings.push('mem_limit ausente nos serviços principais.');
  }

  if (pidsLimits.length >= 2) {
    evidence.push(`pids_limit definido (${pidsLimits.length} serviços)`);
  } else {
    findings.push('pids_limit ausente nos serviços principais.');
  }

  if (cpuLimits.length >= 1) {
    evidence.push(`cpus definido (${cpuLimits.length} serviço(s))`);
  } else {
    findings.push('Limite de cpus ausente no scanner-worker.');
  }

  return buildControl(
    'DOCKER-SEC-07',
    'Limites explícitos de memória, PIDs e CPU contra exaustão de recursos',
    'HIGH',
    evidence,
    findings,
  );
}

function checkTempWorkspaceIsolation(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  const checks: Array<{ name: string; content: string | null }> = [
    { name: 'Dockerfile', content: manifests.dockerfile },
    { name: 'Dockerfile.scanner-worker', content: manifests.workerDockerfile },
  ];

  for (const item of checks) {
    if (!item.content) {
      findings.push(`${item.name} ausente.`);
      continue;
    }
    if (/WINHOOD_TEMP_WORKSPACE_DIR=\/tmp\/winhood-workspaces/.test(item.content)) {
      evidence.push(`${item.name}: WINHOOD_TEMP_WORKSPACE_DIR configurado`);
    } else {
      findings.push(`${item.name}: WINHOOD_TEMP_WORKSPACE_DIR não configurado.`);
    }
    if (/chmod\s+700\s+[^\n]*\/tmp\/winhood-workspaces/.test(item.content)) {
      evidence.push(`${item.name}: permissão restritiva chmod 700 em /tmp/winhood-workspaces`);
    } else {
      findings.push(`${item.name}: permissão chmod 700 ausente para /tmp/winhood-workspaces.`);
    }
  }

  return buildControl(
    'DOCKER-SEC-08',
    'Isolamento de workspaces temporários com chmod 700',
    'HIGH',
    evidence,
    findings,
  );
}

function checkPinnedImagesAndBinaryChecksums(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  const files: Array<{ name: string; content: string | null }> = [
    { name: 'Dockerfile', content: manifests.dockerfile },
    { name: 'Dockerfile.scanner-worker', content: manifests.workerDockerfile },
  ];

  for (const item of files) {
    if (!item.content) {
      findings.push(`${item.name} ausente.`);
      continue;
    }
    const fromLines = Array.from(item.content.matchAll(/^\s*FROM\s+(\S+)/gm)).map((m) => m[1]);
    if (fromLines.length === 0) {
      findings.push(`${item.name}: nenhuma instrução FROM encontrada.`);
    }
    for (const img of fromLines) {
      if (/:latest$/i.test(img) || !img.includes(':')) {
        findings.push(`${item.name}: imagem base mutável sem tag fixada (${img}).`);
      } else {
        evidence.push(`${item.name}: FROM ${img}`);
      }
    }
  }

  if (manifests.workerDockerfile) {
    const shaChecks = manifests.workerDockerfile.match(/sha256sum\s+-c/g) ?? [];
    const tlsChecks = manifests.workerDockerfile.match(/--proto\s+'=https'\s+--tlsv1\.2/g) ?? [];
    if (shaChecks.length >= 4) {
      evidence.push(`Dockerfile.scanner-worker: ${shaChecks.length} verificações sha256sum -c de binários externos`);
    } else {
      findings.push(`Dockerfile.scanner-worker possui apenas ${shaChecks.length} verificação(ões) sha256sum -c (esperado >= 4).`);
    }
    if (tlsChecks.length >= 4) {
      evidence.push(`Dockerfile.scanner-worker: ${tlsChecks.length} downloads com HTTPS/TLS 1.2 obrigatório`);
    } else {
      findings.push('Dockerfile.scanner-worker sem reforço --proto "=https" --tlsv1.2 em todos os downloads.');
    }
  }

  return buildControl(
    'DOCKER-SEC-09',
    'Imagens base fixadas (sem :latest) e verificação SHA-256/TLS 1.2 de binários',
    'CRITICAL',
    evidence,
    findings,
  );
}

function checkSecretsProtection(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];

  if (!manifests.envExample) {
    findings.push('.env.docker.example ausente.');
  } else {
    const hasKeystorePlaceholder = /WINHOOD_KEYSTORE_MASTER_SECRET=replace-with/i.test(manifests.envExample);
    const hasWorkerPlaceholder = /WINHOOD_SCANNER_WORKER_TOKEN=replace-with/i.test(manifests.envExample);
    if (hasKeystorePlaceholder && hasWorkerPlaceholder) {
      evidence.push('.env.docker.example contém apenas placeholders (sem segredos reais)');
    } else {
      findings.push('.env.docker.example não utiliza placeholders explícitos para segredos obrigatórios.');
    }
    if (/WINHOOD_(?:KEYSTORE_MASTER_SECRET|SCANNER_WORKER_TOKEN)=[0-9a-f]{64}\b/i.test(manifests.envExample)) {
      findings.push('.env.docker.example contém possível segredo hexadecimal real de 64 caracteres.');
    }
  }

  if (manifests.compose) {
    if (/WINHOOD_(?:KEYSTORE_MASTER_SECRET|SCANNER_WORKER_TOKEN)\s*:\s*["']?[0-9a-f]{32,}/i.test(manifests.compose)) {
      findings.push('docker-compose.yml contém segredo embutido no bloco environment.');
    } else {
      evidence.push('docker-compose.yml não embute segredos no environment (usa env_file .env.docker)');
    }
  }

  return buildControl(
    'DOCKER-SEC-10',
    'Proteção de segredos em .env.docker.example e docker-compose.yml',
    'CRITICAL',
    evidence,
    findings,
  );
}

function checkHealthchecksConfigured(manifests: LoadedManifests): DockerSecurityControlResult {
  const evidence: string[] = [];
  const findings: string[] = [];
  const files: Array<{ name: string; content: string | null; endpoint: string }> = [
    { name: 'Dockerfile', content: manifests.dockerfile, endpoint: '/api/health' },
    { name: 'Dockerfile.scanner-worker', content: manifests.workerDockerfile, endpoint: '/worker/health' },
  ];

  for (const item of files) {
    if (!item.content) {
      findings.push(`${item.name} ausente.`);
      continue;
    }
    if (/^\s*HEALTHCHECK\b/m.test(item.content) && item.content.includes(item.endpoint)) {
      evidence.push(`${item.name}: HEALTHCHECK configurado em ${item.endpoint}`);
    } else {
      findings.push(`${item.name}: HEALTHCHECK ausente ou sem verificação em ${item.endpoint}.`);
    }
  }

  if (manifests.compose && /condition:\s*service_healthy/.test(manifests.compose)) {
    evidence.push('docker-compose.yml: depends_on aguarda condition: service_healthy');
  } else {
    findings.push('docker-compose.yml não aguarda service_healthy no depends_on do worker.');
  }

  return buildControl(
    'DOCKER-SEC-11',
    'Healthchecks configurados no app, worker e orquestração Compose',
    'MEDIUM',
    evidence,
    findings,
  );
}

export function auditDockerProductionConfig(rootDir: string): DockerStaticSecurityAuditReport {
  const manifests = loadDockerManifests(rootDir);
  const controls: DockerSecurityControlResult[] = [
    checkNonRootExecution(manifests),
    checkNoDockerSocketMount(manifests),
    checkLoopbackOnlyPorts(manifests),
    checkWorkerNetworkIsolation(manifests),
    checkReadOnlyAndTmpfs(manifests),
    checkCapabilitiesAndNoNewPrivs(manifests),
    checkResourceLimits(manifests),
    checkTempWorkspaceIsolation(manifests),
    checkPinnedImagesAndBinaryChecksums(manifests),
    checkSecretsProtection(manifests),
    checkHealthchecksConfigured(manifests),
  ];

  const passedControls = controls.filter((c) => c.status === 'PASSED').length;
  const failedControls = controls.length - passedControls;
  const auditedAt = new Date().toISOString();
  const overallStatus: 'PASSED' | 'FAILED' = failedControls === 0 ? 'PASSED' : 'FAILED';

  const corePayload = {
    schemaVersion: '1.0.0' as const,
    auditedRoot: path.resolve(rootDir),
    overallStatus,
    totalControls: controls.length,
    passedControls,
    failedControls,
    manifests: manifests.digests,
    controls,
  };

  return {
    ...corePayload,
    auditedAt,
    reportSha256: sha256Text(JSON.stringify(corePayload)),
  };
}
