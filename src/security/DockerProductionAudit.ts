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

export interface DockerServiceAuditSummary {
  service: 'winhood' | 'winhood-scanner-worker' | 'ollama' | 'sonar-local';
  present: boolean;
  status: 'PASSED' | 'WARNING' | 'FAILED' | 'NOT_EXECUTED';
  networks: string[];
  hasHealthcheck: boolean;
  hasNoNewPrivileges: boolean;
  memLimit: string | null;
  pidsLimit: string | null;
  findings: string[];
  evidence: string[];
}

export interface DockerStaticSecurityAuditReport {
  schemaVersion: '1.0.0';
  auditScope: 'STATIC_MANIFEST_AUDIT';
  runtimeExecutionStatus: 'NOT_EXECUTED';
  auditedRoot: string;
  auditedAt: string;
  overallStatus: 'PASSED' | 'FAILED';
  totalControls: number;
  passedControls: number;
  failedControls: number;
  manifests: DockerManifestDigest[];
  supplementaryManifests: DockerManifestDigest[];
  serviceAudits: DockerServiceAuditSummary[];
  secretHygiene: {
    status: 'PASSED' | 'FAILED';
    concreteSecretsDetected: string[];
    dockerignoreExcludesEnvSecrets: boolean;
    workerUrlParityWithCompose: boolean;
  };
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

function splitLines(content: string): string[] {
  return content.replaceAll('\r\n', '\n').split('\n');
}

function stripSurroundingQuotes(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function splitWhitespaceTokens(line: string): string[] {
  const tokens: string[] = [];
  let current = '';
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (ch === ' ' || ch === '\t') {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function isDigitsOnly(value: string): boolean {
  if (value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 48 || code > 57) return false;
  }
  return true;
}

function isDecimalNumber(value: string): boolean {
  if (value.length === 0) return false;
  let seenDigit = false;
  let seenDot = false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      seenDigit = true;
    } else if (code === 46 && !seenDot) {
      seenDot = true;
    } else {
      return false;
    }
  }
  return seenDigit;
}

function isHexChar(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function isHexTokenOfMinLen(rawValue: string, minLen: number): boolean {
  const clean = stripSurroundingQuotes(rawValue);
  if (clean.length < minLen) return false;
  for (let i = 0; i < clean.length; i += 1) {
    if (!isHexChar(clean.charCodeAt(i))) return false;
  }
  return true;
}

function isYamlKeyValue(line: string, expectedKey: string, expectedValue?: string): boolean {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return false;
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx <= 0) return false;
  const key = trimmed.slice(0, colonIdx).trim();
  if (key !== expectedKey) return false;
  const value = stripSurroundingQuotes(trimmed.slice(colonIdx + 1));
  if (expectedValue !== undefined) {
    return value === expectedValue;
  }
  return value.length > 0;
}

function getYamlKeyValue(line: string, expectedKey: string): string | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx <= 0) return null;
  const key = trimmed.slice(0, colonIdx).trim();
  if (key !== expectedKey) return null;
  return stripSurroundingQuotes(trimmed.slice(colonIdx + 1));
}

function leadingSpacesCount(line: string): number {
  let count = 0;
  while (count < line.length && line[count] === ' ') {
    count += 1;
  }
  return count;
}

function extractComposeIndentedSection(compose: string, sectionKey: string): string[] {
  const lines = splitLines(compose);
  const header = `  ${sectionKey}:`;
  const collected: string[] = [];
  let active = false;

  for (const line of lines) {
    if (!active) {
      if (line === header || line.startsWith(`${header} `)) {
        active = true;
      }
      continue;
    }
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const indent = leadingSpacesCount(line);
    if (indent <= 2 && trimmed.includes(':')) {
      break;
    }
    collected.push(line);
  }
  return collected;
}

function hasFlagWithValue(content: string, flag: string, expectedValue: string): boolean {
  for (const line of splitLines(content)) {
    const tokens = splitWhitespaceTokens(line);
    for (let i = 0; i < tokens.length - 1; i += 1) {
      if (tokens[i] === flag && tokens[i + 1] === expectedValue) {
        return true;
      }
    }
  }
  return false;
}

function extractListItemValue(line: string): string | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith('-')) return null;
  const rest = trimmed.slice(1).trim();
  if (!rest) return null;
  return stripSurroundingQuotes(rest);
}

function isPortMappingCandidate(entry: string): boolean {
  if (entry.startsWith('/') || entry.includes(':/') || entry.includes(':ro') || entry.includes(':rw')) {
    return false;
  }
  const lastColon = entry.lastIndexOf(':');
  if (lastColon <= 0 || lastColon === entry.length - 1) {
    return false;
  }
  return isDigitsOnly(entry.slice(lastColon + 1));
}

function countOccurrences(text: string, needle: string): number {
  let count = 0;
  let offset = 0;
  while (true) {
    const idx = text.indexOf(needle, offset);
    if (idx === -1) break;
    count += 1;
    offset = idx + needle.length;
  }
  return count;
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
    let lastUser: string | undefined;
    for (const line of splitLines(item.content)) {
      const tokens = splitWhitespaceTokens(line);
      if (tokens.length >= 2 && tokens[0] === 'USER') {
        lastUser = tokens[1];
      }
    }
    const hasUid1001 = hasFlagWithValue(item.content, '--uid', '1001') && hasFlagWithValue(item.content, '--gid', '1001');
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
    const hasSockMount = splitLines(src.content)
      .filter((line) => !line.trim().startsWith('#'))
      .some((line) => line.toLowerCase().includes('docker.sock'));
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

  const portMappings: string[] = [];
  for (const line of splitLines(manifests.compose)) {
    const item = extractListItemValue(line);
    if (item && isPortMappingCandidate(item)) {
      portMappings.push(item);
    }
  }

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

  const internalNetLines = extractComposeIndentedSection(manifests.compose, 'winhood_scanner_internal');
  const hasInternalNetwork = internalNetLines.some((line) => isYamlKeyValue(line, 'internal', 'true'));
  if (hasInternalNetwork) {
    evidence.push('rede winhood_scanner_internal configurada com internal: true');
  } else {
    findings.push('Rede winhood_scanner_internal sem internal: true.');
  }

  const workerLines = extractComposeIndentedSection(manifests.compose, 'winhood-scanner-worker');
  if (workerLines.length === 0) {
    findings.push('Serviço winhood-scanner-worker não encontrado em docker-compose.yml.');
  } else {
    if (workerLines.some((line) => line.trim().startsWith('ports:'))) {
      findings.push('winhood-scanner-worker não deve expor portas ao host.');
    } else {
      evidence.push('winhood-scanner-worker sem publicação de portas no host');
    }
    if (workerLines.some((line) => line.includes('winhood_public'))) {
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

  const workerLines = extractComposeIndentedSection(manifests.compose, 'winhood-scanner-worker');
  if (workerLines.some((line) => isYamlKeyValue(line, 'read_only', 'true'))) {
    evidence.push('winhood-scanner-worker com read_only: true');
  } else {
    findings.push('winhood-scanner-worker sem read_only: true.');
  }

  const tmpfsEntries: string[] = [];
  for (const line of splitLines(manifests.compose)) {
    const entry = extractListItemValue(line);
    if (entry && entry.startsWith('/') && entry.includes(':') && (entry.includes('noexec') || entry.includes('size='))) {
      tmpfsEntries.push(entry);
    }
  }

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

  const lines = splitLines(manifests.compose);
  let capDropCount = 0;
  let noNewPrivsCount = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i]!.trim();
    if (trimmed === 'cap_drop:' && i + 1 < lines.length && extractListItemValue(lines[i + 1]!) === 'ALL') {
      capDropCount += 1;
    }
    if (trimmed.includes('no-new-privileges:true')) {
      noNewPrivsCount += 1;
    }
  }

  if (capDropCount >= 2) {
    evidence.push(`cap_drop: [ALL] aplicado em ${capDropCount} serviços core`);
  } else {
    findings.push(`cap_drop: [ALL] encontrado em apenas ${capDropCount} serviço(s) (esperado >= 2).`);
  }

  if (noNewPrivsCount >= 2) {
    evidence.push(`no-new-privileges:true aplicado em ${noNewPrivsCount} serviços`);
  } else {
    findings.push(`no-new-privileges:true encontrado em apenas ${noNewPrivsCount} serviço(s).`);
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

  let memCount = 0;
  let pidsCount = 0;
  let cpuCount = 0;

  for (const line of splitLines(manifests.compose)) {
    if (leadingSpacesCount(line) === 0) continue;
    const memVal = getYamlKeyValue(line, 'mem_limit');
    if (memVal) memCount += 1;

    const pidsVal = getYamlKeyValue(line, 'pids_limit');
    if (pidsVal && isDigitsOnly(pidsVal)) pidsCount += 1;

    const cpuVal = getYamlKeyValue(line, 'cpus');
    if (cpuVal && isDecimalNumber(cpuVal)) cpuCount += 1;
  }

  if (memCount >= 2) {
    evidence.push(`mem_limit definido (${memCount} serviços)`);
  } else {
    findings.push('mem_limit ausente nos serviços principais.');
  }

  if (pidsCount >= 2) {
    evidence.push(`pids_limit definido (${pidsCount} serviços)`);
  } else {
    findings.push('pids_limit ausente nos serviços principais.');
  }

  if (cpuCount >= 1) {
    evidence.push(`cpus definido (${cpuCount} serviço(s))`);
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

function extractEnvVarValue(content: string, varName: string): string | null {
  const prefix = `${varName}=`;
  for (const line of splitLines(content)) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
    for (const rawToken of splitWhitespaceTokens(trimmed)) {
      if (!rawToken.startsWith(prefix)) continue;
      let val = rawToken.slice(prefix.length);
      if (val.endsWith('\\')) {
        val = val.slice(0, -1);
      }
      val = stripSurroundingQuotes(val);
      if (val.length > 0) return val;
    }
  }
  return null;
}

function isDedicatedWorkspaceDirectory(dirPath: string): boolean {
  if (!dirPath.startsWith('/')) return false;
  const segments = dirPath.split('/').filter((segment) => segment.length > 0);
  if (segments.length < 2) return false;
  return segments[segments.length - 1] === 'winhood-workspaces';
}

function lineHasChmod700Path(line: string, targetPath: string): boolean {
  if (!line.includes(targetPath)) return false;
  const tokens = splitWhitespaceTokens(line);
  for (let i = 0; i < tokens.length - 1; i += 1) {
    if (tokens[i] === 'chmod' && tokens[i + 1] === '700') {
      return tokens.slice(i + 2).some((token) => {
        const cleaned = stripSurroundingQuotes(token.endsWith('\\') ? token.slice(0, -1) : token);
        return cleaned === targetPath;
      });
    }
  }
  return false;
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
    const workspaceDir = extractEnvVarValue(item.content, 'WINHOOD_TEMP_WORKSPACE_DIR');
    if (workspaceDir && isDedicatedWorkspaceDirectory(workspaceDir)) {
      evidence.push(`${item.name}: WINHOOD_TEMP_WORKSPACE_DIR configurado (${workspaceDir})`);
    } else if (workspaceDir) {
      findings.push(
        `${item.name}: WINHOOD_TEMP_WORKSPACE_DIR deve apontar para subdiretório dedicado (encontrado: ${workspaceDir}).`,
      );
      continue;
    } else {
      findings.push(`${item.name}: WINHOOD_TEMP_WORKSPACE_DIR não configurado.`);
      continue;
    }

    if (splitLines(item.content).some((line) => lineHasChmod700Path(line, workspaceDir))) {
      evidence.push(`${item.name}: permissão restritiva chmod 700 em ${workspaceDir}`);
    } else {
      findings.push(`${item.name}: permissão chmod 700 ausente para ${workspaceDir}.`);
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

function extractDockerfileFromImage(line: string): string | null {
  const tokens = splitWhitespaceTokens(line);
  if (tokens.length < 2 || tokens[0]!.toUpperCase() !== 'FROM') return null;
  let idx = 1;
  while (idx < tokens.length && tokens[idx]!.startsWith('--')) {
    idx += 1;
  }
  return tokens[idx] ?? null;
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
    const fromLines: string[] = [];
    for (const line of splitLines(item.content)) {
      const img = extractDockerfileFromImage(line);
      if (img) fromLines.push(img);
    }
    if (fromLines.length === 0) {
      findings.push(`${item.name}: nenhuma instrução FROM encontrada.`);
    }
    for (const img of fromLines) {
      if (img.toLowerCase().endsWith(':latest') || !img.includes(':')) {
        findings.push(`${item.name}: imagem base mutável sem tag fixada (${img}).`);
      } else {
        evidence.push(`${item.name}: FROM ${img}`);
      }
    }
  }

  if (manifests.workerDockerfile) {
    const shaChecks = countOccurrences(manifests.workerDockerfile, 'sha256sum -c');
    const tlsChecks = countOccurrences(manifests.workerDockerfile, "--proto '=https' --tlsv1.2");
    if (shaChecks >= 4) {
      evidence.push(`Dockerfile.scanner-worker: ${shaChecks} verificações sha256sum -c de binários externos`);
    } else {
      findings.push(`Dockerfile.scanner-worker possui apenas ${shaChecks} verificação(ões) sha256sum -c (esperado >= 4).`);
    }
    if (tlsChecks >= 4) {
      evidence.push(`Dockerfile.scanner-worker: ${tlsChecks} downloads com HTTPS/TLS 1.2 obrigatório`);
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
    let hasKeystorePlaceholder = false;
    let hasWorkerPlaceholder = false;
    let hasRealHexSecret = false;

    for (const line of splitLines(manifests.envExample)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx <= 0) continue;
      const key = trimmed.slice(0, eqIdx).trim();
      const val = trimmed.slice(eqIdx + 1).trim();
      if (key === 'WINHOOD_KEYSTORE_MASTER_SECRET' && val.toLowerCase().startsWith('replace-with')) {
        hasKeystorePlaceholder = true;
      }
      if (key === 'WINHOOD_SCANNER_WORKER_TOKEN' && val.toLowerCase().startsWith('replace-with')) {
        hasWorkerPlaceholder = true;
      }
      if (
        (key === 'WINHOOD_KEYSTORE_MASTER_SECRET' || key === 'WINHOOD_SCANNER_WORKER_TOKEN') &&
        val.length === 64 &&
        isHexTokenOfMinLen(val, 64)
      ) {
        hasRealHexSecret = true;
      }
    }

    if (hasKeystorePlaceholder && hasWorkerPlaceholder) {
      evidence.push('.env.docker.example contém apenas placeholders (sem segredos reais)');
    } else {
      findings.push('.env.docker.example não utiliza placeholders explícitos para segredos obrigatórios.');
    }
    if (hasRealHexSecret) {
      findings.push('.env.docker.example contém possível segredo hexadecimal real de 64 caracteres.');
    }
  }

  if (manifests.compose) {
    const hasEmbeddedSecret = splitLines(manifests.compose).some((line) => {
      const k1 = getYamlKeyValue(line, 'WINHOOD_KEYSTORE_MASTER_SECRET');
      const k2 = getYamlKeyValue(line, 'WINHOOD_SCANNER_WORKER_TOKEN');
      return (k1 !== null && isHexTokenOfMinLen(k1, 32)) || (k2 !== null && isHexTokenOfMinLen(k2, 32));
    });
    if (hasEmbeddedSecret) {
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
    const hasHealthcheck = splitLines(item.content).some((line) => {
      const tokens = splitWhitespaceTokens(line);
      return tokens[0] === 'HEALTHCHECK';
    });
    if (hasHealthcheck && item.content.includes(item.endpoint)) {
      evidence.push(`${item.name}: HEALTHCHECK configurado em ${item.endpoint}`);
    } else {
      findings.push(`${item.name}: HEALTHCHECK ausente ou sem verificação em ${item.endpoint}.`);
    }
  }

  const hasServiceHealthy = manifests.compose
    ? splitLines(manifests.compose).some((line) => isYamlKeyValue(line, 'condition', 'service_healthy'))
    : false;
  if (hasServiceHealthy) {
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

function extractYamlScalar(blockLines: string[], key: string): string | null {
  for (const line of blockLines) {
    const trimmed = line.trim();
    if (trimmed.startsWith(`${key}:`)) {
      const value = trimmed.slice(key.length + 1).trim().replace(/^['"]|['"]$/g, '');
      return value || null;
    }
  }
  return null;
}

function extractYamlListSection(blockLines: string[], key: string): string[] {
  const results: string[] = [];
  let inSection = false;
  let sectionIndent = -1;
  for (const rawLine of blockLines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    if (!inSection) {
      if (trimmed === `${key}:`) {
        inSection = true;
        sectionIndent = indent;
      }
      continue;
    }
    if (indent <= sectionIndent) {
      break;
    }
    if (trimmed.startsWith('- ')) {
      results.push(trimmed.slice(2).trim().replace(/^['"]|['"]$/g, ''));
    }
  }
  return results;
}

function applyServiceSpecificAuditChecks(
  service: DockerServiceAuditSummary['service'],
  blockText: string,
  networks: string[],
  memLimit: string | null,
  pidsLimit: string | null,
  evidence: string[],
  findings: string[],
): void {
  if (service === 'winhood-scanner-worker') {
    if (networks.length === 1 && networks[0] === 'winhood_scanner_internal') {
      evidence.push('network_isolation=AIR_GAPPED_INTERNAL_ONLY');
    } else {
      findings.push('winhood-scanner-worker não está isolado exclusivamente em winhood_scanner_internal.');
    }
    if (!blockText.includes('read_only: true')) {
      findings.push('winhood-scanner-worker sem read_only: true.');
    }
    return;
  }

  if (service === 'ollama') {
    if (memLimit) evidence.push(`mem_limit=${memLimit}`);
    else findings.push('ollama sem mem_limit explícito.');
    if (pidsLimit) evidence.push(`pids_limit=${pidsLimit}`);
    else findings.push('ollama sem pids_limit explícito.');
    if (blockText.includes('127.0.0.1:11434:11434')) {
      evidence.push('port_binding=LOOPBACK_ONLY_11434');
    } else {
      findings.push('ollama não restringe porta 11434 a 127.0.0.1.');
    }
    return;
  }

  if (service === 'winhood') {
    if (memLimit) evidence.push(`mem_limit=${memLimit}`);
    if (pidsLimit) evidence.push(`pids_limit=${pidsLimit}`);
  }
}

function auditSingleComposeService(
  service: DockerServiceAuditSummary['service'],
  manifests: LoadedManifests,
): DockerServiceAuditSummary {
  const blockLines = extractComposeIndentedSection(manifests.compose || '', service);
  if (blockLines.length === 0) {
    return {
      service,
      present: false,
      status: service === 'sonar-local' ? 'NOT_EXECUTED' : 'FAILED',
      networks: [],
      hasHealthcheck: false,
      hasNoNewPrivileges: false,
      memLimit: null,
      pidsLimit: null,
      findings: service === 'sonar-local' ? [] : [`Serviço ${service} ausente no docker-compose.yml.`],
      evidence: [],
    };
  }

  const blockText = blockLines.join('\n');
  const networks = extractYamlListSection(blockLines, 'networks');
  const memLimit = extractYamlScalar(blockLines, 'mem_limit');
  const pidsLimit = extractYamlScalar(blockLines, 'pids_limit');
  const hasNoNewPrivileges = blockText.includes('no-new-privileges:true');
  const hasComposeHealthcheck = blockLines.some((l: string) => l.trim().startsWith('healthcheck:'));
  const hasDockerfileHealthcheck =
    (service === 'winhood' && Boolean(manifests.dockerfile?.includes('HEALTHCHECK'))) ||
    (service === 'winhood-scanner-worker' && Boolean(manifests.workerDockerfile?.includes('HEALTHCHECK')));
  const hasHealthcheck = hasComposeHealthcheck || hasDockerfileHealthcheck;

  const evidence: string[] = [];
  const findings: string[] = [];
  if (networks.length > 0) evidence.push(`networks=[${networks.join(', ')}]`);
  if (hasNoNewPrivileges) evidence.push('security_opt=no-new-privileges:true');
  else findings.push(`${service}: security_opt no-new-privileges:true ausente.`);
  if (hasHealthcheck) evidence.push('healthcheck=CONFIGURED');
  else findings.push(`${service}: healthcheck não configurado.`);

  applyServiceSpecificAuditChecks(service, blockText, networks, memLimit, pidsLimit, evidence, findings);

  return {
    service,
    present: true,
    status: findings.length === 0 ? 'PASSED' : 'FAILED',
    networks,
    hasHealthcheck,
    hasNoNewPrivileges,
    memLimit,
    pidsLimit,
    findings,
    evidence,
  };
}

function buildIndividualServiceAudits(manifests: LoadedManifests): DockerServiceAuditSummary[] {
  const serviceNames: Array<DockerServiceAuditSummary['service']> = [
    'winhood',
    'winhood-scanner-worker',
    'ollama',
    'sonar-local',
  ];
  return serviceNames.map((service) => auditSingleComposeService(service, manifests));
}

function buildSupplementaryManifestDigests(rootDir: string): {
  digests: DockerManifestDigest[];
  dockerignoreText: string | null;
  envGenericExampleText: string | null;
} {
  const readOne = (rel: string): { text: string | null; digest: DockerManifestDigest } => {
    const full = path.join(rootDir, rel);
    if (!fs.existsSync(full)) {
      return { text: null, digest: { file: rel, exists: false, bytes: 0, sha256: null } };
    }
    const text = fs.readFileSync(full, 'utf8');
    return {
      text,
      digest: {
        file: rel,
        exists: true,
        bytes: Buffer.byteLength(text, 'utf8'),
        sha256: sha256Text(text),
      },
    };
  };
  const dockerignore = readOne('.dockerignore');
  const envGeneric = readOne('.env.example');
  return {
    digests: [dockerignore.digest, envGeneric.digest],
    dockerignoreText: dockerignore.text,
    envGenericExampleText: envGeneric.text,
  };
}

function detectConcreteSecretsInTemplate(name: string, text: string | null): string[] {
  if (!text) return [];
  const detected: string[] = [];
  const secretVars = [
    'WINHOOD_KEYSTORE_MASTER_SECRET',
    'WINHOOD_SCANNER_WORKER_TOKEN',
    'OPENAI_API_KEY',
    'DEEPSEEK_API_KEY',
  ];
  for (const line of splitLines(text)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    for (const secretVar of secretVars) {
      const val = extractEnvVarValue(trimmed, secretVar);
      if (val && !val.startsWith('replace-with-') && (isHexTokenOfMinLen(val, 32) || /^sk-[A-Za-z0-9_-]{20,}$/.test(val))) {
        detected.push(`${name}:${secretVar}`);
      }
    }
  }
  return detected;
}

function evaluateSecretHygiene(
  manifests: LoadedManifests,
  dockerignoreText: string | null,
  envGenericExampleText: string | null,
): DockerStaticSecurityAuditReport['secretHygiene'] {
  const concreteSecretsDetected = [
    ...detectConcreteSecretsInTemplate('.env.docker.example', manifests.envExample),
    ...detectConcreteSecretsInTemplate('.env.example', envGenericExampleText),
  ];

  const dockerignoreLines = dockerignoreText ? splitLines(dockerignoreText).map((l) => l.trim()) : [];
  const dockerignoreExcludesEnvSecrets =
    dockerignoreLines.includes('.env') && dockerignoreLines.includes('.env.docker');

  const composeWorkerUrl = manifests.compose
    ? splitLines(manifests.compose)
        .map((l) => {
          const m = /WINHOOD_SCANNER_WORKER_URL:\s*["']?([^"'\s]+)["']?/.exec(l);
          return m ? m[1] : null;
        })
        .find((v): v is string => Boolean(v)) || null
    : null;
  const envWorkerUrl = manifests.envExample
    ? extractEnvVarValue(manifests.envExample, 'WINHOOD_SCANNER_WORKER_URL')
    : null;
  const workerUrlParityWithCompose =
    !composeWorkerUrl || !envWorkerUrl ? true : composeWorkerUrl === envWorkerUrl;

  return {
    status: concreteSecretsDetected.length === 0 && workerUrlParityWithCompose ? 'PASSED' : 'FAILED',
    concreteSecretsDetected,
    dockerignoreExcludesEnvSecrets,
    workerUrlParityWithCompose,
  };
}

export function auditDockerProductionConfig(rootDir: string): DockerStaticSecurityAuditReport {
  const manifests = loadDockerManifests(rootDir);
  const supplementary = buildSupplementaryManifestDigests(rootDir);
  const serviceAudits = buildIndividualServiceAudits(manifests);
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

  const secretHygiene = evaluateSecretHygiene(
    manifests,
    supplementary.dockerignoreText,
    supplementary.envGenericExampleText,
  );

  const passedControls = controls.filter((c) => c.status === 'PASSED').length;
  const failedControls = controls.length - passedControls;
  const auditedAt = new Date().toISOString();
  const overallStatus: 'PASSED' | 'FAILED' = failedControls === 0 ? 'PASSED' : 'FAILED';

  const corePayload = {
    schemaVersion: '1.0.0' as const,
    auditScope: 'STATIC_MANIFEST_AUDIT' as const,
    runtimeExecutionStatus: 'NOT_EXECUTED' as const,
    auditedRoot: path.resolve(rootDir),
    overallStatus,
    totalControls: controls.length,
    passedControls,
    failedControls,
    manifests: manifests.digests,
    supplementaryManifests: supplementary.digests,
    serviceAudits,
    secretHygiene,
    controls,
  };

  return {
    ...corePayload,
    auditedAt,
    reportSha256: sha256Text(JSON.stringify(corePayload)),
  };
}
