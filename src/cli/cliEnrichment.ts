import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { AnalyzerRegistry, EXTERNAL_STATIC_ENGINES } from '../analyzers/AnalyzerRegistry';
import { FindingNormalizer } from '../analyzers/FindingNormalizer';
import type { AnalysisScope } from '../analyzers/types';
import { CoverageReportParser } from '../execution/CoverageReportParser';
import type {
  NormalizedFinding,
  ParsedCoverageReportSummary,
  SeverityLevel,
} from '../types/benchmark';
import type { ScannerToolId, ScannerToolJobOutput } from '../worker/ScannerJobOrchestrator';

export const DEFAULT_WORKER_TOOL_IDS: ScannerToolId[] = [
  'semgrep',
  'gitleaks',
  'eslint',
  'ruff',
  'bandit',
  'osv-scanner',
  'syft',
  'grype',
];

const AUTO_COVERAGE_CANDIDATES = [
  'coverage/lcov.info',
  'lcov.info',
  'coverage/coverage-final.json',
  'jacoco.xml',
  'target/site/jacoco/jacoco.xml',
  'build/reports/jacoco/test/jacocoTestReport.xml',
  'cobertura.xml',
  'coverage/cobertura-coverage.xml',
  'coverage.xml',
];

const SEVERITY_PRIORITY: Record<string, number> = {
  BLOCKER: 6,
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

export type DeduplicatedFinding = NormalizedFinding & {
  fingerprint: string;
  corroboratedToolIds?: string[];
};

export interface WorkerExecutionSummary {
  toolId: string;
  state: string;
  version: string | null;
  findingsCount: number;
  durationMs: number;
  outputValidated: boolean;
  limitations: string[];
}

export interface CliWorkerDispatchOutcome {
  endpointUsed: string;
  jobId: string;
  findings: NormalizedFinding[];
  executions: WorkerExecutionSummary[];
}

export interface CliGitMetadata {
  branch: string | null;
  commitSha: string | null;
}

export interface CliPushResult {
  ok: boolean;
  status: number;
  url: string;
  projectId?: string;
  runId?: string;
  error?: string;
}

function assertHttpUrl(rawUrl: string, flagName: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL for ${flagName}: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol for ${flagName}: only http:// and https:// are allowed.`);
  }
  return parsed;
}

function isCoverageCandidateFile(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return (
    lower.endsWith('lcov.info') ||
    lower.endsWith('.lcov') ||
    (lower.includes('jacoco') && lower.endsWith('.xml')) ||
    (lower.includes('cobertura') && lower.endsWith('.xml')) ||
    lower === 'coverage.xml' ||
    lower.endsWith('coverage-final.json')
  );
}

function collectCoverageFromDir(dirPath: string, targetDir: string, outMap: Record<string, string>, depth = 0): void {
  if (depth > 4) return;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      collectCoverageFromDir(full, targetDir, outMap, depth + 1);
    } else if (entry.isFile() && isCoverageCandidateFile(entry.name)) {
      const stat = fs.statSync(full);
      if (stat.size <= 20 * 1024 * 1024) {
        const rel = path.relative(targetDir, full).replace(/\\/g, '/');
        outMap[rel] = fs.readFileSync(full, 'utf8');
      }
    }
  }
}

export function loadCoverageSummary(
  targetDir: string,
  explicitCoverageArg?: string
): ParsedCoverageReportSummary {
  const covFilesMap: Record<string, string> = {};

  if (explicitCoverageArg && explicitCoverageArg.trim()) {
    const rawPaths = explicitCoverageArg
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const rawPath of rawPaths) {
      const fromCwd = path.resolve(rawPath);
      const fromTarget = path.resolve(targetDir, rawPath);
      const resolved = fs.existsSync(fromCwd) ? fromCwd : fs.existsSync(fromTarget) ? fromTarget : null;
      if (!resolved) {
        throw new Error(`Coverage report path not found: ${rawPath}`);
      }
      const stat = fs.statSync(resolved);
      if (stat.isDirectory()) {
        collectCoverageFromDir(resolved, targetDir, covFilesMap);
      } else if (stat.isFile()) {
        const rel = path.relative(targetDir, resolved).replace(/\\/g, '/');
        const key = rel && !rel.startsWith('..') ? rel : path.basename(resolved);
        covFilesMap[key] = fs.readFileSync(resolved, 'utf8');
      }
    }
  } else {
    for (const relCandidate of AUTO_COVERAGE_CANDIDATES) {
      const full = path.join(targetDir, relCandidate);
      if (fs.existsSync(full) && fs.statSync(full).isFile()) {
        covFilesMap[relCandidate] = fs.readFileSync(full, 'utf8');
      }
    }
  }

  return CoverageReportParser.parseFromFilesMap(covFilesMap);
}

export function normalizeFindingFilePath(rawPath: string): string {
  let clean = String(rawPath || 'unknown').trim().replace(/\\/g, '/');
  const wsMarker = '/winhood-workspaces/';
  const wsIdx = clean.indexOf(wsMarker);
  if (wsIdx >= 0) {
    const afterMarker = clean.slice(wsIdx + wsMarker.length);
    const slashIdx = afterMarker.indexOf('/');
    if (slashIdx >= 0) {
      clean = afterMarker.slice(slashIdx + 1);
    }
  }
  while (clean.startsWith('./')) {
    clean = clean.slice(2);
  }
  return clean || 'unknown';
}

function canonicalizeCwe(cwe?: string): string | null {
  if (!cwe) return null;
  const match = /CWE-(\d+)/i.exec(cwe);
  return match ? `CWE-${Number.parseInt(match[1]!, 10)}` : cwe.trim().toUpperCase();
}

export function computeFindingFingerprint(finding: NormalizedFinding): string {
  const filePath = normalizeFindingFilePath(finding.filePath);
  const lineNumber = Math.max(0, Number(finding.lineNumber || 0));
  const cveKey = finding.cve ? String(finding.cve).trim().toUpperCase() : null;
  const cweKey = canonicalizeCwe(finding.cwe);
  const ruleKey = String(finding.originalRuleId || '').trim().toLowerCase();
  const discriminator = cveKey || cweKey || `${finding.category}:${ruleKey}`;
  return crypto
    .createHash('sha256')
    .update(JSON.stringify({ filePath, lineNumber, discriminator }), 'utf8')
    .digest('hex');
}

function scoreFindingPriority(finding: NormalizedFinding): number {
  const isNative =
    finding.originType === 'WINHOOD_TAINT_AST' ||
    finding.originType === 'WINHOOD_NATIVE_STATIC' ||
    finding.originType === 'WINHOOD_SCA_ENGINE';
  const sevScore = SEVERITY_PRIORITY[String(finding.severity || 'INFO').toUpperCase()] ?? 1;
  return (isNative ? 100 : 50) + sevScore * 10 + (finding.validationStatus === 'VALIDATED' ? 5 : 0);
}

export function deduplicateFindingsDeterministically(
  findings: NormalizedFinding[]
): DeduplicatedFinding[] {
  const normalizedList: DeduplicatedFinding[] = findings.map((f) => {
    const filePath = normalizeFindingFilePath(f.filePath);
    const normalized: NormalizedFinding = {
      ...f,
      filePath,
      component: filePath,
    };
    return {
      ...normalized,
      fingerprint: computeFindingFingerprint(normalized),
    };
  });

  normalizedList.sort(
    (a, b) =>
      a.filePath.localeCompare(b.filePath) ||
      a.lineNumber - b.lineNumber ||
      a.fingerprint.localeCompare(b.fingerprint) ||
      a.toolId.localeCompare(b.toolId) ||
      a.originalRuleId.localeCompare(b.originalRuleId)
  );

  const byFingerprint = new Map<string, DeduplicatedFinding>();
  for (const item of normalizedList) {
    const existing = byFingerprint.get(item.fingerprint);
    if (!existing) {
      byFingerprint.set(item.fingerprint, item);
      continue;
    }

    const combinedTools = new Set<string>([
      existing.toolId,
      ...(existing.corroboratedToolIds || []),
      item.toolId,
      ...(item.corroboratedToolIds || []),
    ]);

    const winner =
      scoreFindingPriority(item) > scoreFindingPriority(existing) ? item : existing;
    const corroborated = Array.from(combinedTools).sort((a, b) => a.localeCompare(b));
    byFingerprint.set(item.fingerprint, {
      ...winner,
      corroboratedToolIds: corroborated.length > 1 ? corroborated : undefined,
    });
  }

  return Array.from(byFingerprint.values()).sort(
    (a, b) =>
      a.filePath.localeCompare(b.filePath) ||
      a.lineNumber - b.lineNumber ||
      a.originalRuleId.localeCompare(b.originalRuleId) ||
      a.toolId.localeCompare(b.toolId)
  );
}

function mapExternalScaSeverity(raw?: string): SeverityLevel {
  const upper = String(raw || '').toUpperCase();
  if (upper === 'CRITICAL') return 'CRITICAL';
  if (upper === 'HIGH') return 'HIGH';
  if (upper === 'MEDIUM' || upper === 'MODERATE') return 'MEDIUM';
  if (upper === 'LOW') return 'LOW';
  return 'MEDIUM';
}

function buildGrypeFindingFromMatch(
  m: {
    vulnerability?: { id?: string; severity?: string; description?: string; fix?: { versions?: string[] } };
    artifact?: { name?: string; version?: string; locations?: Array<{ path?: string }> };
  },
  scope: AnalysisScope,
  toolVersion: string,
  idx: number,
  collectedAt?: string
): NormalizedFinding | null {
  const vuln = m.vulnerability;
  const artifact = m.artifact;
  if (!vuln?.id || !artifact?.name) return null;
  const vulnId = vuln.id;
  const pkgName = artifact.name;
  const pkgVer = artifact.version || 'unknown';
  const locPath = normalizeFindingFilePath(artifact.locations?.[0]?.path || 'package.json');
  const fixVersions = vuln.fix?.versions ?? [];
  const remediation =
    fixVersions.length > 0
      ? `Atualizar ${pkgName} para versão corrigida: ${fixVersions.join(', ')}.`
      : `Atualizar ou substituir dependência vulnerável ${pkgName}.`;

  const normalized = FindingNormalizer.fromAstCandidate({
    candidate: {
      ruleId: vulnId,
      title: `Grype SCA ${vulnId} em ${pkgName}@${pkgVer}`,
      description:
        vuln.description ||
        `Vulnerabilidade ${vulnId} detectada pelo Grype na dependência ${pkgName}@${pkgVer}.`,
      category: 'SCA',
      severity: mapExternalScaSeverity(vuln.severity),
      cwe: 'CWE-1395',
      filePath: locPath,
      lineNumber: 1,
      endLineNumber: 1,
      snippet: `${pkgName}@${pkgVer}`,
      remediation,
      detectionMethod: 'STATIC_PATTERN',
      confidence: 'HIGH',
      effortMinutes: 20,
    },
    scope,
    toolName: 'Grype SCA Scanner',
    toolVersion,
    filesMap: scope.filesMap,
    index: idx,
    collectedAt,
  });
  return {
    ...normalized,
    toolId: 'grype',
    cve: /^CVE-/i.test(vulnId) ? vulnId : undefined,
    originType: 'EXTERNAL_TOOL_EXECUTION',
    validationStatus: 'UNVERIFIED',
    lifecycleState: 'UNVERIFIED',
  };
}

function parseGrypePayload(
  payload: unknown,
  scope: AnalysisScope,
  toolVersion: string,
  collectedAt?: string
): NormalizedFinding[] {
  const matches = (payload as { matches?: unknown[] } | null)?.matches;
  if (!Array.isArray(matches)) return [];
  const findings: NormalizedFinding[] = [];
  for (let idx = 0; idx < matches.length; idx++) {
    const built = buildGrypeFindingFromMatch(
      matches[idx] as Parameters<typeof buildGrypeFindingFromMatch>[0],
      scope,
      toolVersion,
      idx,
      collectedAt
    );
    if (built) findings.push(built);
  }
  return findings;
}

function resolveOsvCveAlias(vulnId: string, aliases?: string[]): string | undefined {
  const aliasCve = (aliases || []).find((a) => /^CVE-/i.test(a));
  if (aliasCve) return aliasCve;
  return /^CVE-/i.test(vulnId) ? vulnId : undefined;
}

function buildOsvFindingForVulnerability(params: {
  vuln: {
    id?: string;
    summary?: string;
    details?: string;
    aliases?: string[];
    database_specific?: { severity?: string };
  };
  pkgName: string;
  pkgVer: string;
  filePath: string;
  scope: AnalysisScope;
  toolVersion: string;
  index: number;
  collectedAt?: string;
}): NormalizedFinding | null {
  const { vuln, pkgName, pkgVer, filePath, scope, toolVersion, index, collectedAt } = params;
  if (!vuln?.id) return null;
  const cve = resolveOsvCveAlias(vuln.id, vuln.aliases);
  const normalized = FindingNormalizer.fromAstCandidate({
    candidate: {
      ruleId: vuln.id,
      title: `OSV-Scanner ${vuln.id} em ${pkgName}@${pkgVer}`,
      description: vuln.summary || vuln.details || `Vulnerabilidade ${vuln.id} em ${pkgName}@${pkgVer}.`,
      category: 'SCA',
      severity: mapExternalScaSeverity(vuln.database_specific?.severity),
      cwe: 'CWE-1395',
      filePath,
      lineNumber: 1,
      endLineNumber: 1,
      snippet: `${pkgName}@${pkgVer}`,
      remediation: `Atualizar dependência ${pkgName} para uma versão sem o advisory ${vuln.id}.`,
      detectionMethod: 'STATIC_PATTERN',
      confidence: 'HIGH',
      effortMinutes: 20,
    },
    scope,
    toolName: 'OSV-Scanner SCA',
    toolVersion,
    filesMap: scope.filesMap,
    index,
    collectedAt,
  });
  return {
    ...normalized,
    toolId: 'osv-scanner',
    cve,
    originType: 'EXTERNAL_TOOL_EXECUTION',
    validationStatus: 'UNVERIFIED',
    lifecycleState: 'UNVERIFIED',
  };
}

function parseOsvPayload(
  payload: unknown,
  scope: AnalysisScope,
  toolVersion: string,
  collectedAt?: string
): NormalizedFinding[] {
  const results = (payload as { results?: unknown[] } | null)?.results;
  if (!Array.isArray(results)) return [];
  const findings: NormalizedFinding[] = [];
  let idx = 0;
  for (const res of results) {
    const rec = res as {
      source?: { path?: string };
      packages?: Array<{
        package?: { name?: string; version?: string };
        vulnerabilities?: Array<Parameters<typeof buildOsvFindingForVulnerability>[0]['vuln']>;
      }>;
    };
    const filePath = normalizeFindingFilePath(rec?.source?.path || 'package-lock.json');
    for (const pkg of rec?.packages || []) {
      const pkgName = pkg?.package?.name || 'unknown-package';
      const pkgVer = pkg?.package?.version || 'unknown';
      for (const vuln of pkg?.vulnerabilities || []) {
        const built = buildOsvFindingForVulnerability({
          vuln,
          pkgName,
          pkgVer,
          filePath,
          scope,
          toolVersion,
          index: idx++,
          collectedAt,
        });
        if (built) findings.push(built);
      }
    }
  }
  return findings;
}

const WORKER_TOOL_TO_DESCRIPTOR_ID: Record<string, string> = {
  semgrep: 'semgrep-opengrep',
  gitleaks: 'gitleaks-secrets',
  eslint: 'eslint-analyzer',
  ruff: 'ruff-python',
  bandit: 'bandit-python',
  codeql: 'codeql-cli',
  roslyn: 'roslyn-analyzers',
  spotbugs: 'spotbugs-java',
  checkstyle: 'checkstyle-java',
};

export function normalizeWorkerToolOutputs(
  results: ScannerToolJobOutput[],
  scope: AnalysisScope,
  collectedAt?: string
): { findings: NormalizedFinding[]; executions: WorkerExecutionSummary[] } {
  const findings: NormalizedFinding[] = [];
  const executions: WorkerExecutionSummary[] = [];

  for (const out of results) {
    const toolId = String(out.toolId || 'unknown');
    const toolVersion = out.version || 'worker';
    let parsedForTool: NormalizedFinding[] = [];

    if (out.state === 'COMPLETED' && out.normalizedPayload !== undefined && out.normalizedPayload !== null) {
      if (toolId === 'grype') {
        parsedForTool = parseGrypePayload(out.normalizedPayload, scope, toolVersion, collectedAt);
      } else if (toolId === 'osv-scanner') {
        parsedForTool = parseOsvPayload(out.normalizedPayload, scope, toolVersion, collectedAt);
      } else if (toolId === 'syft') {
        parsedForTool = [];
      } else {
        const descId = WORKER_TOOL_TO_DESCRIPTOR_ID[toolId];
        const desc = EXTERNAL_STATIC_ENGINES.find((e) => e.id === descId);
        if (desc) {
          const payloadText =
            typeof out.normalizedPayload === 'string'
              ? out.normalizedPayload
              : JSON.stringify(out.normalizedPayload);
          const parsed = AnalyzerRegistry.parseExternalJsonOutputWithValidation(
            desc,
            payloadText,
            scope,
            toolVersion
          );
          parsedForTool = parsed.findings.map((f) => ({
            ...f,
            toolId,
            filePath: normalizeFindingFilePath(f.filePath),
            component: normalizeFindingFilePath(f.filePath),
            collectedAt: collectedAt || f.collectedAt,
          }));
        }
      }
    }

    findings.push(...parsedForTool);
    executions.push({
      toolId,
      state: out.state,
      version: out.version,
      findingsCount: parsedForTool.length || out.findingsCount || 0,
      durationMs: out.durationMs || 0,
      outputValidated: Boolean(out.outputValidated),
      limitations: Array.isArray(out.limitations) ? out.limitations : [],
    });
  }

  return { findings, executions };
}

function buildWorkerDispatchOutcomeFromResponse(
  endpoint: string,
  fallbackJobId: string,
  data: {
    jobId?: string;
    results?: ScannerToolJobOutput[];
    job?: { jobId?: string; results?: ScannerToolJobOutput[] };
    findings?: NormalizedFinding[];
  },
  scope: AnalysisScope,
  collectedAt?: string
): CliWorkerDispatchOutcome {
  let rawResults: ScannerToolJobOutput[] = [];
  if (Array.isArray(data.results)) {
    rawResults = data.results;
  } else if (Array.isArray(data.job?.results)) {
    rawResults = data.job.results;
  }

  const normalized = normalizeWorkerToolOutputs(rawResults, scope, collectedAt);

  if (Array.isArray(data.findings)) {
    for (const directFinding of data.findings) {
      if (!directFinding || typeof directFinding !== 'object') continue;
      const fp = normalizeFindingFilePath(directFinding.filePath || 'unknown');
      normalized.findings.push({
        ...directFinding,
        toolId: directFinding.toolId || 'external-worker',
        filePath: fp,
        component: fp,
        collectedAt: collectedAt || directFinding.collectedAt || new Date().toISOString(),
      });
    }
  }

  return {
    endpointUsed: endpoint,
    jobId: data.jobId || data.job?.jobId || fallbackJobId,
    findings: normalized.findings,
    executions: normalized.executions,
  };
}

export function stripTrailingSlashes(pathname: string): string {
  let end = pathname.length;
  while (end > 0 && pathname.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return pathname.slice(0, end);
}

export async function dispatchToScannerWorker(params: {
  workerUrl: string;
  workerToken?: string;
  filesMap: Record<string, string>;
  toolIds?: ScannerToolId[];
  scope: AnalysisScope;
  timeoutMs?: number;
  collectedAt?: string;
}): Promise<CliWorkerDispatchOutcome> {
  const parsedUrl = assertHttpUrl(params.workerUrl, '--worker-url');
  const trimmedPath = stripTrailingSlashes(parsedUrl.pathname);
  const isDirectEndpoint =
    trimmedPath.endsWith('/worker/execute') || trimmedPath.endsWith('/api/scanner-worker/analyze');

  const candidateUrls = isDirectEndpoint
    ? [parsedUrl.toString()]
    : [
        `${parsedUrl.origin}${trimmedPath}/worker/execute`,
        `${parsedUrl.origin}${trimmedPath}/api/scanner-worker/analyze`,
      ];

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (params.workerToken && params.workerToken.trim()) {
    headers.Authorization = `Bearer ${params.workerToken.trim()}`;
  }

  const timeoutMs = Math.max(5_000, Math.min(180_000, params.timeoutMs ?? 60_000));
  const payload = {
    jobId: `cli-${params.scope.runId}`,
    toolIds: params.toolIds && params.toolIds.length > 0 ? params.toolIds : DEFAULT_WORKER_TOOL_IDS,
    filesMap: params.filesMap,
    timeoutMs,
  };

  let lastErr = 'Unable to reach scanner worker';
  for (let i = 0; i < candidateUrls.length; i++) {
    const endpoint = candidateUrls[i]!;
    const res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs + 15_000),
    });

    if (res.status === 404 && i < candidateUrls.length - 1) {
      continue;
    }

    if (!res.ok) {
      const errBody = await res.text().catch(() => '');
      lastErr = `Scanner worker returned HTTP ${res.status} at ${endpoint}: ${errBody.slice(0, 300)}`;
      throw new Error(lastErr);
    }

    const data = (await res.json()) as Parameters<typeof buildWorkerDispatchOutcomeFromResponse>[2];
    return buildWorkerDispatchOutcomeFromResponse(
      endpoint,
      payload.jobId,
      data,
      params.scope,
      params.collectedAt
    );
  }

  throw new Error(lastErr);
}

export function collectLocalGitMetadata(targetDir: string): CliGitMetadata {
  const gitCandidates =
    process.platform === 'win32'
      ? ['C:\\Program Files\\Git\\cmd\\git.exe', 'C:\\Program Files (x86)\\Git\\cmd\\git.exe']
      : ['/usr/bin/git', '/usr/local/bin/git', '/opt/homebrew/bin/git'];
  const gitBin = gitCandidates.find((c) => fs.existsSync(c)) || 'git';
  const safePathEnv =
    process.platform === 'win32'
      ? process.env.PATH || 'C:\\Windows\\System32;C:\\Program Files\\Git\\cmd'
      : '/usr/bin:/bin:/usr/local/bin';

  const runGit = (args: string[]): string | null => {
    try {
      const out = execFileSync(gitBin, args, {
        cwd: targetDir,
        encoding: 'utf8',
        shell: false,
        stdio: ['ignore', 'pipe', 'ignore'],
        env: { ...process.env, PATH: safePathEnv },
      }).trim();
      return out || null;
    } catch {
      return null;
    }
  };

  return {
    branch: runGit(['rev-parse', '--abbrev-ref', 'HEAD']),
    commitSha: runGit(['rev-parse', 'HEAD']),
  };
}

export async function pushCliRunToDashboard(params: {
  pushUrl: string;
  pushToken?: string;
  payload: Record<string, unknown>;
}): Promise<CliPushResult> {
  const parsedUrl = assertHttpUrl(params.pushUrl, '--push-url');
  const trimmedPath = stripTrailingSlashes(parsedUrl.pathname);
  const endpoint = trimmedPath.endsWith('/api/cli/ingest-run')
    ? parsedUrl.toString()
    : `${parsedUrl.origin}${trimmedPath}/api/cli/ingest-run`;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (params.pushToken && params.pushToken.trim()) {
    headers.Authorization = `Bearer ${params.pushToken.trim()}`;
  }

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(params.payload),
      signal: AbortSignal.timeout(30_000),
    });

    const text = await res.text();
    let parsed: Record<string, unknown> | null = null;
    try {
      parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
    } catch {
      parsed = null;
    }

    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        url: endpoint,
        error:
          (parsed && typeof parsed.message === 'string' && parsed.message) ||
          (parsed && typeof parsed.error === 'string' && parsed.error) ||
          text.slice(0, 300) ||
          `HTTP ${res.status}`,
      };
    }

    return {
      ok: true,
      status: res.status,
      url: endpoint,
      projectId: typeof parsed?.projectId === 'string' ? parsed.projectId : undefined,
      runId: typeof parsed?.runId === 'string' ? parsed.runId : undefined,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      url: endpoint,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
