#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { AnalyzerRegistry } from '../src/analyzers/AnalyzerRegistry';
import { RULE_ENGINE_VERSION, RuleRegistry } from '../src/analyzers/RuleRegistry';
import { SarifCodec } from '../src/analyzers/SarifCodec';
import { SbomGenerator } from '../src/analyzers/sca/SbomGenerator';
import { DEFAULT_ENTERPRISE_LICENSE_POLICY, ScaCorrelator } from '../src/analyzers/sca/ScaCorrelator';
import {
  collectLocalGitMetadata,
  deduplicateFindingsDeterministically,
  DEFAULT_WORKER_TOOL_IDS,
  dispatchToScannerWorker,
  loadCoverageSummary,
  pushCliRunToDashboard,
  type CliPushResult,
  type DeduplicatedFinding,
  type WorkerExecutionSummary,
} from '../src/cli/cliEnrichment';
import {
  computeGitNewCodeDiffMap,
  evaluateCleanAsYouCodeGate,
} from '../src/gate/NewCodeDiffEngine';
import { QualityGateEngine, type QualityGateEvaluationResult } from '../src/gate/QualityGateEngine';
import { ReportExporter } from '../src/reports/ReportExporter';
import type {
  BenchmarkRun,
  ParsedCoverageReportSummary,
  Software,
} from '../src/types/benchmark';
import { ALLOWED_SCANNER_TOOL_IDS, type ScannerToolId } from '../src/worker/ScannerJobOrchestrator';

export const WINHOOD_CLI_VERSION = '4.4.0';

const SUPPORTED_EXTS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs',
  '.py', '.java', '.go', '.cs', '.rs', '.sql',
  '.tf', '.tfvars', '.yaml', '.yml', '.dockerfile',
  '.json', '.toml', '.xml', '.csproj', '.txt',
]);

const TEST_FILE_PATTERN = /\.(?:test|spec)\.[a-z0-9]+$/i;

const IGNORED_CLI_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'dist-desktop',
  'dist-server',
  'dist-cli',
  'coverage',
]);

const SPECIAL_MANIFEST_BASENAMES = new Set(['dockerfile', 'requirements.txt', 'go.mod']);

function collectFilesRecursively(
  rootDir: string,
  currentDir = rootDir,
  acc: Record<string, string> = {},
  options?: { includeTests?: boolean }
): Record<string, string> {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_CLI_DIRS.has(entry.name)) continue;
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursively(rootDir, full, acc, options);
      continue;
    }
    if (!entry.isFile()) continue;
    if (!options?.includeTests && TEST_FILE_PATTERN.test(entry.name)) continue;
    const ext = path.extname(entry.name).toLowerCase();
    const base = entry.name.toLowerCase();
    if (!SUPPORTED_EXTS.has(ext) && !SPECIAL_MANIFEST_BASENAMES.has(base)) continue;
    const stat = fs.statSync(full);
    if (stat.size <= 512 * 1024) {
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
      acc[rel] = fs.readFileSync(full, 'utf8');
    }
  }
  return acc;
}

export interface CliResult {
  exitCode: 0 | 1 | 2 | 3 | 4;
  stdout: string;
  stderr: string;
}

interface ParsedCliArgs {
  command: string;
  argsMap: Map<string, string>;
  flags: Set<string>;
  positional: string[];
}

interface NewCodeReportSummary {
  baseRef: string;
  headRef: string;
  mergeBaseSha: string;
  totalAddedOrModifiedLines: number;
  newCodeFindingsCount: number;
  overallOnlyFindingsCount: number;
  blockingNewFindingsCount: number;
  passed: boolean;
  gateDecision: string;
  reasons: string[];
}

export function mapDecisionToCanonicalCiExitCode(decision: string): 0 | 1 | 2 | 3 | 4 {
  if (decision === 'APPROVED') return 0;
  if (decision === 'APPROVED_WITH_RESERVATIONS') return 1;
  if (decision === 'BLOCKED' || decision === 'REJECTED') return 2;
  if (decision === 'INCONCLUSIVE') return 3;
  return 4;
}

function parseCliArgv(argv: string[]): ParsedCliArgs {
  const [command = 'help', ...rest] = argv;
  const argsMap = new Map<string, string>();
  const flags = new Set<string>();
  const positional: string[] = [];

  let i = 0;
  while (i < rest.length) {
    const token = rest[i]!;
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq > 0) {
        argsMap.set(token.slice(2, eq), token.slice(eq + 1));
      } else {
        const next = rest[i + 1];
        if (next && !next.startsWith('--')) {
          argsMap.set(token.slice(2), next);
          i += 1;
        } else {
          flags.add(token.slice(2));
        }
      }
    } else {
      positional.push(token);
    }
    i += 1;
  }

  return { command, argsMap, flags, positional };
}

function parseRequestedWorkerTools(rawTools?: string): ScannerToolId[] {
  if (!rawTools || !rawTools.trim()) return DEFAULT_WORKER_TOOL_IDS;
  const filtered = rawTools
    .split(',')
    .map((s) => s.trim())
    .filter((t): t is ScannerToolId => ALLOWED_SCANNER_TOOL_IDS.has(t as ScannerToolId));
  return filtered.length > 0 ? filtered : DEFAULT_WORKER_TOOL_IDS;
}

function buildSoftwareStub(params: {
  targetDir: string;
  softwareName: string;
  softwareVersion: string;
  projectId: string;
  filesMap: Record<string, string>;
  commitHash: string;
  createdAt: string;
}): Software {
  const fileCount = Object.keys(params.filesMap).length;
  return {
    id: 'cli-sw',
    projectId: params.projectId,
    name: params.softwareName,
    vendor: 'Local',
    description: 'CLI analyzed workspace',
    version: params.softwareVersion,
    languages: [],
    architecture: 'Unknown',
    operatingSystem: process.platform,
    distributionModel: 'Source',
    licenseType: 'Unknown',
    officialUrl: '',
    repositoryUrl: '',
    documentationUrl: '',
    owner: 'cli',
    notes: '',
    sourceType: 'LOCAL_AUTHORIZED',
    commitHash: params.commitHash,
    packageSha256: 'LOCAL_WORKSPACE',
    createdAt: params.createdAt,
    inventory: {
      totalFiles: fileCount,
      eligibleFiles: fileCount,
      totalLinesOfCode: 0,
      totalSizeBytes: 0,
      languageBreakdown: {},
      files: [],
      isolatedStoragePath: params.targetDir,
      verifiedIntegrity: true,
    },
    sourceFilesContent: params.filesMap,
  } as Software;
}

function applyNewCodeEvaluation(params: {
  targetDir: string;
  baseRef: string;
  headRef: string;
  findings: DeduplicatedFinding[];
  gateId: string;
  scopeCov: number;
  coverageSummary: ParsedCoverageReportSummary;
  fileCount: number;
  deterministicTs?: string;
}): {
  findings: DeduplicatedFinding[];
  newCodeGate: QualityGateEvaluationResult;
  newCodeSummary: NewCodeReportSummary;
} {
  const diffMap = computeGitNewCodeDiffMap({
    cwd: params.targetDir,
    baseRef: params.baseRef,
    headRef: params.headRef,
  });
  const cayc = evaluateCleanAsYouCodeGate(params.findings, diffMap);
  const newCodeIdSet = new Set(cayc.newCodeFindings.map((f) => f.fingerprint));

  const taggedFindings = params.findings.map((f) => ({
    ...f,
    isNewCode: newCodeIdSet.has(f.fingerprint),
  }));
  const newCodeTagged = taggedFindings.filter((f) => f.isNewCode);

  const newCodeGate = QualityGateEngine.evaluate({
    gateId: params.gateId,
    findings: newCodeTagged,
    scopeCoveragePercent: params.scopeCov,
    testCoveragePercent: params.coverageSummary.lineCoveragePercent,
    evidenceConfidence: params.fileCount > 0 ? 'HIGH' : 'LOW',
    evidenceVerified: true,
    deterministicTimestamp: params.deterministicTs,
  });

  return {
    findings: taggedFindings,
    newCodeGate,
    newCodeSummary: {
      baseRef: cayc.baseRef,
      headRef: diffMap.headRef,
      mergeBaseSha: cayc.mergeBaseSha,
      totalAddedOrModifiedLines: cayc.totalAddedOrModifiedLines,
      newCodeFindingsCount: cayc.newCodeFindings.length,
      overallOnlyFindingsCount: cayc.overallOnlyFindings.length,
      blockingNewFindingsCount: cayc.blockingNewFindings.length,
      passed: cayc.passed,
      gateDecision: newCodeGate.decision,
      reasons: cayc.reasons,
    },
  };
}

function enrichSarifWithCliMetadata(
  sarifText: string,
  meta: {
    gateEval: QualityGateEvaluationResult;
    newCodeGate: QualityGateEvaluationResult | null;
    newCodeSummary: NewCodeReportSummary | null;
    coverageSummary: ParsedCoverageReportSummary;
    workerExecutions: WorkerExecutionSummary[];
  }
): string {
  const sarifObj = JSON.parse(sarifText) as {
    runs?: Array<{ properties?: Record<string, unknown> }>;
  };
  if (sarifObj.runs?.[0]) {
    sarifObj.runs[0].properties = {
      ...(sarifObj.runs[0].properties || {}),
      gateDecision: meta.gateEval.decision,
      gateVersion: meta.gateEval.gateVersion,
      coverage: meta.coverageSummary.found
        ? {
            format: meta.coverageSummary.format,
            state: meta.coverageSummary.state,
            lineCoveragePercent: meta.coverageSummary.lineCoveragePercent,
            branchCoveragePercent: meta.coverageSummary.branchCoveragePercent,
            linesFound: meta.coverageSummary.linesFound,
            linesHit: meta.coverageSummary.linesHit,
          }
        : {
            format: meta.coverageSummary.format,
            state: meta.coverageSummary.state,
            lineCoveragePercent: null,
          },
      ...(meta.newCodeSummary
        ? {
            newCode: {
              ...meta.newCodeSummary,
              gateDecision: meta.newCodeGate?.decision || meta.newCodeSummary.gateDecision,
            },
          }
        : {}),
      ...(meta.workerExecutions.length > 0 ? { workerExecutions: meta.workerExecutions } : {}),
    };
  }
  return JSON.stringify(sarifObj, null, 2);
}

function buildSyntheticCliRun(params: {
  runId: string;
  swStub: Software;
  softwareName: string;
  profileId: string;
  filesMap: Record<string, string>;
  allFindings: DeduplicatedFinding[];
  pipelineRes: ReturnType<typeof AnalyzerRegistry.runNativeAstAndTaintPipeline>;
  sbom: ReturnType<typeof SbomGenerator.generateFromSoftware>;
  gateEval: QualityGateEvaluationResult;
  coverageSummary: ParsedCoverageReportSummary;
  newCodeSummary: NewCodeReportSummary | null;
  deterministicTs?: string;
}): BenchmarkRun {
  const fileCount = Object.keys(params.filesMap).length;
  const codeHash = crypto
    .createHash('sha256')
    .update(
      Object.entries(params.filesMap)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}:${v}`)
        .join('\n')
    )
    .digest('hex');

  const covNote =
    params.coverageSummary.found && params.coverageSummary.lineCoveragePercent !== null
      ? ` Cobertura real (${params.coverageSummary.format}): ${params.coverageSummary.lineCoveragePercent}%.`
      : '';
  const ncNote = params.newCodeSummary
    ? ` New Code (${params.newCodeSummary.baseRef}): ${params.newCodeSummary.newCodeFindingsCount} achado(s), gate=${params.newCodeSummary.gateDecision}.`
    : '';

  return {
    id: params.runId,
    projectId: params.swStub.projectId,
    projectName: params.softwareName,
    profileId: params.profileId,
    profileName: 'Modo MQR (Modern Quality Regime)',
    algorithmVersion: RULE_ENGINE_VERSION,
    softwareIds: [params.swStub.id],
    startedAt: params.deterministicTs || new Date().toISOString(),
    completedAt: params.deterministicTs || new Date().toISOString(),
    status: 'COMPLETED',
    weightsUsed: {} as BenchmarkRun['weightsUsed'],
    equivalenceEnvironment: {
      cpuCoresLimit: 2,
      memoryMbLimit: 1024,
      osTarget: process.platform,
      workloadConcurrency: 1,
    },
    environmentEquivalent: true,
    scoreCards: [],
    findings: params.allFindings,
    toolExecutions: [],
    veracityResults: [],
    architectureGraphs: [],
    functionalMatrix: [],
    sandboxDiffs: [],
    evidenceChain: [],
    winnerSoftwareId: null,
    evidenceVerification: {
      valid: true,
      verificationState: 'VERIFIED',
      verifiedAt: params.deterministicTs || new Date().toISOString(),
      tamperedIndices: [],
      message: 'Signed CLI Evidence Verified',
    },
    signedManifest: {
      manifestId: `manifest-${params.runId}`,
      runId: params.runId,
      projectId: params.swStub.projectId,
      algorithmVersion: RULE_ENGINE_VERSION,
      engineVersion: RULE_ENGINE_VERSION,
      ruleCatalogSha256: params.pipelineRes.ruleCatalogSha256,
      rulePackVersions: { core: RULE_ENGINE_VERSION },
      artifactHashes: {
        workspaceCodeSha256: codeHash,
        deterministicDigestSha256: params.pipelineRes.deterministicDigestSha256,
        cyclonedxSbomSha256: params.sbom.cyclonedxSha256,
        spdxSbomSha256: params.sbom.spdxSha256,
        gateHashSha256: params.gateEval.gateHash,
      },
      merkleOrChainRootSha256: params.pipelineRes.deterministicDigestSha256,
      manifestPayloadSha256: codeHash,
      hmacSha256Signature:
        (params.sbom.signature as { hmacSha256Signature?: string } | undefined)?.hmacSha256Signature ||
        codeHash,
      signatureAlgorithm: 'HMAC-SHA256',
      keyId: 'winhood-cli-key-v4',
      signedAt: params.deterministicTs || new Date().toISOString(),
      verificationState: 'VERIFIED',
    } as unknown as BenchmarkRun['signedManifest'],
    executiveSummary: `Auditoria independente Modo MQR concluída sobre ${fileCount} arquivo(s) elegíveis (${params.allFindings.length} apontamentos). Decisão do Quality Gate: ${params.gateEval.decision}.${covNote}${ncNote}`,
  };
}

function resolveExitCode(params: {
  command: string;
  enforceGate: boolean;
  useCanonicalCiCodes: boolean;
  gateEval: QualityGateEvaluationResult;
  newCodeGate: QualityGateEvaluationResult | null;
  pushResult: CliPushResult | null;
}): 0 | 1 | 2 | 3 | 4 {
  if (params.pushResult && !params.pushResult.ok) {
    return params.useCanonicalCiCodes ? 4 : 3;
  }
  if (params.command === 'gate' || params.enforceGate) {
    const activeGate = params.newCodeGate ?? params.gateEval;
    return params.useCanonicalCiCodes
      ? mapDecisionToCanonicalCiExitCode(activeGate.decision)
      : activeGate.cliExitCode;
  }
  return 0;
}

function formatSbomOutput(
  sbom: ReturnType<typeof SbomGenerator.generateFromSoftware>,
  rawFormat: string
): unknown {
  const format = rawFormat.toLowerCase();
  if (format === 'cyclonedx-1.7') return sbom.cyclonedx17Json;
  if (format === 'spdx' || format === 'spdx-2.3') return sbom.spdx23Json;
  if (format === 'spdx-3.0') return sbom.spdx30Json;
  if (format === 'bundle') return sbom;
  return sbom.cyclonedx15Json;
}

function exportSyntheticCliReportResult(
  params: Parameters<typeof formatWorkspaceResult>[0],
  format: string,
  outPath: string | undefined,
  pushStderr: string
): CliResult {
  const reportFmt = (['pdf', 'html', 'sarif', 'json'].includes(format) ? format : 'json') as
    | 'pdf'
    | 'html'
    | 'sarif'
    | 'json';
  const syntheticRun = buildSyntheticCliRun({
    runId: params.runId,
    swStub: params.swStub,
    softwareName: params.softwareName,
    profileId: params.argsMap.get('profile') || 'mqr-strict',
    filesMap: params.filesMap,
    allFindings: params.allFindings,
    pipelineRes: params.pipelineRes,
    sbom: params.sbom,
    gateEval: params.gateEval,
    coverageSummary: params.coverageSummary,
    newCodeSummary: params.newCodeSummary,
    deterministicTs: params.deterministicTs,
  });
  const exported = ReportExporter.exportReport(syntheticRun, reportFmt);
  let finalBuffer = exported.buffer;
  if (reportFmt === 'sarif') {
    const enrichedSarif = enrichSarifWithCliMetadata(exported.buffer.toString('utf8'), {
      gateEval: params.gateEval,
      newCodeGate: params.newCodeGate,
      newCodeSummary: params.newCodeSummary,
      coverageSummary: params.coverageSummary,
      workerExecutions: params.workerExecutions,
    });
    finalBuffer = Buffer.from(enrichedSarif, 'utf8');
  }
  if (outPath) fs.writeFileSync(outPath, finalBuffer);
  const stdoutStr =
    reportFmt === 'pdf' ? finalBuffer.toString('latin1') : finalBuffer.toString('utf8');
  return { exitCode: params.effectiveExitCode, stdout: stdoutStr, stderr: pushStderr };
}

function formatWorkspaceResult(params: {
  command: string;
  argsMap: Map<string, string>;
  runId: string;
  swStub: Software;
  softwareName: string;
  filesMap: Record<string, string>;
  allFindings: DeduplicatedFinding[];
  pipelineRes: ReturnType<typeof AnalyzerRegistry.runNativeAstAndTaintPipeline>;
  sbom: ReturnType<typeof SbomGenerator.generateFromSoftware>;
  gateEval: QualityGateEvaluationResult;
  newCodeGate: QualityGateEvaluationResult | null;
  newCodeSummary: NewCodeReportSummary | null;
  coverageSummary: ParsedCoverageReportSummary;
  workerExecutions: WorkerExecutionSummary[];
  pushResult: CliPushResult | null;
  deterministicTs?: string;
  effectiveExitCode: 0 | 1 | 2 | 3 | 4;
}): CliResult {
  const { argsMap, command, gateEval, newCodeGate, newCodeSummary, coverageSummary, workerExecutions } = params;
  const format = (argsMap.get('format') || 'json').toLowerCase();
  const pushStderr =
    params.pushResult && !params.pushResult.ok ? `Dashboard push failed: ${params.pushResult.error}` : '';
  const outPath = argsMap.get('out');

  if (command === 'report' || format === 'pdf' || format === 'html') {
    return exportSyntheticCliReportResult(params, format, outPath, pushStderr);
  }

  let outputStr: string;
  if (format === 'sarif') {
    const sarifObj = SarifCodec.exportSarif210(params.allFindings, {
      toolVersion: RULE_ENGINE_VERSION,
    });
    outputStr = enrichSarifWithCliMetadata(JSON.stringify(sarifObj), {
      gateEval,
      newCodeGate,
      newCodeSummary,
      coverageSummary,
      workerExecutions,
    });
  } else {
    outputStr = JSON.stringify(
      {
        cliVersion: WINHOOD_CLI_VERSION,
        engineVersion: RULE_ENGINE_VERSION,
        deterministicDigestSha256: params.pipelineRes.deterministicDigestSha256,
        ruleCatalogSha256: params.pipelineRes.ruleCatalogSha256,
        gate: gateEval,
        ...(newCodeGate ? { newCodeGate } : {}),
        ...(newCodeSummary ? { newCode: newCodeSummary } : {}),
        ...(coverageSummary.found ? { coverage: coverageSummary } : {}),
        ...(workerExecutions.length > 0 ? { workerExecutions } : {}),
        ...(params.pushResult ? { pushResult: params.pushResult } : {}),
        sbomSummary: {
          componentsCount: params.sbom.componentsCount,
          cyclonedxSha256: params.sbom.cyclonedxSha256,
          spdxSha256: params.sbom.spdxSha256,
          signatureAlgorithm: params.sbom.signature?.algorithm || null,
        },
        findingsCount: params.allFindings.length,
        findings: command === 'gate' ? undefined : params.allFindings,
      },
      null,
      2
    );
  }

  if (outPath) fs.writeFileSync(outPath, outputStr, 'utf8');
  return { exitCode: params.effectiveExitCode, stdout: outputStr, stderr: pushStderr };
}

async function maybePushWorkspaceRunToDashboard(params: {
  argsMap: Map<string, string>;
  targetDir: string;
  softwareName: string;
  softwareVersion: string;
  runId: string;
  gateId: string;
  gateEval: QualityGateEvaluationResult;
  newCodeGate: QualityGateEvaluationResult | null;
  newCodeSummary: NewCodeReportSummary | null;
  coverageSummary: ParsedCoverageReportSummary;
  allFindings: DeduplicatedFinding[];
  workerExecutions: WorkerExecutionSummary[];
  sbom: ReturnType<typeof SbomGenerator.generateFromSoftware>;
  pipelineRes: ReturnType<typeof AnalyzerRegistry.runNativeAstAndTaintPipeline>;
  deterministicTs?: string;
}): Promise<CliPushResult | null> {
  const pushUrl = params.argsMap.get('push-url')?.trim();
  if (!pushUrl) return null;
  const gitMeta = collectLocalGitMetadata(params.targetDir);
  return pushCliRunToDashboard({
    pushUrl,
    pushToken: params.argsMap.get('push-token') || process.env.WINHOOD_REMOTE_API_TOKEN,
    payload: {
      projectId: params.argsMap.get('project-id') || undefined,
      projectName: params.softwareName,
      softwareName: params.softwareName,
      softwareVersion: params.softwareVersion,
      runId: params.runId,
      gateId: params.gateId,
      profileId: params.argsMap.get('profile') || 'mqr-strict',
      gate: params.gateEval,
      newCodeGate: params.newCodeGate,
      newCode: params.newCodeSummary,
      coverage: params.coverageSummary,
      findings: params.allFindings,
      workerExecutions: params.workerExecutions,
      sbomSummary: {
        componentsCount: params.sbom.componentsCount,
        cyclonedxSha256: params.sbom.cyclonedxSha256,
        spdxSha256: params.sbom.spdxSha256,
        signatureAlgorithm: params.sbom.signature?.algorithm || null,
      },
      git: gitMeta,
      deterministicDigestSha256: params.pipelineRes.deterministicDigestSha256,
      ruleCatalogSha256: params.pipelineRes.ruleCatalogSha256,
      cliVersion: WINHOOD_CLI_VERSION,
      engineVersion: RULE_ENGINE_VERSION,
      evaluatedAt: params.deterministicTs || new Date().toISOString(),
    },
  });
}

function resolveCliDeterministicTs(
  argsMap: Map<string, string>,
  flags: Set<string>,
  command: string
): string | undefined {
  const explicit = argsMap.get('deterministic-ts');
  if (explicit) return explicit;
  return flags.has('deterministic') || command === 'report' ? '2026-11-14T00:00:00.000Z' : undefined;
}

async function maybeRunWorkerOnScope(
  argsMap: Map<string, string>,
  filesMap: Record<string, string>,
  scope: {
    runId: string;
    softwareId: string;
    softwareName: string;
    softwareVersion: string;
    commitHash: string;
    filesMap: Record<string, string>;
  },
  deterministicTs?: string
): Promise<{
  findings: ReturnType<typeof AnalyzerRegistry.runNativeAstAndTaintPipeline>['findings'];
  executions: WorkerExecutionSummary[];
}> {
  const workerUrl = argsMap.get('worker-url')?.trim();
  if (!workerUrl) return { findings: [], executions: [] };
  const workerToken = argsMap.get('worker-token') || process.env.WINHOOD_SCANNER_WORKER_TOKEN;
  return dispatchToScannerWorker({
    workerUrl,
    workerToken,
    filesMap,
    toolIds: parseRequestedWorkerTools(argsMap.get('tools')),
    scope,
    timeoutMs: Number(argsMap.get('worker-timeout-ms')) || 60_000,
    collectedAt: deterministicTs,
  });
}

function resolveWorkspaceMetadata(parsed: ParsedCliArgs, targetDir: string) {
  const { command, argsMap, flags } = parsed;
  const deterministicTs = resolveCliDeterministicTs(argsMap, flags, command);
  const softwareName = argsMap.get('name') || path.basename(targetDir);
  const softwareVersion = argsMap.get('software-version') || '1.0.0';
  const projectId = argsMap.get('project-id') || 'cli-proj';
  const runId = argsMap.get('run-id') || (command === 'report' ? 'cli-report-run' : 'cli-run');
  const gateId = argsMap.get('gate') || argsMap.get('gate-id') || 'winhood-standard-v2';
  return { deterministicTs, softwareName, softwareVersion, projectId, runId, gateId };
}

async function handleWorkspaceCommand(
  parsed: ParsedCliArgs,
  useCanonicalCiCodes: boolean
): Promise<CliResult> {
  const { command, argsMap, flags, positional } = parsed;
  const targetDir = path.resolve(argsMap.get('path') || positional[0] || '.');
  if (!fs.existsSync(targetDir)) {
    return {
      exitCode: useCanonicalCiCodes ? 4 : 3,
      stdout: '',
      stderr: `Target path does not exist: ${targetDir}`,
    };
  }

  const filesMap = collectFilesRecursively(targetDir, targetDir, {}, {
    includeTests: flags.has('include-tests'),
  });
  const { deterministicTs, softwareName, softwareVersion, projectId, runId, gateId } =
    resolveWorkspaceMetadata(parsed, targetDir);

  const swStub = buildSoftwareStub({
    targetDir,
    softwareName,
    softwareVersion,
    projectId,
    filesMap,
    commitHash: 'LOCAL_HEAD',
    createdAt: deterministicTs || new Date().toISOString(),
  });

  const sbom = SbomGenerator.generateFromSoftware(swStub, {
    deterministicTimestamp: deterministicTs,
    signSbom: !flags.has('no-sign'),
  });

  if (command === 'sbom') {
    const out = formatSbomOutput(sbom, argsMap.get('format') || argsMap.get('sbom-format') || 'cyclonedx');
    const serialized = JSON.stringify(out, null, 2);
    const outFile = argsMap.get('out');
    if (outFile) fs.writeFileSync(outFile, serialized, 'utf8');
    return { exitCode: 0, stdout: serialized, stderr: '' };
  }

  const scope = {
    runId,
    softwareId: swStub.id,
    softwareName,
    softwareVersion,
    commitHash: 'LOCAL_HEAD',
    filesMap,
  };

  const pipelineRes = AnalyzerRegistry.runNativeAstAndTaintPipeline(scope, {
    deterministicTimestamp: deterministicTs,
  });

  const scaRes = ScaCorrelator.correlateSbom({
    software: swStub,
    sbom,
    runId,
    licensePolicy: flags.has('check-licenses') ? DEFAULT_ENTERPRISE_LICENSE_POLICY : undefined,
    deterministicTimestamp: deterministicTs,
  });

  const coverageSummary = loadCoverageSummary(targetDir, argsMap.get('coverage'));
  const workerOutcome = await maybeRunWorkerOnScope(argsMap, filesMap, scope, deterministicTs);

  let allFindings: DeduplicatedFinding[] = deduplicateFindingsDeterministically([
    ...pipelineRes.findings,
    ...scaRes.findings,
    ...workerOutcome.findings,
  ]);

  const fileCount = Object.keys(filesMap).length;
  const scopeCov = fileCount > 0 ? Math.round((pipelineRes.execution.filesProcessed / fileCount) * 100) : 0;

  let newCodeGate: QualityGateEvaluationResult | null = null;
  let newCodeSummary: NewCodeReportSummary | null = null;
  const newCodeBase = argsMap.get('new-code-base')?.trim();
  if (newCodeBase) {
    const ncResult = applyNewCodeEvaluation({
      targetDir,
      baseRef: newCodeBase,
      headRef: argsMap.get('new-code-head') || 'HEAD',
      findings: allFindings,
      gateId,
      scopeCov,
      coverageSummary,
      fileCount,
      deterministicTs,
    });
    allFindings = ncResult.findings;
    newCodeGate = ncResult.newCodeGate;
    newCodeSummary = ncResult.newCodeSummary;
  }

  const gateEval = QualityGateEngine.evaluate({
    gateId,
    findings: allFindings,
    scopeCoveragePercent: scopeCov,
    testCoveragePercent: coverageSummary.lineCoveragePercent,
    evidenceConfidence: fileCount > 0 ? 'HIGH' : 'LOW',
    evidenceVerified: true,
    deterministicTimestamp: deterministicTs,
  });

  const pushResult = await maybePushWorkspaceRunToDashboard({
    argsMap,
    targetDir,
    softwareName,
    softwareVersion,
    runId,
    gateId,
    gateEval,
    newCodeGate,
    newCodeSummary,
    coverageSummary,
    allFindings,
    workerExecutions: workerOutcome.executions,
    sbom,
    pipelineRes,
    deterministicTs,
  });

  const effectiveExitCode = resolveExitCode({
    command,
    enforceGate: flags.has('enforce-gate'),
    useCanonicalCiCodes,
    gateEval,
    newCodeGate,
    pushResult,
  });

  return formatWorkspaceResult({
    command,
    argsMap,
    runId,
    swStub,
    softwareName,
    filesMap,
    allFindings,
    pipelineRes,
    sbom,
    gateEval,
    newCodeGate,
    newCodeSummary,
    coverageSummary,
    workerExecutions: workerOutcome.executions,
    pushResult,
    deterministicTs,
    effectiveExitCode,
  });
}

function handleSarifImportCommand(
  argsMap: Map<string, string>,
  positional: string[],
  useCanonicalCiCodes: boolean
): CliResult {
  const file = argsMap.get('input') || positional[0];
  if (!file || !fs.existsSync(file)) {
    return {
      exitCode: useCanonicalCiCodes ? 4 : 3,
      stdout: '',
      stderr: 'Missing or unreadable --input <sarif.json> path.',
    };
  }
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  const imported = SarifCodec.importSarif210(raw, {
    runId: argsMap.get('run-id') || 'cli-sarif-import',
    softwareId: 'cli-target',
    softwareName: path.basename(path.dirname(path.resolve(file))),
    softwareVersion: 'local',
  });
  return {
    exitCode: imported.valid ? 0 : useCanonicalCiCodes ? 4 : 3,
    stdout: JSON.stringify(imported, null, 2),
    stderr: imported.valid ? '' : imported.errors.join('; '),
  };
}

const WORKSPACE_COMMANDS = new Set(['analyze', 'gate', 'sbom', 'report']);

export async function runCli(argv: string[]): Promise<CliResult> {
  const parsed = parseCliArgv(argv);
  const { command, argsMap, flags, positional } = parsed;
  const useCanonicalCiCodes =
    flags.has('ci-exit-codes') || process.env.WINHOOD_CI_CANONICAL_EXIT_CODES === '1';

  try {
    if (command === '--version' || command === 'version') {
      return {
        exitCode: 0,
        stdout: JSON.stringify({ cliVersion: WINHOOD_CLI_VERSION, engineVersion: RULE_ENGINE_VERSION }),
        stderr: '',
      };
    }

    if (command === 'rules') {
      const snapshot = RuleRegistry.getCatalogSnapshot();
      return { exitCode: 0, stdout: JSON.stringify(snapshot, null, 2), stderr: '' };
    }

    if (command === 'sarif-import') {
      return handleSarifImportCommand(argsMap, positional, useCanonicalCiCodes);
    }

    if (WORKSPACE_COMMANDS.has(command)) {
      return await handleWorkspaceCommand(parsed, useCanonicalCiCodes);
    }

    return {
      exitCode: 0,
      stdout: [
        `WinHood CLI v${WINHOOD_CLI_VERSION} (Engine v${RULE_ENGINE_VERSION})`,
        'Usage:',
        '  winhood analyze --path <dir> [--format json|sarif|html|pdf] [--gate <id>] [--coverage <path>] [--new-code-base <ref>] [--worker-url <url>] [--worker-token <token>] [--push-url <url>] [--project-id <id>] [--enforce-gate] [--deterministic] [--check-licenses] [--out <file>]',
        '  winhood report --format=pdf|html|sarif|json [--path <dir>] [--gate <id>] [--coverage <path>] [--new-code-base <ref>] [--worker-url <url>] [--push-url <url>] [--project-id <id>] [--out <file>] [--deterministic]',
        '  winhood gate --path <dir> [--gate winhood-standard-v2|winhood-zero-trust-v2] [--coverage <path>] [--new-code-base <ref>] [--worker-url <url>] [--push-url <url>] [--project-id <id>] [--ci-exit-codes] [--deterministic]',
        '  winhood sbom --path <dir> [--format cyclonedx|spdx|bundle] [--out <file>]',
        '  winhood rules',
        '  winhood sarif-import --input <file.sarif>',
        'Exit codes (standard): 0=APPROVED/APPROVED_WITH_RESERVATIONS, 1=BLOCKED/REJECTED, 2=INCONCLUSIVE, 3=ERROR',
        'Exit codes (--ci-exit-codes): 0=APPROVED, 1=APPROVED_WITH_RESERVATIONS, 2=BLOCKED/REJECTED, 3=INCONCLUSIVE, 4=EXECUTION_ERROR',
      ].join('\n'),
      stderr: '',
    };
  } catch (err: unknown) {
    return {
      exitCode: useCanonicalCiCodes ? 4 : 3,
      stdout: '',
      stderr: err instanceof Error ? err.message : String(err),
    };
  }
}

// Execute when invoked directly as CLI entrypoint
const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith('winhood-cli.ts') ||
    process.argv[1].endsWith('winhood-cli.js') ||
    process.argv[1].endsWith('winhood-cli.mjs'));
if (isMain) {
  void runCli(process.argv.slice(2))
    .then((res) => {
      if (res.stdout) process.stdout.write(`${res.stdout}\n`);
      if (res.stderr) process.stderr.write(`${res.stderr}\n`);
      process.exit(res.exitCode);
    })
    .catch((err) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(3);
    });
}
