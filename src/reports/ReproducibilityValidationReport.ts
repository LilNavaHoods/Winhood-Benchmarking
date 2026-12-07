import crypto from 'node:crypto';
import type { PrecisionBenchmarkReport } from '../validation/PrecisionBenchmarkSuite';
import type { SonarParityComparisonReport } from '../integrations/mqr-bridge/SonarParityComparator';
import type {
  DockerProductionFullAuditReport,
  DockerStaticSecurityAuditReport,
} from '../security/DockerProductionAudit';

export type ValidationExecutionState =
  | 'EXECUTED'
  | 'PASSED'
  | 'FAILED'
  | 'NOT_EXECUTED'
  | 'NOT_MEASURED'
  | 'NOT_COMPARABLE';

export interface ScannerVersionEvidence {
  id: string;
  name: string;
  version: string;
  state: ValidationExecutionState;
  notes: string;
}

export interface VulnerabilityDbEvidence {
  id: string;
  version: string;
  state: ValidationExecutionState;
  freshnessNotes: string;
}

export interface ValidationEnvironmentMetadata {
  osPlatform: string;
  osRelease: string;
  arch: string;
  nodeVersion: string;
  cpuCores: number;
  totalMemoryMb: number;
}

export interface ValidationProjectMetadata {
  name: string;
  scope: string;
  filesAnalyzed: number;
  ruleCatalogVersion: string;
  ruleCatalogTotalRules: number;
  ruleCatalogSha256: string;
}

export interface NonExecutedItem {
  item: string;
  state: ValidationExecutionState;
  reason: string;
}

export interface ExternalValidationReportInput {
  winhoodVersion: string;
  commitOrWorkspaceSha256: string;
  environment: ValidationEnvironmentMetadata;
  analyzedProject: ValidationProjectMetadata;
  scanners: ScannerVersionEvidence[];
  vulnerabilityDatabases: VulnerabilityDbEvidence[];
  precisionBenchmark: PrecisionBenchmarkReport;
  sonarCloudParity: SonarParityComparisonReport;
  dockerAudit: DockerProductionFullAuditReport | { staticSecurityAudit: DockerStaticSecurityAuditReport };
  knownLimitations?: string[];
  additionalNotExecutedItems?: NonExecutedItem[];
  additionalEvidenceHashes?: Record<string, string>;
}

export interface ExternalValidationReport {
  schemaVersion: '1.0.0';
  winhoodVersion: string;
  commitOrWorkspaceSha256: string;
  generatedAt: string;
  environment: ValidationEnvironmentMetadata;
  analyzedProject: ValidationProjectMetadata;
  scanners: ScannerVersionEvidence[];
  vulnerabilityDatabases: VulnerabilityDbEvidence[];
  precisionBenchmarkSummary: {
    state: ValidationExecutionState;
    totalCases: number;
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    precision: number | 'NOT_MEASURED';
    recall: number | 'NOT_MEASURED';
    f1Score: number | 'NOT_MEASURED';
    accuracy: number | 'NOT_MEASURED';
    realExternalCasesCount: number;
    referenceAdaptedCasesCount: number;
    internalSyntheticCasesCount: number;
    reportSha256: string;
  };
  sonarCloudParitySummary: {
    state: ValidationExecutionState;
    metricsComparedCount: number;
    totalMandatoryMetrics: number;
    matchedFindingsCount: number;
    notComparableFindingsCount: number;
    equivalenceClaimAllowed: boolean;
    reportSha256: string;
  };
  dockerProductionAuditSummary: {
    staticSecurityState: ValidationExecutionState;
    passedControls: number;
    totalControls: number;
    dockerDaemonState: ValidationExecutionState;
    selfHostedRuntimeState: ValidationExecutionState;
    failureRate: number | 'NOT_MEASURED';
    reportSha256: string;
  };
  evidenceHashes: Record<string, string>;
  knownLimitations: string[];
  notExecutedItems: NonExecutedItem[];
  reportSha256: string;
}

function sha256Text(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function escapeValidationHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatMetricValue(val: number | 'NOT_MEASURED'): string {
  if (val === 'NOT_MEASURED') return 'NOT_MEASURED';
  return `${(val * 100).toFixed(2)}%`;
}

function isFullDockerAudit(
  audit: DockerProductionFullAuditReport | { staticSecurityAudit: DockerStaticSecurityAuditReport },
): audit is DockerProductionFullAuditReport {
  return 'dockerDaemonExecution' in audit && 'selfHostedRuntimeAudit' in audit;
}

function collectAutoNotExecutedItems(
  input: ExternalValidationReportInput,
  realExternalCasesCount: number,
): NonExecutedItem[] {
  const items: NonExecutedItem[] = [];

  if (realExternalCasesCount === 0) {
    items.push({
      item: 'Corpus externo real (OWASP Benchmark / Juliet / repos OSS completos)',
      state: 'NOT_EXECUTED',
      reason: 'Nenhum caso REAL_EXTERNAL_BENCHMARK foi carregado nesta execução; apenas padrões adaptados de referência e casos sintéticos internos foram medidos.',
    });
  }

  if (input.sonarCloudParity.sonarExecutionState === 'NOT_EXECUTED') {
    items.push({
      item: 'Execução ao vivo contra API remota do SonarCloud',
      state: 'NOT_EXECUTED',
      reason: 'Sem token/snapshot remoto do SonarCloud configurado; nenhuma equivalência com SonarCloud pode ser afirmada.',
    });
  }

  if (!isFullDockerAudit(input.dockerAudit)) {
    items.push({
      item: 'Execução de containers Docker e runtime self-hosted',
      state: 'NOT_EXECUTED',
      reason: 'Somente auditoria estática dos manifestos Docker foi fornecida para este relatório.',
    });
  } else {
    if (input.dockerAudit.dockerDaemonExecution.status === 'NOT_EXECUTED') {
      items.push({
        item: 'Build e boot ao vivo de containers via Docker daemon',
        state: 'NOT_EXECUTED',
        reason: input.dockerAudit.dockerDaemonExecution.reason,
      });
    }
    if (input.dockerAudit.selfHostedRuntimeAudit.status === 'NOT_EXECUTED') {
      items.push({
        item: 'Teste de carga/resiliência contra bundles compilados (dist-server)',
        state: 'NOT_EXECUTED',
        reason: 'Bundles dist-server/server.mjs e dist-server/scanner-worker.mjs não estavam disponíveis.',
      });
    }
  }

  for (const scanner of input.scanners) {
    if (scanner.state === 'NOT_EXECUTED') {
      items.push({
        item: `Scanner externo ${scanner.name}`,
        state: 'NOT_EXECUTED',
        reason: scanner.notes,
      });
    }
  }

  return items;
}

function buildPrecisionSummary(
  precision: PrecisionBenchmarkReport,
): ExternalValidationReport['precisionBenchmarkSummary'] {
  const realCount = precision.byProvenance.REAL_EXTERNAL_BENCHMARK.totalEvaluated;
  const adaptedCount = precision.byProvenance.REFERENCE_PATTERN_ADAPTED.totalEvaluated;
  const synthCount = precision.byProvenance.INTERNAL_SYNTHETIC.totalEvaluated;
  const totalCases = precision.summary.totalEvaluated;
  const state: ValidationExecutionState =
    totalCases === 0
      ? 'NOT_EXECUTED'
      : precision.summary.fp === 0 && precision.summary.fn === 0
        ? 'PASSED'
        : 'EXECUTED';

  return {
    state,
    totalCases,
    tp: precision.summary.tp,
    fp: precision.summary.fp,
    tn: precision.summary.tn,
    fn: precision.summary.fn,
    precision: precision.summary.precision,
    recall: precision.summary.recall,
    f1Score: precision.summary.f1Score,
    accuracy: precision.summary.accuracy,
    realExternalCasesCount: realCount,
    referenceAdaptedCasesCount: adaptedCount,
    internalSyntheticCasesCount: synthCount,
    reportSha256: precision.reportSha256,
  };
}

function buildSonarSummary(
  sonar: SonarParityComparisonReport,
): ExternalValidationReport['sonarCloudParitySummary'] {
  const comparedCount = sonar.metrics.filter((m) => m.state === 'COMPARED').length;
  const state: ValidationExecutionState =
    sonar.sonarExecutionState === 'NOT_EXECUTED' ? 'NOT_EXECUTED' : 'EXECUTED';

  return {
    state,
    metricsComparedCount: comparedCount,
    totalMandatoryMetrics: sonar.metrics.length,
    matchedFindingsCount: sonar.findingsComparison.matchedCount,
    notComparableFindingsCount: sonar.findingsComparison.notComparableCount,
    equivalenceClaimAllowed: !sonar.equivalenceClaimBlocked,
    reportSha256: sonar.reportSha256,
  };
}

function buildDockerSummary(
  dockerAudit: ExternalValidationReportInput['dockerAudit'],
): ExternalValidationReport['dockerProductionAuditSummary'] {
  const stat = dockerAudit.staticSecurityAudit;
  if (!isFullDockerAudit(dockerAudit)) {
    return {
      staticSecurityState: stat.overallStatus,
      passedControls: stat.passedControls,
      totalControls: stat.totalControls,
      dockerDaemonState: 'NOT_EXECUTED',
      selfHostedRuntimeState: 'NOT_EXECUTED',
      failureRate: 'NOT_MEASURED',
      reportSha256: stat.reportSha256,
    };
  }

  return {
    staticSecurityState: stat.overallStatus,
    passedControls: stat.passedControls,
    totalControls: stat.totalControls,
    dockerDaemonState: dockerAudit.dockerDaemonExecution.status,
    selfHostedRuntimeState: dockerAudit.selfHostedRuntimeAudit.status,
    failureRate: dockerAudit.selfHostedRuntimeAudit.failureRate,
    reportSha256: dockerAudit.reportSha256,
  };
}

export class ReproducibilityValidationReportGenerator {
  static generate(input: ExternalValidationReportInput): ExternalValidationReport {
    const precisionBenchmarkSummary = buildPrecisionSummary(input.precisionBenchmark);
    const sonarCloudParitySummary = buildSonarSummary(input.sonarCloudParity);
    const dockerProductionAuditSummary = buildDockerSummary(input.dockerAudit);

    const autoNotExecuted = collectAutoNotExecutedItems(
      input,
      precisionBenchmarkSummary.realExternalCasesCount,
    );
    const notExecutedItems = [
      ...autoNotExecuted,
      ...(input.additionalNotExecutedItems ?? []),
    ];

    const evidenceHashes: Record<string, string> = {
      ruleCatalog: input.analyzedProject.ruleCatalogSha256,
      precisionBenchmarkReport: precisionBenchmarkSummary.reportSha256,
      sonarParityReport: sonarCloudParitySummary.reportSha256,
      dockerProductionAudit: dockerProductionAuditSummary.reportSha256,
      ...(input.additionalEvidenceHashes ?? {}),
    };

    const knownLimitations = input.knownLimitations ?? [
      'A precisão nativa medida sobre corpus de referência/sintético não substitui validação contra projetos open-source reais completos.',
      'Regras nativas sem equivalente explícito no registro WINHOOD_TO_SONAR_RULE_MAP permanecem marcadas como NOT_COMPARABLE.',
      'Scanners externos (ruff, bandit, semgrep, gitleaks, osv-scanner, syft, grype) exigem o container winhood-scanner-worker com bases offline atualizadas.',
    ];

    const corePayload = {
      schemaVersion: '1.0.0' as const,
      winhoodVersion: input.winhoodVersion,
      commitOrWorkspaceSha256: input.commitOrWorkspaceSha256,
      environment: input.environment,
      analyzedProject: input.analyzedProject,
      scanners: input.scanners,
      vulnerabilityDatabases: input.vulnerabilityDatabases,
      precisionBenchmarkSummary,
      sonarCloudParitySummary,
      dockerProductionAuditSummary,
      evidenceHashes,
      knownLimitations,
      notExecutedItems,
    };

    return {
      ...corePayload,
      generatedAt: new Date().toISOString(),
      reportSha256: sha256Text(JSON.stringify(corePayload)),
    };
  }

  static renderMarkdown(report: ExternalValidationReport): string {
    const lines: string[] = [
      `# WinHood External Validation & Reproducibility Report (v${report.winhoodVersion})`,
      '',
      `- **Generated At:** ${report.generatedAt}`,
      `- **Commit / Workspace SHA-256:** \`${report.commitOrWorkspaceSha256}\``,
      `- **Report SHA-256:** \`${report.reportSha256}\``,
      `- **Environment:** ${report.environment.osPlatform} ${report.environment.osRelease} (${report.environment.arch}) | Node ${report.environment.nodeVersion} | ${report.environment.cpuCores} CPUs | ${report.environment.totalMemoryMb} MB RAM`,
      `- **Project / Rule Catalog:** ${report.analyzedProject.name} (${report.analyzedProject.filesAnalyzed} files) | Catalog v${report.analyzedProject.ruleCatalogVersion} (${report.analyzedProject.ruleCatalogTotalRules} rules)`,
      '',
      '## 1. Precision Benchmark Summary',
      '',
      `| Metric | Value |`,
      `| --- | --- |`,
      `| State | ${report.precisionBenchmarkSummary.state} |`,
      `| Total Cases | ${report.precisionBenchmarkSummary.totalCases} (Real External: ${report.precisionBenchmarkSummary.realExternalCasesCount}, Adapted Reference: ${report.precisionBenchmarkSummary.referenceAdaptedCasesCount}, Internal Synthetic: ${report.precisionBenchmarkSummary.internalSyntheticCasesCount}) |`,
      `| TP / FP / TN / FN | ${report.precisionBenchmarkSummary.tp} / ${report.precisionBenchmarkSummary.fp} / ${report.precisionBenchmarkSummary.tn} / ${report.precisionBenchmarkSummary.fn} |`,
      `| Precision | ${formatMetricValue(report.precisionBenchmarkSummary.precision)} |`,
      `| Recall | ${formatMetricValue(report.precisionBenchmarkSummary.recall)} |`,
      `| F1-Score | ${formatMetricValue(report.precisionBenchmarkSummary.f1Score)} |`,
      `| Accuracy | ${formatMetricValue(report.precisionBenchmarkSummary.accuracy)} |`,
      '',
      '## 2. SonarCloud Metric Parity Summary',
      '',
      `- **State:** ${report.sonarCloudParitySummary.state}`,
      `- **Metrics Compared:** ${report.sonarCloudParitySummary.metricsComparedCount}/${report.sonarCloudParitySummary.totalMandatoryMetrics}`,
      `- **Equivalence Claim Allowed:** ${report.sonarCloudParitySummary.equivalenceClaimAllowed ? 'YES' : 'NO'}`,
      `- **Not Comparable Findings:** ${report.sonarCloudParitySummary.notComparableFindingsCount}`,
      '',
      '## 3. Docker Production Audit Summary',
      '',
      `- **Static Security Hardening:** ${report.dockerProductionAuditSummary.staticSecurityState} (${report.dockerProductionAuditSummary.passedControls}/${report.dockerProductionAuditSummary.totalControls} controls)`,
      `- **Docker Daemon Execution:** ${report.dockerProductionAuditSummary.dockerDaemonState}`,
      `- **Self-Hosted Runtime Stress/Resilience:** ${report.dockerProductionAuditSummary.selfHostedRuntimeState}`,
      `- **Runtime Failure Rate:** ${report.dockerProductionAuditSummary.failureRate === 'NOT_MEASURED' ? 'NOT_MEASURED' : `${(report.dockerProductionAuditSummary.failureRate * 100).toFixed(2)}%`}`,
      '',
      '## 4. Scanners & Vulnerability Databases',
      '',
      '| Scanner | Version | State | Notes |',
      '| --- | --- | --- | --- |',
      ...report.scanners.map(
        (s) => `| ${s.name} | ${s.version} | ${s.state} | ${s.notes} |`,
      ),
      '',
      '| Vulnerability DB | Version | State | Freshness / Limitations |',
      '| --- | --- | --- | --- |',
      ...report.vulnerabilityDatabases.map(
        (db) => `| ${db.id} | ${db.version} | ${db.state} | ${db.freshnessNotes} |`,
      ),
      '',
      '## 5. Non-Executed Items (Explicitly Disclosed)',
      '',
      ...(report.notExecutedItems.length === 0
        ? ['- None']
        : report.notExecutedItems.map((n) => `- **[${n.state}] ${n.item}:** ${n.reason}`)),
      '',
      '## 6. Known Limitations',
      '',
      ...report.knownLimitations.map((l) => `- ${l}`),
      '',
      '## 7. SHA-256 Evidence Digests',
      '',
      ...Object.entries(report.evidenceHashes).map(([k, v]) => `- \`${k}\`: \`${v}\``),
      '',
    ];

    return lines.join('\n');
  }

  static renderHtml(report: ExternalValidationReport): string {
    const e = escapeValidationHtml;
    const scannerRows = report.scanners
      .map(
        (s) =>
          `<tr><td>${e(s.name)}</td><td>${e(s.version)}</td><td><code>${e(s.state)}</code></td><td>${e(s.notes)}</td></tr>`,
      )
      .join('');
    const dbRows = report.vulnerabilityDatabases
      .map(
        (db) =>
          `<tr><td>${e(db.id)}</td><td>${e(db.version)}</td><td><code>${e(db.state)}</code></td><td>${e(db.freshnessNotes)}</td></tr>`,
      )
      .join('');
    const notExecRows =
      report.notExecutedItems.length === 0
        ? '<li>None</li>'
        : report.notExecutedItems
            .map((item) => `<li><strong>[${e(item.state)}] ${e(item.item)}</strong>: ${e(item.reason)}</li>`)
            .join('');
    const limitationRows = report.knownLimitations
      .map((l) => `<li>${e(l)}</li>`)
      .join('');
    const hashRows = Object.entries(report.evidenceHashes)
      .map(([k, v]) => `<tr><td>${e(k)}</td><td><code>${e(v)}</code></td></tr>`)
      .join('');

    return [
      '<!DOCTYPE html>',
      '<html lang="en">',
      '<head>',
      '<meta charset="utf-8">',
      `<title>WinHood External Validation Report v${e(report.winhoodVersion)}</title>`,
      '<style>',
      'body{font-family:system-ui,-apple-system,sans-serif;max-width:1080px;margin:2rem auto;padding:0 1.25rem;color:#111827;background:#f9fafb;line-height:1.5}',
      'h1,h2{color:#0f172a}table{border-collapse:collapse;width:100%;margin:1rem 0;background:#fff}',
      'th,td{border:1px solid #d1d5db;padding:0.5rem 0.75rem;text-align:left;font-size:0.9rem}th{background:#f3f4f6}',
      '.meta{background:#fff;border:1px solid #d1d5db;padding:1rem;border-radius:6px;margin-bottom:1.5rem}',
      'code{background:#eef2ff;padding:0.1rem 0.35rem;border-radius:3px;font-size:0.85rem}',
      '</style>',
      '</head>',
      '<body>',
      `<h1>WinHood External Validation &amp; Reproducibility Report (v${e(report.winhoodVersion)})</h1>`,
      '<div class="meta">',
      `<p><strong>Generated At:</strong> ${e(report.generatedAt)}</p>`,
      `<p><strong>Commit / Workspace SHA-256:</strong> <code>${e(report.commitOrWorkspaceSha256)}</code></p>`,
      `<p><strong>Report SHA-256:</strong> <code>${e(report.reportSha256)}</code></p>`,
      `<p><strong>Environment:</strong> ${e(report.environment.osPlatform)} ${e(report.environment.osRelease)} (${e(report.environment.arch)}) | Node ${e(report.environment.nodeVersion)}</p>`,
      `<p><strong>Analyzed Project:</strong> ${e(report.analyzedProject.name)} (${report.analyzedProject.filesAnalyzed} files) | Rule Catalog v${e(report.analyzedProject.ruleCatalogVersion)} (${report.analyzedProject.ruleCatalogTotalRules} rules)</p>`,
      '</div>',
      '<h2>1. Precision Benchmark</h2>',
      '<table><thead><tr><th>State</th><th>Cases (Real / Adapted / Synthetic)</th><th>TP / FP / TN / FN</th><th>Precision</th><th>Recall</th><th>F1</th><th>Accuracy</th></tr></thead><tbody>',
      `<tr><td><code>${e(report.precisionBenchmarkSummary.state)}</code></td><td>${report.precisionBenchmarkSummary.totalCases} (${report.precisionBenchmarkSummary.realExternalCasesCount} / ${report.precisionBenchmarkSummary.referenceAdaptedCasesCount} / ${report.precisionBenchmarkSummary.internalSyntheticCasesCount})</td><td>${report.precisionBenchmarkSummary.tp} / ${report.precisionBenchmarkSummary.fp} / ${report.precisionBenchmarkSummary.tn} / ${report.precisionBenchmarkSummary.fn}</td><td>${e(formatMetricValue(report.precisionBenchmarkSummary.precision))}</td><td>${e(formatMetricValue(report.precisionBenchmarkSummary.recall))}</td><td>${e(formatMetricValue(report.precisionBenchmarkSummary.f1Score))}</td><td>${e(formatMetricValue(report.precisionBenchmarkSummary.accuracy))}</td></tr>`,
      '</tbody></table>',
      '<h2>2. SonarCloud Parity &amp; Docker Production Audit</h2>',
      '<table><thead><tr><th>Domain</th><th>State</th><th>Details</th></tr></thead><tbody>',
      `<tr><td>SonarCloud 12-Metric Parity</td><td><code>${e(report.sonarCloudParitySummary.state)}</code></td><td>Compared ${report.sonarCloudParitySummary.metricsComparedCount}/${report.sonarCloudParitySummary.totalMandatoryMetrics} | Equivalence Allowed: ${report.sonarCloudParitySummary.equivalenceClaimAllowed ? 'YES' : 'NO'}</td></tr>`,
      `<tr><td>Docker Static Security Audit</td><td><code>${e(report.dockerProductionAuditSummary.staticSecurityState)}</code></td><td>${report.dockerProductionAuditSummary.passedControls}/${report.dockerProductionAuditSummary.totalControls} controls passed</td></tr>`,
      `<tr><td>Docker Daemon Execution</td><td><code>${e(report.dockerProductionAuditSummary.dockerDaemonState)}</code></td><td>Container runtime verification status</td></tr>`,
      `<tr><td>Self-Hosted Production Runtime</td><td><code>${e(report.dockerProductionAuditSummary.selfHostedRuntimeState)}</code></td><td>Failure Rate: ${e(report.dockerProductionAuditSummary.failureRate === 'NOT_MEASURED' ? 'NOT_MEASURED' : `${(report.dockerProductionAuditSummary.failureRate * 100).toFixed(2)}%`)}</td></tr>`,
      '</tbody></table>',
      '<h2>3. Scanners &amp; Vulnerability Databases</h2>',
      `<table><thead><tr><th>Scanner</th><th>Version</th><th>State</th><th>Notes</th></tr></thead><tbody>${scannerRows}</tbody></table>`,
      `<table><thead><tr><th>Database</th><th>Version</th><th>State</th><th>Freshness / Limitations</th></tr></thead><tbody>${dbRows}</tbody></table>`,
      '<h2>4. Non-Executed Items</h2>',
      `<ul>${notExecRows}</ul>`,
      '<h2>5. Known Limitations</h2>',
      `<ul>${limitationRows}</ul>`,
      '<h2>6. SHA-256 Evidence Digests</h2>',
      `<table><thead><tr><th>Artifact</th><th>SHA-256</th></tr></thead><tbody>${hashRows}</tbody></table>`,
      '</body>',
      '</html>',
    ].join('\n');
  }
}
