import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ReproducibilityValidationReportGenerator,
  escapeValidationHtml,
} from './ReproducibilityValidationReport';
import { PrecisionBenchmarkRunner } from '../validation/PrecisionBenchmarkSuite';
import { SonarParityComparator } from '../integrations/mqr-bridge/SonarParityComparator';
import { SonarMetricsMapper } from '../integrations/mqr-bridge/SonarMetricsMapper';
import { auditDockerProductionConfig } from '../security/DockerProductionAudit';
import { RuleRegistry, RULE_CATALOG_VERSION } from '../analyzers/RuleRegistry';
import type { DockerProductionFullAuditReport } from '../security/DockerProductionAudit';

const BASE_ENV = {
  osPlatform: 'linux',
  osRelease: '6.8.0',
  arch: 'x64',
  nodeVersion: 'v22.21.1',
  cpuCores: 4,
  totalMemoryMb: 8192,
};

function makeExecutedSonarMeasures(projectKey: string) {
  return SonarMetricsMapper.mapMeasuresPayload({
    analysisId: 'exec-1',
    projectKey,
    softwareId: 'sw-1',
    softwareName: 'ValidationApp',
    commitHash: 'abc123',
    rawApiResponseHash: '0'.repeat(64),
    rawMeasures: [
      { metric: 'bugs', value: '1' },
      { metric: 'vulnerabilities', value: '2' },
      { metric: 'security_hotspots', value: '1' },
      { metric: 'code_smells', value: '4' },
      { metric: 'coverage', value: '90' },
      { metric: 'duplicated_lines_density', value: '0.5' },
      { metric: 'complexity', value: '50' },
      { metric: 'cognitive_complexity', value: '40' },
      { metric: 'sqale_rating', value: '1.0' },
      { metric: 'reliability_rating', value: '2.0' },
      { metric: 'security_rating', value: '3.0' },
    ],
  });
}

test('ReproducibilityValidationReportGenerator generates deterministic report with transparent NOT_EXECUTED disclosures', () => {
  const precision = PrecisionBenchmarkRunner.run();
  const sonar = SonarParityComparator.compare({
    winhood: {
      projectName: 'WinHood-Self-Validation',
      bugs: 0,
      vulnerabilities: 1,
      securityHotspots: 2,
      codeSmells: 5,
      coveragePercent: 86.5,
      duplicatedLinesDensityPercent: 1.2,
      cyclomaticComplexity: 180,
      cognitiveComplexity: 140,
      maintainabilityRating: 'A',
      reliabilityRating: 'A',
      securityRating: 'B',
      qualityGateStatus: 'OK',
      findings: [],
    },
    sonarCloud: {
      executionState: 'NOT_EXECUTED',
      reasonWhenNotExecuted: 'SonarCloud token absent.',
    },
  });
  const staticDocker = auditDockerProductionConfig(process.cwd());
  const catalogAudit = RuleRegistry.auditCatalogCompleteness();

  const payload = {
    winhoodVersion: '4.4.0',
    commitOrWorkspaceSha256: 'abc123def456',
    environment: BASE_ENV,
    analyzedProject: {
      name: 'WinHood-Corpus',
      scope: 'Full Precision + Static Docker + Local Parity Check',
      filesAnalyzed: 31,
      ruleCatalogVersion: RULE_CATALOG_VERSION,
      ruleCatalogTotalRules: catalogAudit.totalRules,
      ruleCatalogSha256: catalogAudit.catalogSha256,
    },
    scanners: [
      { id: 'winhood-native', name: 'WinHood Native AST/Taint/Secrets/IaC', version: '4.4.1', state: 'EXECUTED' as const, notes: 'Executado localmente.' },
      { id: 'semgrep', name: 'Semgrep', version: '1.109.0', state: 'NOT_EXECUTED' as const, notes: 'Disponível somente no container worker.' },
    ],
    vulnerabilityDatabases: [
      { id: 'builtin-sca-advisories', version: '4.4.0', state: 'EXECUTED' as const, freshnessNotes: 'Catálogo offline embutido.' },
      { id: 'grype-db', version: 'unknown', state: 'NOT_EXECUTED' as const, freshnessNotes: 'Requer bootstrap no volume Docker.' },
    ],
    precisionBenchmark: precision,
    sonarCloudParity: sonar,
    dockerAudit: { staticSecurityAudit: staticDocker },
  };

  const reportA = ReproducibilityValidationReportGenerator.generate(payload);
  const reportB = ReproducibilityValidationReportGenerator.generate(payload);

  assert.equal(reportA.reportSha256, reportB.reportSha256);
  assert.match(reportA.reportSha256, /^[0-9a-f]{64}$/);
  assert.equal(reportA.sonarCloudParitySummary.state, 'NOT_EXECUTED');
  assert.equal(reportA.sonarCloudParitySummary.equivalenceClaimAllowed, false);
  assert.equal(reportA.dockerProductionAuditSummary.staticSecurityState, 'PASSED');
  assert.equal(reportA.dockerProductionAuditSummary.dockerDaemonState, 'NOT_EXECUTED');
  assert.equal(reportA.dockerProductionAuditSummary.failureRate, 'NOT_MEASURED');
  assert.ok(reportA.notExecutedItems.length >= 4);

  const markdown = ReproducibilityValidationReportGenerator.renderMarkdown(reportA);
  assert.ok(markdown.includes('WinHood External Validation & Reproducibility Report'));
  assert.ok(markdown.includes('NOT_EXECUTED'));
  assert.ok(markdown.includes('NOT_MEASURED'));

  const html = ReproducibilityValidationReportGenerator.renderHtml(reportA);
  assert.ok(html.includes('<!DOCTYPE html>'));
  assert.ok(html.includes(reportA.reportSha256));
});

test('ReproducibilityValidationReportGenerator handles full Docker audit, executed SonarCloud parity, empty corpus, and escapes XSS in HTML', () => {
  const emptyPrecision = PrecisionBenchmarkRunner.run({ corpus: [] });
  const executedSonar = SonarParityComparator.compare({
    winhood: {
      projectName: '<script>alert("xss")</script>',
      bugs: 1,
      vulnerabilities: 2,
      securityHotspots: 1,
      codeSmells: 4,
      coveragePercent: 90,
      duplicatedLinesDensityPercent: 0.5,
      cyclomaticComplexity: 50,
      cognitiveComplexity: 40,
      maintainabilityRating: 'A',
      reliabilityRating: 'B',
      securityRating: 'C',
      qualityGateStatus: 'OK',
      findings: [],
    },
    sonarCloud: {
      executionState: 'EXECUTED',
      projectKey: 'org_xss_project',
      measuresRecord: makeExecutedSonarMeasures('org_xss_project'),
      qualityGateStatus: 'OK',
      issues: [],
    },
  });

  const staticDocker = auditDockerProductionConfig(process.cwd());
  const fullDocker: DockerProductionFullAuditReport = {
    schemaVersion: '1.0.0',
    auditedAt: new Date().toISOString(),
    staticSecurityAudit: staticDocker,
    dockerDaemonExecution: {
      status: 'NOT_EXECUTED',
      dockerVersion: null,
      composeVersion: null,
      reason: 'Docker daemon indisponível.',
    },
    selfHostedRuntimeAudit: {
      status: 'NOT_EXECUTED',
      workerStartupMs: null,
      serverStartupMs: null,
      projectBenchmarks: [],
      concurrencyTest: { status: 'NOT_EXECUTED', parallelRuns: 0, succeededRuns: 0, failedRuns: 0, totalDurationMs: null },
      workerFailureRecoveryTest: {
        status: 'NOT_EXECUTED',
        serverRemainedHealthyDuringOutage: false,
        outageDetectedByApi: false,
        recoveredAfterRespawn: false,
      },
      scaOfflineDbAudit: { status: 'NOT_EXECUTED', workerReachable: false, availableScanners: [], offlineDbWarnings: [] },
      gracefulShutdownAndPersistence: {
        status: 'NOT_EXECUTED',
        serverExitCode: null,
        workerExitCode: null,
        persistedProjectVerifiedAfterRestart: false,
        plaintextAuditClean: false,
      },
      failureRate: 0,
    },
    reportSha256: 'deadbeef'.repeat(8),
  };

  const report = ReproducibilityValidationReportGenerator.generate({
    winhoodVersion: '4.4.0',
    commitOrWorkspaceSha256: 'ff00ff00',
    environment: BASE_ENV,
    analyzedProject: {
      name: '<img src=x onerror=alert(1)>',
      scope: 'XSS Escape & Edge State Test',
      filesAnalyzed: 0,
      ruleCatalogVersion: RULE_CATALOG_VERSION,
      ruleCatalogTotalRules: 36,
      ruleCatalogSha256: '1234'.repeat(16),
    },
    scanners: [
      { id: 'native', name: 'Native', version: '4.4.1', state: 'EXECUTED', notes: 'OK' },
    ],
    vulnerabilityDatabases: [
      { id: 'advisories', version: '4.4.0', state: 'EXECUTED', freshnessNotes: 'OK' },
    ],
    precisionBenchmark: emptyPrecision,
    sonarCloudParity: executedSonar,
    dockerAudit: fullDocker,
    knownLimitations: ['Custom limitation note.'],
    additionalNotExecutedItems: [{ item: 'Extra Check', state: 'NOT_EXECUTED', reason: 'Manual skip' }],
    additionalEvidenceHashes: { customArtifact: 'abcd'.repeat(16) },
  });

  assert.equal(report.precisionBenchmarkSummary.state, 'NOT_EXECUTED');
  assert.equal(report.precisionBenchmarkSummary.precision, 'NOT_MEASURED');
  assert.equal(report.sonarCloudParitySummary.state, 'EXECUTED');
  assert.equal(report.sonarCloudParitySummary.equivalenceClaimAllowed, true);
  assert.equal(report.dockerProductionAuditSummary.failureRate, 0);

  const html = ReproducibilityValidationReportGenerator.renderHtml(report);
  assert.ok(!html.includes('<img src=x onerror=alert(1)>'));
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.equal(escapeValidationHtml(`a&b<c>"d"'e'`), 'a&amp;b&lt;c&gt;&quot;d&quot;&#39;e&#39;');

  const md = ReproducibilityValidationReportGenerator.renderMarkdown(report);
  assert.ok(md.includes('0.00%'));
  assert.ok(md.includes('Equivalence Claim Allowed:** YES'));
});

test('ReproducibilityValidationReportGenerator renders empty nonExecutedItems branch cleanly', () => {
  const precision = PrecisionBenchmarkRunner.run();
  const modifiedPrecision = {
    ...precision,
    byProvenance: {
      ...precision.byProvenance,
      REAL_EXTERNAL_BENCHMARK: {
        ...precision.byProvenance.REAL_EXTERNAL_BENCHMARK,
        totalEvaluated: 1,
      },
    },
  };
  const executedSonar = SonarParityComparator.compare({
    winhood: {
      projectName: 'Full-Executed',
      bugs: 1,
      vulnerabilities: 2,
      securityHotspots: 1,
      codeSmells: 4,
      coveragePercent: 90,
      duplicatedLinesDensityPercent: 0.5,
      cyclomaticComplexity: 50,
      cognitiveComplexity: 40,
      maintainabilityRating: 'A',
      reliabilityRating: 'B',
      securityRating: 'C',
      qualityGateStatus: 'OK',
      findings: [],
    },
    sonarCloud: {
      executionState: 'EXECUTED',
      projectKey: 'org_full',
      measuresRecord: makeExecutedSonarMeasures('org_full'),
      qualityGateStatus: 'OK',
      issues: [],
    },
  });
  const staticDocker = auditDockerProductionConfig(process.cwd());
  const fullExecutedDocker: DockerProductionFullAuditReport = {
    schemaVersion: '1.0.0',
    auditedAt: new Date().toISOString(),
    staticSecurityAudit: staticDocker,
    dockerDaemonExecution: { status: 'PASSED', dockerVersion: '27.0', composeVersion: '2.29', reason: 'OK' },
    selfHostedRuntimeAudit: {
      status: 'PASSED',
      workerStartupMs: 120,
      serverStartupMs: 250,
      projectBenchmarks: [],
      concurrencyTest: { status: 'PASSED', parallelRuns: 3, succeededRuns: 3, failedRuns: 0, totalDurationMs: 400 },
      workerFailureRecoveryTest: { status: 'PASSED', serverRemainedHealthyDuringOutage: true, outageDetectedByApi: true, recoveredAfterRespawn: true },
      scaOfflineDbAudit: { status: 'PASSED', workerReachable: true, availableScanners: ['eslint'], offlineDbWarnings: [] },
      gracefulShutdownAndPersistence: { status: 'PASSED', serverExitCode: 0, workerExitCode: 0, persistedProjectVerifiedAfterRestart: true, plaintextAuditClean: true },
      failureRate: 0,
    },
    reportSha256: '1111'.repeat(16),
  };

  const report = ReproducibilityValidationReportGenerator.generate({
    winhoodVersion: '4.4.0',
    commitOrWorkspaceSha256: '2222'.repeat(16),
    environment: BASE_ENV,
    analyzedProject: {
      name: 'Complete-Run',
      scope: 'All Executed',
      filesAnalyzed: 10,
      ruleCatalogVersion: RULE_CATALOG_VERSION,
      ruleCatalogTotalRules: 36,
      ruleCatalogSha256: '3333'.repeat(16),
    },
    scanners: [{ id: 'native', name: 'Native', version: '4.4.1', state: 'EXECUTED', notes: 'OK' }],
    vulnerabilityDatabases: [{ id: 'sca', version: '4.4.0', state: 'EXECUTED', freshnessNotes: 'OK' }],
    precisionBenchmark: modifiedPrecision,
    sonarCloudParity: executedSonar,
    dockerAudit: fullExecutedDocker,
  });

  assert.equal(report.notExecutedItems.length, 0);
  const md = ReproducibilityValidationReportGenerator.renderMarkdown(report);
  const html = ReproducibilityValidationReportGenerator.renderHtml(report);
  assert.ok(md.includes('- None'));
  assert.ok(html.includes('<li>None</li>'));
});
