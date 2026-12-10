import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { enrichLegacyOrExternalFinding } from '../engine/scoringEngine';
import {
  ALL_COMPLIANCE_FRAMEWORKS,
  ComplianceMapper,
} from '../evidence/ComplianceMapper';
import { QualityGateEngine } from '../gate/QualityGateEngine';
import { RegulatoryBundleExporter } from './RegulatoryBundleExporter';
import { SqliteDatabaseAdapter } from '../server/SqliteDatabaseAdapter';
import type { BenchmarkRun, NormalizedFinding, Software } from '../types/benchmark';

function createFindingFixture(overrides: Partial<NormalizedFinding> = {}): NormalizedFinding {
  return enrichLegacyOrExternalFinding({
    id: overrides.id || `f-${crypto.randomUUID().slice(0, 8)}`,
    runId: overrides.runId || 'run-m6-1',
    softwareId: overrides.softwareId || 'sw-m6-1',
    softwareName: overrides.softwareName || 'WinHoodApp',
    softwareVersion: overrides.softwareVersion || '5.0.0',
    toolName: overrides.toolName || 'WinHood Native MQR Engine',
    toolVersion: overrides.toolVersion || '5.0.0',
    originType: overrides.originType || 'WINHOOD_NATIVE_STATIC',
    detectionMethod: overrides.detectionMethod || 'AST_ANALYSIS',
    originalRuleId: overrides.originalRuleId || 'WH-INJ-001',
    category: overrides.category || 'SAST',
    cwe: overrides.cwe ?? 'CWE-89',
    severity: overrides.severity || 'HIGH',
    confidence: overrides.confidence || 'HIGH',
    validationStatus: overrides.validationStatus || 'VALIDATED',
    lifecycleState: overrides.lifecycleState || 'CONFIRMED',
    issueKind: overrides.issueKind || 'ISSUE',
    hotspotReviewStatus: overrides.hotspotReviewStatus,
    title: overrides.title || 'SQL Injection in Query',
    description: overrides.description || 'Unsanitized input concatenated into SQL query',
    whyItIsAnIssue: overrides.whyItIsAnIssue || 'Allows arbitrary SQL execution',
    filePath: overrides.filePath || 'src/db/repo.ts',
    lineNumber: overrides.lineNumber ?? 24,
    snippet: overrides.snippet || 'db.query("SELECT * FROM users WHERE name=" + input)',
    remediation: overrides.remediation || 'Use parameterized queries',
    remediationEffortMinutes: overrides.remediationEffortMinutes ?? 20,
    collectedAt: '2026-12-09T00:00:00.000Z',
  });
}

function createSampleRun(findings: NormalizedFinding[], overrides: Partial<BenchmarkRun> = {}): BenchmarkRun {
  return {
    id: overrides.id || 'run-reg-m6',
    projectId: overrides.projectId || 'proj-reg-m6',
    projectName: overrides.projectName || 'WinHood Enterprise Platform',
    profileId: 'prof-mqr',
    profileName: 'WinHood MQR Audit Profile',
    qualityGateId: overrides.qualityGateId || 'winhood-ai-assurance-v1',
    algorithmVersion: '5.0.0',
    softwareIds: ['sw-m6-1'],
    startedAt: '2026-12-09T10:00:00.000Z',
    completedAt: '2026-12-09T10:02:00.000Z',
    status: 'COMPLETED',
    weightsUsed: {} as BenchmarkRun['weightsUsed'],
    equivalenceEnvironment: {
      cpuCoresLimit: 4,
      memoryMbLimit: 2048,
      osTarget: 'linux',
      workloadConcurrency: 1,
    },
    environmentEquivalent: true,
    scoreCards: [
      {
        softwareId: 'sw-m6-1',
        softwareName: 'WinHoodApp',
        softwareVersion: '5.0.0',
        categoryScores: {} as BenchmarkRun['scoreCards'][number]['categoryScores'],
        categoryDetails: {} as BenchmarkRun['scoreCards'][number]['categoryDetails'],
        groupedScores: {
          functionalScore: 4.5,
          technicalScore: 4.5,
          overallScore: 4.5,
          securityScore: 4.8,
          qualityScore: 4.6,
          performanceScore: 4.2,
          architectureScore: 4.5,
        },
        classificationLabel: 'Excelente',
        measuredCoveragePercent: 95,
        ratings: {
          security: 'A',
          reliability: 'A',
          maintainability: 'A',
        },
        metricsSummary: {
          bugs: 0,
          codeSmells: 0,
          vulnerabilities: findings.length,
          criticalVulns: findings.length,
          highVulns: 0,
          mediumVulns: 0,
          lowVulns: 0,
          secretsExposed: 0,
          duplicatedLinesPercent: 1.2,
          deadCodeSymbols: 0,
          avgCyclomaticComplexity: 3.1,
          avgCognitiveComplexity: 2.4,
          technicalDebtMinutes: 40,
          testCoveragePercent: 91.5,
          circularDependencies: 0,
          couplingIndex: 0.2,
          cohesionIndex: 0.8,
          dbSchemaIssues: 0,
          functionalTestsTotal: 10,
          functionalTestsPassed: 10,
          functionalTestsFailed: 0,
          p50LatencyMs: 12,
          p95LatencyMs: 28,
          p99LatencyMs: 45,
          throughputRps: 500,
          memoryMb: 120,
          cpuPercent: 15,
          startupTimeMs: 180,
        },
        staticMetrics: {
          loc: 1200,
          cyclomaticComplexity: 3.1,
          cognitiveComplexity: 2.4,
          duplicatedLinesPercent: 1.2,
          testCoveragePercent: 91.5,
          couplingIndex: 0.2,
          cohesionIndex: 0.8,
          circularDependenciesCount: 0,
          layerViolationsCount: 0,
          riskIndicators: [],
        },
        separatedIndicators: {
          technicalScore: 4.5,
          scopeCoveragePercent: 95,
          measuredCoveragePercent: 95,
          evidenceConfidence: 'HIGH',
          qualityGateDecision: 'APROVADO',
          veracityState: 'SUCCESS_VALIDATED',
        },
        qualityGate: {
          status: 'PASSED',
          executiveDecision: 'APROVADO',
          conditionsMet: 7,
          conditionsFailed: 0,
          failedMetrics: [],
        },
        unmeasuredCategories: [],
        penaltyCapsTriggered: [],
        advantages: ['Criptografia forte e zero SQLi'],
        deficiencies: [],
        risks: [],
      },
    ],
    findings,
    toolExecutions: [
      {
        id: 'te-1',
        runId: 'run-reg-m6',
        softwareId: 'sw-m6-1',
        toolId: 'winhood-native-ast',
        toolName: 'WinHood Native AST/Taint Analyzer',
        toolVersion: '5.0.0',
        canonicalFormat: 'SARIF_2_1_0',
        commandExecuted: 'native-ast',
        exitCode: 0,
        durationMs: 120,
        veracityStatus: 'SUCCESS_VALIDATED',
        executionStatus: 'MEASURED',
        eligibleFilesCount: 10,
        analyzedFilesCount: 10,
        coveragePercent: 100,
        parsingErrorsCount: 0,
        schemaValidated: true,
        rawOutputSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        logs: ['Analyzed 10 files'],
        startedAt: '2026-12-09T10:00:00.000Z',
        completedAt: '2026-12-09T10:00:01.000Z',
      },
    ],
    veracityResults: [],
    architectureGraphs: [],
    functionalMatrix: [],
    sandboxDiffs: [],
    evidenceChain: [],
    winnerSoftwareId: 'sw-m6-1',
    executiveSummary: 'Auditoria regulatória M6 concluída.',
    ...overrides,
  };
}

// ============================================================================
// BLOCO 1: ComplianceMapper 2025/2026 (OWASP 2025, LLM 2025/2026, Mobile 2024,
// ASVS 5.0, CWE Top 25 2024, NIST SSDF, DISA STIG V6)
// ============================================================================

test('ComplianceMapper includes all 11 legacy and 2025/2026 compliance frameworks', () => {
  const matrix = ComplianceMapper.buildTraceabilityMatrix({
    runId: 'run-empty',
    findings: [],
    deterministicTimestamp: '2026-12-09T00:00:00.000Z',
  });
  for (const fw of ALL_COMPLIANCE_FRAMEWORKS) {
    assert.ok(Array.isArray(matrix.byFramework[fw]), `Missing framework ${fw}`);
    assert.ok(matrix.byFramework[fw].length > 0, `Framework ${fw} has 0 controls`);
  }
  assert.equal(matrix.byFramework.OWASP_TOP_10_2025.length, 10);
  assert.equal(matrix.byFramework.OWASP_LLM_2025_2026.length, 6);
  assert.equal(matrix.byFramework.OWASP_MOBILE_2024.length, 9);
  assert.equal(matrix.byFramework.OWASP_ASVS_5.length, 3);
  assert.equal(matrix.byFramework.CWE_TOP_25_2024.length, 25);
  assert.equal(matrix.byFramework.NIST_SSDF.length, 5);
  assert.equal(matrix.byFramework.DISA_STIG_V6.length, 5);
});

const OWASP_2025_CONTROL_CASES: Array<{
  controlId: string;
  cwe: string;
  category: NormalizedFinding['category'];
  ruleId: string;
}> = [
  { controlId: 'A01:2025', cwe: 'CWE-22', category: 'SAST', ruleId: 'WH-INJ-018' },
  { controlId: 'A02:2025', cwe: 'CWE-250', category: 'IAC', ruleId: 'WH-IAC-001' },
  { controlId: 'A03:2025', cwe: 'CWE-1395', category: 'SCA', ruleId: 'WH-SUPPLY-001' },
  { controlId: 'A04:2025', cwe: 'CWE-327', category: 'SAST', ruleId: 'WH-CRYPTO-001' },
  { controlId: 'A05:2025', cwe: 'CWE-89', category: 'SAST', ruleId: 'WH-INJ-001' },
  { controlId: 'A06:2025', cwe: 'CWE-434', category: 'SAST', ruleId: 'WH-AUTH-012' },
  { controlId: 'A07:2025', cwe: 'CWE-798', category: 'SECRETS', ruleId: 'WH-SEC-001' },
  { controlId: 'A08:2025', cwe: 'CWE-502', category: 'SAST', ruleId: 'WH-SER-001' },
  { controlId: 'A09:2025', cwe: 'CWE-778', category: 'SAST', ruleId: 'WH-LOG-001' },
  { controlId: 'A10:2025', cwe: 'CWE-390', category: 'CODE_QUALITY', ruleId: 'ts:S2486' },
];

for (const tc of OWASP_2025_CONTROL_CASES) {
  test(`ComplianceMapper OWASP_TOP_10_2025 maps ${tc.controlId} (${tc.cwe} / ${tc.ruleId}) accurately`, () => {
    const finding = createFindingFixture({
      id: `f-${tc.controlId}`,
      cwe: tc.cwe,
      category: tc.category,
      originalRuleId: tc.ruleId,
      severity: 'CRITICAL',
    });
    const matrix = ComplianceMapper.buildTraceabilityMatrix({
      runId: `run-${tc.controlId}`,
      findings: [finding],
      deterministicTimestamp: '2026-12-09T00:00:00.000Z',
    });
    const entry = matrix.byFramework.OWASP_TOP_10_2025.find((c) => c.controlId === tc.controlId);
    assert.ok(entry, `Control ${tc.controlId} must exist in OWASP_TOP_10_2025`);
    assert.equal(entry.status, 'FINDINGS_DETECTED');
    assert.equal(entry.findingsCount, 1);
    assert.equal(entry.criticalOrBlockerCount, 1);
    assert.ok(entry.evidenceFindingIds.includes(finding.id));
  });
}

const OWASP_LLM_CONTROL_CASES: Array<{
  controlId: string;
  ruleId: string;
  cwe: string;
  title: string;
}> = [
  { controlId: 'LLM01:2025', ruleId: 'WH-AI-001', cwe: 'CWE-1427', title: 'Direct Prompt Injection in LLM prompt' },
  { controlId: 'LLM02:2025', ruleId: 'WH-AI-003', cwe: 'CWE-359', title: 'PII to LLM API without redaction' },
  { controlId: 'LLM05:2025', ruleId: 'WH-AI-005', cwe: 'CWE-94', title: 'Improper Output Handling of LLM output in eval' },
  { controlId: 'LLM06:2025', ruleId: 'WH-AI-007', cwe: 'CWE-250', title: 'Excessive Agency in autonomous tool execution' },
  { controlId: 'LLM07:2025', ruleId: 'WH-AI-009', cwe: 'CWE-497', title: 'System Prompt Leakage to client response' },
  { controlId: 'LLM10:2025', ruleId: 'WH-AI-010', cwe: 'CWE-400', title: 'Unbounded Consumption missing max_tokens' },
];

for (const tc of OWASP_LLM_CONTROL_CASES) {
  test(`ComplianceMapper OWASP_LLM_2025_2026 maps ${tc.controlId} (${tc.ruleId})`, () => {
    const finding = createFindingFixture({
      id: `f-${tc.controlId}`,
      originalRuleId: tc.ruleId,
      cwe: tc.cwe,
      title: tc.title,
      severity: 'HIGH',
    });
    const matrix = ComplianceMapper.buildTraceabilityMatrix({
      runId: `run-${tc.controlId}`,
      findings: [finding],
      deterministicTimestamp: '2026-12-09T00:00:00.000Z',
    });
    const entry = matrix.byFramework.OWASP_LLM_2025_2026.find((c) => c.controlId === tc.controlId);
    assert.ok(entry, `Control ${tc.controlId} must exist in OWASP_LLM_2025_2026`);
    assert.equal(entry.status, 'FINDINGS_DETECTED');
    assert.equal(entry.findingsCount, 1);
  });
}

const OWASP_MOBILE_2024_CASES: Array<{ controlId: string; cwe: string }> = [
  { controlId: 'M1:2024', cwe: 'CWE-798' },
  { controlId: 'M2:2024', cwe: 'CWE-1395' },
  { controlId: 'M3:2024', cwe: 'CWE-287' },
  { controlId: 'M4:2024', cwe: 'CWE-89' },
  { controlId: 'M5:2024', cwe: 'CWE-295' },
  { controlId: 'M6:2024', cwe: 'CWE-532' },
  { controlId: 'M7:2024', cwe: 'CWE-489' },
  { controlId: 'M8:2024', cwe: 'CWE-276' },
  { controlId: 'M9:2024', cwe: 'CWE-312' },
];

for (const tc of OWASP_MOBILE_2024_CASES) {
  test(`ComplianceMapper OWASP_MOBILE_2024 maps ${tc.controlId} (${tc.cwe}) for mobile Kotlin/Swift/Dart projects`, () => {
    const finding = createFindingFixture({
      id: `f-mob-${tc.controlId}`,
      cwe: tc.cwe,
      filePath: 'android/app/src/main/java/AuthManager.kt',
    });
    const matrix = ComplianceMapper.buildTraceabilityMatrix({
      runId: `run-mob-${tc.controlId}`,
      findings: [finding],
    });
    const entry = matrix.byFramework.OWASP_MOBILE_2024.find((c) => c.controlId === tc.controlId);
    assert.ok(entry);
    assert.equal(entry.status, 'FINDINGS_DETECTED');
    assert.equal(entry.findingsCount, 1);
  });
}

const CWE_TOP_25_2024_LIST = [
  'CWE-79',
  'CWE-787',
  'CWE-89',
  'CWE-352',
  'CWE-22',
  'CWE-125',
  'CWE-78',
  'CWE-416',
  'CWE-862',
  'CWE-434',
  'CWE-94',
  'CWE-20',
  'CWE-77',
  'CWE-287',
  'CWE-269',
  'CWE-502',
  'CWE-200',
  'CWE-863',
  'CWE-918',
  'CWE-119',
  'CWE-476',
  'CWE-798',
  'CWE-190',
  'CWE-400',
  'CWE-306',
];

for (const cweId of CWE_TOP_25_2024_LIST) {
  test(`ComplianceMapper CWE_TOP_25_2024 maps official 2024 weakness ${cweId}`, () => {
    const finding = createFindingFixture({ id: `f-2024-${cweId}`, cwe: cweId });
    const matrix = ComplianceMapper.buildTraceabilityMatrix({
      runId: `run-2024-${cweId}`,
      findings: [finding],
    });
    const entry = matrix.byFramework.CWE_TOP_25_2024.find((c) => c.controlId === cweId);
    assert.ok(entry, `Missing ${cweId} in CWE_TOP_25_2024`);
    assert.equal(entry.status, 'FINDINGS_DETECTED');
    assert.equal(entry.findingsCount, 1);
  });
}

test('ComplianceMapper maps OWASP_ASVS_5 (L1, L2, L3), NIST_SSDF (PW.5..RV.1) and DISA_STIG_V6 controls and renders Markdown', () => {
  const findings = [
    createFindingFixture({ id: 'f-asvs-l1', cwe: 'CWE-89', category: 'SAST' }),
    createFindingFixture({ id: 'f-asvs-l2', cwe: 'CWE-502', category: 'SAST' }),
    createFindingFixture({ id: 'f-asvs-l3', cwe: 'CWE-787', category: 'SAST' }),
    createFindingFixture({ id: 'f-ssdf-rv1', cwe: 'CWE-1395', category: 'SCA' }),
    createFindingFixture({ id: 'f-stig-cat1', cwe: 'CWE-798', category: 'SECRETS' }),
  ];
  const matrix = ComplianceMapper.buildTraceabilityMatrix({
    runId: 'run-gov-2025',
    findings,
    deterministicTimestamp: '2026-12-09T00:00:00.000Z',
  });

  assert.equal(
    matrix.byFramework.OWASP_ASVS_5.find((c) => c.controlId === 'ASVS-5.0-L1')?.status,
    'FINDINGS_DETECTED'
  );
  assert.equal(
    matrix.byFramework.OWASP_ASVS_5.find((c) => c.controlId === 'ASVS-5.0-L2')?.status,
    'FINDINGS_DETECTED'
  );
  assert.equal(
    matrix.byFramework.OWASP_ASVS_5.find((c) => c.controlId === 'ASVS-5.0-L3')?.status,
    'FINDINGS_DETECTED'
  );
  assert.equal(
    matrix.byFramework.NIST_SSDF.find((c) => c.controlId === 'PW.5')?.status,
    'FINDINGS_DETECTED'
  );
  assert.equal(
    matrix.byFramework.NIST_SSDF.find((c) => c.controlId === 'RV.1')?.status,
    'FINDINGS_DETECTED'
  );
  assert.equal(
    matrix.byFramework.DISA_STIG_V6.find((c) => c.controlId === 'APSC-DV-001460')?.status,
    'FINDINGS_DETECTED'
  );
  assert.equal(
    matrix.byFramework.DISA_STIG_V6.find((c) => c.controlId === 'APSC-DV-002510')?.status,
    'FINDINGS_DETECTED'
  );

  const md = ComplianceMapper.renderMarkdown(matrix);
  assert.match(md, /## OWASP_TOP_10_2025/);
  assert.match(md, /## OWASP_LLM_2025_2026/);
  assert.match(md, /## OWASP_MOBILE_2024/);
  assert.match(md, /## OWASP_ASVS_5/);
  assert.match(md, /## CWE_TOP_25_2024/);
  assert.match(md, /## NIST_SSDF/);
  assert.match(md, /## DISA_STIG_V6/);
});

test('ComplianceMapper excludes findings marked FALSE_POSITIVE or VERIFIED_RESOLVED from active control counts', () => {
  const fpFinding = createFindingFixture({
    id: 'f-fp-1',
    cwe: 'CWE-89',
    lifecycleState: 'FALSE_POSITIVE',
    validationStatus: 'FALSE_POSITIVE',
  });
  const matrix = ComplianceMapper.buildTraceabilityMatrix({
    runId: 'run-fp-filter',
    findings: [fpFinding],
  });
  assert.equal(matrix.totalFindingsMapped, 0);
  const a05 = matrix.byFramework.OWASP_TOP_10_2025.find((c) => c.controlId === 'A05:2025');
  assert.equal(a05?.findingsCount, 0);
  assert.equal(a05?.status, 'NO_FINDINGS_IN_ANALYZED_SCOPE');
});

// ============================================================================
// BLOCO 2: quality_gate_history SQLite + NOT_COMPUTED first-run + AI Code Assurance
// ============================================================================

test('SqliteDatabaseAdapter persists quality_gate_history and QualityGateEngine marks first run without baseline as NOT_COMPUTED', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wh-qgh-test-'));
  try {
    const adapter = SqliteDatabaseAdapter.getOrCreate(tmpDir);

    // 1st execution of project without prior baseline -> status MUST be NOT_COMPUTED
    const firstRunOutcome = QualityGateEngine.evaluateAndRecordHistory({
      adapter,
      projectId: 'proj-ncd-1',
      runId: 'run-ncd-1',
      projectVersion: '1.0.0',
      ncdMode: 'PREVIOUS_VERSION',
      findings: [],
      scopeCoveragePercent: 95,
      testCoveragePercent: 88,
      duplicatedLinesPercent: 1.5,
      evidenceConfidence: 'HIGH',
      evidenceVerified: true,
      deterministicTimestamp: '2026-12-09T01:00:00.000Z',
    });

    assert.equal(firstRunOutcome.priorBaseline, null);
    assert.equal(firstRunOutcome.evaluation.newCodeStatus, 'NOT_COMPUTED');
    assert.equal(firstRunOutcome.historyRecord.status, 'NOT_COMPUTED');
    assert.equal(firstRunOutcome.historyRecord.ncdMode, 'PREVIOUS_VERSION');

    // 2nd execution with prior baseline now available -> status computes to PASSED
    const secondRunOutcome = QualityGateEngine.evaluateAndRecordHistory({
      adapter,
      projectId: 'proj-ncd-1',
      runId: 'run-ncd-2',
      projectVersion: '1.1.0',
      ncdMode: 'PREVIOUS_VERSION',
      findings: [],
      scopeCoveragePercent: 96,
      testCoveragePercent: 90,
      duplicatedLinesPercent: 1.2,
      evidenceConfidence: 'HIGH',
      evidenceVerified: true,
      deterministicTimestamp: '2026-12-09T02:00:00.000Z',
    });

    assert.ok(secondRunOutcome.priorBaseline);
    assert.equal(secondRunOutcome.priorBaseline?.runId, 'run-ncd-1');
    assert.equal(secondRunOutcome.evaluation.newCodeStatus, 'PASSED');
    assert.equal(secondRunOutcome.historyRecord.status, 'PASSED');

    const historyList = adapter.listQualityGateHistoryForProject('proj-ncd-1');
    assert.equal(historyList.length, 2);
    assert.equal(historyList[0]?.runId, 'run-ncd-2');
    assert.equal(historyList[1]?.runId, 'run-ncd-1');
    adapter.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('QualityGateEngine.detectAiAssistedCode transparently detects AI config files, commit co-authors, headers, and explicit flags', () => {
  const fromCursorRules = QualityGateEngine.detectAiAssistedCode({
    filesMap: { '.cursorrules': 'Always use TypeScript strict mode', 'src/index.ts': 'export const x = 1;' },
  });
  assert.equal(fromCursorRules.aiCodeDetected, true);
  assert.ok(fromCursorRules.indicators.some((i) => i.includes('.cursorrules')));

  const fromClaudeMd = QualityGateEngine.detectAiAssistedCode({
    filesMap: { 'CLAUDE.md': '# Project guidelines' },
  });
  assert.equal(fromClaudeMd.aiCodeDetected, true);

  const fromCommit = QualityGateEngine.detectAiAssistedCode({
    commitMessages: ['feat: add parser\n\nCo-Authored-By: GitHub Copilot <copilot@github.com>'],
  });
  assert.equal(fromCommit.aiCodeDetected, true);

  const fromHeader = QualityGateEngine.detectAiAssistedCode({
    filesMap: { 'src/service.ts': '// @generated by claude\nexport function run() {}' },
  });
  assert.equal(fromHeader.aiCodeDetected, true);

  const nonAiProject = QualityGateEngine.detectAiAssistedCode({
    filesMap: { 'src/manual.ts': 'export function add(a: number, b: number) { return a + b; }' },
    commitMessages: ['fix: off-by-one error in loop'],
  });
  assert.equal(nonAiProject.aiCodeDetected, false);
  assert.equal(nonAiProject.indicators.length, 0);
});

test('QualityGateEngine winhood-ai-assurance-v1 blocks on OWASP_LLM_2025_2026 High finding', () => {
  const llmHighFinding = createFindingFixture({
    id: 'f-llm-inj',
    originalRuleId: 'WH-AI-001',
    cwe: 'CWE-1427',
    severity: 'HIGH',
    title: 'Direct Prompt Injection in LLM call',
  });

  const evalBlocked = QualityGateEngine.evaluate({
    gateId: 'winhood-ai-assurance-v1',
    findings: [llmHighFinding],
    scopeCoveragePercent: 95,
    testCoveragePercent: 90,
    duplicatedLinesPercent: 1.0,
    hasPriorBaseline: true,
    aiCodeDetected: true,
  });

  assert.equal(evalBlocked.decision, 'BLOCKED');
  assert.equal(evalBlocked.aiCodeAssuranceCertified, false);
  assert.equal(evalBlocked.newCodeStatus, 'BLOCKED');
});

test('QualityGateEngine winhood-ai-assurance-v1 blocks on unreviewed Security Hotspot and passes once reviewed', () => {
  const unreviewedHotspot = createFindingFixture({
    id: 'f-hs-1',
    originalRuleId: 'WH-HS-001',
    cwe: 'CWE-338',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    hotspotReviewStatus: 'TO_REVIEW',
    title: 'Use of Math.random() security hotspot',
  });

  const evalBlocked = QualityGateEngine.evaluate({
    gateId: 'winhood-ai-assurance-v1',
    findings: [unreviewedHotspot],
    scopeCoveragePercent: 95,
    testCoveragePercent: 85,
    duplicatedLinesPercent: 1.0,
    hasPriorBaseline: true,
    aiCodeDetected: true,
  });

  assert.equal(evalBlocked.decision, 'BLOCKED');
  assert.equal(evalBlocked.aiCodeAssuranceCertified, false);
  assert.notEqual(evalBlocked.securityReviewRating, 'A');

  const reviewedHotspot: NormalizedFinding = {
    ...unreviewedHotspot,
    hotspotReviewStatus: 'SAFE',
  };

  const evalApproved = QualityGateEngine.evaluate({
    gateId: 'winhood-ai-assurance-v1',
    findings: [reviewedHotspot],
    scopeCoveragePercent: 95,
    testCoveragePercent: 85,
    duplicatedLinesPercent: 1.0,
    hasPriorBaseline: true,
    aiCodeDetected: true,
  });

  assert.equal(evalApproved.decision, 'APPROVED');
  assert.equal(evalApproved.securityReviewRating, 'A');
  assert.equal(evalApproved.aiCodeAssuranceCertified, true);
  assert.equal(evalApproved.newCodeStatus, 'PASSED');
});

test('QualityGateEngine winhood-ai-assurance-v1 enforces duplication <= 3% and LCOV coverage >= 80% when provided', () => {
  const highDupEval = QualityGateEngine.evaluate({
    gateId: 'winhood-ai-assurance-v1',
    findings: [],
    testCoveragePercent: 90,
    duplicatedLinesPercent: 4.5,
    hasPriorBaseline: true,
  });
  assert.equal(highDupEval.decision, 'BLOCKED');

  const lowCovEval = QualityGateEngine.evaluate({
    gateId: 'winhood-ai-assurance-v1',
    findings: [],
    testCoveragePercent: 72.0,
    duplicatedLinesPercent: 1.5,
    hasPriorBaseline: true,
  });
  assert.equal(lowCovEval.decision, 'BLOCKED');
});

// ============================================================================
// BLOCO 3: RegulatoryBundleExporter (.zip) + MANIFEST.sha256 Verification
// ============================================================================

test('RegulatoryBundleExporter generates valid .zip containing all 7 regulatory files + MANIFEST.sha256 with 100% verified SHA-256 hashes', () => {
  const findings = [
    createFindingFixture({
      id: 'f-reg-1',
      originalRuleId: 'WH-INJ-001',
      cwe: 'CWE-89',
      severity: 'CRITICAL',
    }),
    createFindingFixture({
      id: 'f-reg-2',
      originalRuleId: 'WH-AI-001',
      cwe: 'CWE-1427',
      severity: 'HIGH',
      title: 'Prompt Injection in LLM completion',
    }),
  ];

  const run = createSampleRun(findings);
  const software: Software = {
    id: 'sw-m6-1',
    projectId: run.projectId,
    name: 'WinHoodApp',
    vendor: 'WinHood',
    description: 'Target application',
    version: '5.0.0',
    languages: ['TypeScript'],
    architecture: 'Modular',
    operatingSystem: 'Linux',
    distributionModel: 'Source',
    licenseType: 'MIT',
    officialUrl: '',
    repositoryUrl: '',
    documentationUrl: '',
    owner: 'secops',
    notes: '',
    sourceType: 'LOCAL_UPLOAD',
    commitHash: '1234567890ab',
    packageSha256: 'abcdef1234567890',
    createdAt: '2026-12-09T00:00:00.000Z',
    sourceFilesContent: {
      'package.json': JSON.stringify({
        name: 'winhood-app',
        version: '5.0.0',
        dependencies: { express: '4.21.2' },
      }),
      'src/db/repo.ts': 'export function queryUser(db: any, id: string) { return db.query("SELECT * FROM u WHERE id=" + id); }',
    },
    inventory: {
      totalFiles: 2,
      eligibleFiles: 2,
      totalLinesOfCode: 10,
      totalSizeBytes: 256,
      languageBreakdown: { TypeScript: 1, JSON: 1 },
      files: [],
      isolatedStoragePath: 'memory://m6',
      verifiedIntegrity: true,
    },
  };

  const bundle = RegulatoryBundleExporter.exportBundle({
    run,
    softwares: [software],
    triageDecisions: [
      {
        projectId: run.projectId,
        fingerprint: 'fp-sample-1',
        lifecycleState: 'CONFIRMED',
        validationStatus: 'VALIDATED',
        rationale: 'Confirmado em auditoria M6',
        reviewedBy: 'lead-auditor',
        reviewedAt: '2026-12-09T10:01:00.000Z',
        expiresAt: null,
        sourceRunId: run.id,
        ruleId: 'WH-INJ-001',
      },
    ],
    hotspotReviews: [
      {
        id: 'hsr-1',
        projectId: run.projectId,
        fingerprint: 'fp-hotspot-1',
        ruleId: 'WH-HS-001',
        status: 'SAFE',
        comment: 'CSPRNG não exigido para ID de UI não-secreto',
        reviewer: 'lead-auditor',
        reviewedAt: '2026-12-09T10:01:30.000Z',
      },
    ],
    deterministicTimestamp: '2026-12-09T10:02:00.000Z',
  });

  assert.ok(Buffer.isBuffer(bundle.zipBuffer));
  assert.ok(bundle.zipBuffer.length > 500);
  // Standard PKZIP Local File Header magic bytes: PK\x03\x04 (0x04034b50 LE)
  assert.equal(bundle.zipBuffer.readUInt32LE(0), 0x04034b50);

  const verification = RegulatoryBundleExporter.extractAndVerifyBundle(bundle.zipBuffer);
  assert.equal(verification.valid, true, `Bundle verification errors: ${verification.errors.join('; ')}`);
  assert.equal(verification.hmacValid, true);
  assert.equal(verification.errors.length, 0);

  const expectedArtifacts = [
    '01-executive-audit-report.pdf',
    '02-findings.sarif.json',
    '03-sbom-cyclonedx.json',
    '04-compliance-matrix-2025.json',
    '04-compliance-matrix-2025.md',
    '05-forensic-dissection.json',
    '06-triage-and-hotspots-audit-log.json',
    'MANIFEST.sha256',
  ];

  for (const artifactName of expectedArtifacts) {
    assert.ok(
      verification.entries.has(artifactName),
      `Missing expected regulatory artifact ${artifactName} in .zip`
    );
  }

  // Verify 100% of SHA-256 hashes in MANIFEST.sha256 match the extracted buffers
  for (const artifactName of expectedArtifacts.filter((n) => n !== 'MANIFEST.sha256')) {
    const hashCheck = verification.verifiedFileHashes[artifactName];
    assert.ok(hashCheck, `Missing hash verification record for ${artifactName}`);
    assert.equal(hashCheck.match, true, `SHA-256 mismatch for ${artifactName}`);
    const rawBuf = verification.entries.get(artifactName)!;
    const independentSha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
    assert.equal(independentSha256, hashCheck.expected);
  }

  // Validate contents of extracted files
  const pdfHeader = verification.entries.get('01-executive-audit-report.pdf')!.subarray(0, 8).toString('latin1');
  assert.match(pdfHeader, /^%PDF-1\.4/);

  const sarifJson = JSON.parse(verification.entries.get('02-findings.sarif.json')!.toString('utf8'));
  assert.equal(sarifJson.version, '2.1.0');

  const complianceJson = JSON.parse(verification.entries.get('04-compliance-matrix-2025.json')!.toString('utf8'));
  assert.ok(complianceJson.byFramework.OWASP_TOP_10_2025);
  assert.ok(complianceJson.byFramework.OWASP_LLM_2025_2026);

  const triageAuditJson = JSON.parse(
    verification.entries.get('06-triage-and-hotspots-audit-log.json')!.toString('utf8')
  );
  assert.equal(triageAuditJson.issueTriageDecisions.length, 1);
  assert.equal(triageAuditJson.securityHotspotReviews.length, 1);
});

test('RegulatoryBundleExporter emits explicit SBOM_NOT_GENERATED marker when no SBOM or source files exist', () => {
  const run = createSampleRun([]);
  const bundle = RegulatoryBundleExporter.exportBundle({
    run,
    softwares: [],
    deterministicTimestamp: '2026-12-09T10:05:00.000Z',
  });
  const verification = RegulatoryBundleExporter.extractAndVerifyBundle(bundle.zipBuffer);
  assert.equal(verification.valid, true);
  const sbomJson = JSON.parse(verification.entries.get('03-sbom-cyclonedx.json')!.toString('utf8'));
  assert.equal(sbomJson.status, 'SBOM_NOT_GENERATED');
});

test('ComplianceMapper maps findings via ruleIdPrefixes and falls back to title keywordHints when optional fields are empty', () => {
  const prefixFinding = createFindingFixture({
    id: 'f-prefix-only',
    originalRuleId: 'WH-AI-001-CUSTOM',
    cwe: undefined,
    category: 'CODE_QUALITY',
    title: 'Custom AI rule trigger',
    description: 'Matched strictly by rule prefix',
    whyItIsAnIssue: 'Ensures ruleIdPrefixes branch maps to LLM01',
  });
  // Force cwe undefined (createFindingFixture uses ??) and blank optional text fields for keyword fallback
  prefixFinding.cwe = undefined;

  const minimalKeywordFinding = createFindingFixture({
    id: 'f-keyword-minimal',
    originalRuleId: '',
    category: 'CODE_QUALITY',
    title: 'Prompt injection detected in custom wrapper',
    description: '',
    whyItIsAnIssue: '',
  });
  minimalKeywordFinding.cwe = undefined;
  minimalKeywordFinding.originalRuleId = '';
  minimalKeywordFinding.description = '';
  minimalKeywordFinding.whyItIsAnIssue = '';

  const matrix = ComplianceMapper.buildTraceabilityMatrix({
    runId: 'run-prefix-keyword-check',
    findings: [prefixFinding, minimalKeywordFinding],
    deterministicTimestamp: '2026-12-10T00:00:00.000Z',
  });

  const llm01 = matrix.byFramework.OWASP_LLM_2025_2026.find((c) => c.controlId === 'LLM01:2025');
  assert.ok(llm01, 'Expected LLM01:2025 control entry');
  assert.ok(llm01.evidenceFindingIds.includes('f-prefix-only'), 'Expected ruleIdPrefixes finding mapped to LLM01:2025');
  assert.ok(
    llm01.evidenceFindingIds.includes('f-keyword-minimal'),
    'Expected minimal keyword-hint finding mapped to LLM01:2025'
  );
});

