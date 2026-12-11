import test from 'node:test';
import assert from 'node:assert/strict';
import { SonarMetricsMapper } from './SonarMetricsMapper';
import {
  SonarParityComparator,
  WINHOOD_TO_SONAR_RULE_MAP,
  type WinHoodParitySnapshot,
} from './SonarParityComparator';
import type { NormalizedFinding } from '../../types/benchmark';

function makeFinding(
  ruleId: string,
  filePath: string,
  lineNumber: number,
  severity: NormalizedFinding['severity']
): NormalizedFinding {
  return {
    id: `f-${ruleId}-${lineNumber}`,
    runId: 'parity-run',
    softwareId: 'sw-parity',
    softwareName: 'ParityApp',
    softwareVersion: '1.0.0',
    toolId: 'winhood-native',
    toolName: 'WinHood Native Engine',
    toolVersion: '4.4.1',
    originType: 'WINHOOD_NATIVE_STATIC',
    originalRuleId: ruleId,
    category: 'SAST',
    severity,
    confidence: 'HIGH',
    cleanCodeAttribute: 'RESPONSIBLE',
    mqrImpacts: [
      {
        softwareQuality: 'SECURITY',
        benchmarkCategory: 'security',
        severity: 'HIGH',
        scoreDeduction: 0.5,
        rationale: 'Security parity test finding',
      },
    ],
    isNewCode: false,
    validationStatus: 'VALIDATED',
    title: `Rule ${ruleId}`,
    description: 'Test finding',
    filePath,
    lineNumber,
    component: filePath,
    snippet: 'code()',
    whyItIsAnIssue: 'Test issue explanation',
    evaluationImpactSummary: 'Security impact',
    remediation: 'Fix issue',
    remediationEffortMinutes: 15,
    evidenceSha256: 'a'.repeat(64),
    collectedAt: '2026-12-07T00:00:00.000Z',
  };
}

test('SonarParityComparator compares all 12 metrics, maps explicit rules, flags NOT_COMPARABLE unmapped rules, and renders Markdown', () => {
  const sonarMeasures = SonarMetricsMapper.mapMeasuresPayload({
    analysisId: 'a-1',
    projectKey: 'org_parity_app',
    softwareId: 'sw-parity',
    softwareName: 'ParityApp',
    commitHash: 'abc123',
    rawApiResponseHash: '0'.repeat(64),
    rawMeasures: [
      { metric: 'bugs', value: '2' },
      { metric: 'vulnerabilities', value: '3' },
      { metric: 'security_hotspots', value: '1' },
      { metric: 'code_smells', value: '10' },
      { metric: 'coverage', value: '82.5' },
      { metric: 'duplicated_lines_density', value: '1.8' },
      { metric: 'complexity', value: '120' },
      { metric: 'cognitive_complexity', value: '85' },
      { metric: 'sqale_rating', value: '1.0' },
      { metric: 'reliability_rating', value: '2.0' },
      { metric: 'security_rating', value: '3.0' },
    ],
  });

  const wh: WinHoodParitySnapshot = {
    projectName: 'ParityApp',
    bugs: 2,
    vulnerabilities: 4,
    securityHotspots: 1,
    codeSmells: 12,
    coveragePercent: 85.1,
    duplicatedLinesDensityPercent: 1.5,
    cyclomaticComplexity: 118,
    cognitiveComplexity: 90,
    maintainabilityRating: 'A',
    reliabilityRating: 'A',
    securityRating: 'C',
    qualityGateStatus: 'OK',
    findings: [
      makeFinding('taint:S3649', 'src/repo.ts', 12, 'BLOCKER'),
      makeFinding('ts:S2076', 'src/exec.ts', 8, 'BLOCKER'),
      makeFinding('iac:TF-001', 'infra/main.tf', 3, 'CRITICAL'), // explicitly unmapped -> NOT_COMPARABLE
    ],
  };

  const report = SonarParityComparator.compare({
    winhood: wh,
    sonarCloud: {
      executionState: 'EXECUTED',
      projectKey: 'org_parity_app',
      measuresRecord: sonarMeasures,
      qualityGateStatus: 'ERROR',
      issues: [
        {
          key: 'sc-1',
          rule: 'typescript:S3649',
          severity: 'BLOCKER',
          type: 'VULNERABILITY',
          component: 'org_parity_app:src/repo.ts',
          line: 12,
          message: 'SQLi',
        },
        {
          key: 'sc-2',
          rule: 'typescript:S5131',
          severity: 'MAJOR',
          type: 'VULNERABILITY',
          component: 'org_parity_app:src/view.ts',
          line: 25,
          message: 'XSS',
        },
        {
          key: 'sc-3',
          rule: 'custom:UNMAPPED_RULE',
          severity: 'MINOR',
          type: 'CODE_SMELL',
          component: 'org_parity_app:src/misc.ts',
          line: 5,
          message: 'Custom rule',
        },
      ],
    },
    deterministicTimestamp: '2026-12-07T00:00:00.000Z',
  });

  assert.equal(report.metrics.length, 12);
  assert.equal(report.equivalenceClaimBlocked, false);
  assert.equal(report.reportSha256.length, 64);
  assert.ok(WINHOOD_TO_SONAR_RULE_MAP.length >= 25);

  const byKey = new Map(report.metrics.map((m) => [m.metricKey, m]));
  assert.equal(byKey.get('bugs')?.difference, '0');
  assert.equal(byKey.get('vulnerabilities')?.difference, '+1');
  assert.equal(byKey.get('coverage')?.difference, '+2.6%');
  assert.equal(byKey.get('maintainabilityRating')?.difference, 'MATCH (0)');
  assert.equal(byKey.get('reliabilityRating')?.difference, 'A vs B (-1 níveis)');
  assert.equal(byKey.get('qualityGate')?.difference, 'DIVERGENT (OK vs ERROR)');

  assert.equal(report.findingsComparison.status, 'COMPARED');
  assert.equal(report.findingsComparison.matchedCount, 1);
  assert.equal(report.findingsComparison.winhoodOnlyCount, 1);
  assert.equal(report.findingsComparison.sonarOnlyCount, 1);
  assert.equal(report.findingsComparison.notComparableCount, 2);

  const md = SonarParityComparator.renderMarkdown(report);
  assert.ok(md.includes('WinHood vs SonarCloud'));
  assert.ok(md.includes('NOT_COMPARABLE'));
});

test('SonarParityComparator emits NOT_EXECUTED and NOT_MEASURED transparently when SonarCloud is absent or partial', () => {
  const wh: WinHoodParitySnapshot = {
    projectName: 'OfflineApp',
    bugs: 0,
    vulnerabilities: 0,
    securityHotspots: 0,
    codeSmells: 3,
    coveragePercent: 85.15,
    duplicatedLinesDensityPercent: 0.4,
    cyclomaticComplexity: 40,
    cognitiveComplexity: 25,
    maintainabilityRating: 'A',
    reliabilityRating: 'A',
    securityRating: 'A',
    qualityGateStatus: 'OK',
    findings: [],
  };

  const notExec = SonarParityComparator.compare({
    winhood: wh,
    sonarCloud: {
      executionState: 'NOT_EXECUTED',
      reasonWhenNotExecuted: 'Sem SONAR_TOKEN configurado no ambiente local.',
    },
    deterministicTimestamp: '2026-12-07T00:00:00.000Z',
  });

  assert.equal(notExec.equivalenceClaimBlocked, true);
  assert.equal(notExec.findingsComparison.status, 'NOT_EXECUTED');
  assert.ok(notExec.metrics.every((m) => m.state === 'NOT_EXECUTED' && m.sonarCloudValue === 'NOT_EXECUTED'));

  // Partial SonarCloud payload (missing coverage/ratings/issues) -> NOT_MEASURED
  const partial = SonarParityComparator.compare({
    winhood: { ...wh, coveragePercent: null, reliabilityRating: null, qualityGateStatus: 'NOT_MEASURED' },
    sonarCloud: {
      executionState: 'EXECUTED',
      projectKey: 'org_partial',
      measuresRecord: null,
      qualityGateStatus: 'NONE',
    },
    deterministicTimestamp: '2026-12-07T00:00:00.000Z',
  });

  assert.equal(partial.equivalenceClaimBlocked, true);
  assert.equal(partial.findingsComparison.status, 'NOT_MEASURED');
  assert.ok(partial.metrics.every((m) => m.state === 'NOT_MEASURED'));
});

test('SonarParityComparator matches repeated occurrences of the same rule in the same file individually and computes benchmark indicators', () => {
  const wh: WinHoodParitySnapshot = {
    projectName: 'MultiOccurrenceApp',
    commitSha: 'deadbeef1234',
    executionDurationMs: 420,
    bugs: 0,
    vulnerabilities: 3,
    securityHotspots: 0,
    codeSmells: 0,
    coveragePercent: 80,
    duplicatedLinesDensityPercent: 0,
    cyclomaticComplexity: 15,
    cognitiveComplexity: 10,
    maintainabilityRating: 'A',
    reliabilityRating: 'A',
    securityRating: 'E',
    qualityGateStatus: 'ERROR',
    findings: [
      makeFinding('ts:S3649', 'src/repo.ts', 10, 'BLOCKER'),
      makeFinding('ts:S3649', 'src/repo.ts', 42, 'BLOCKER'),
      makeFinding('ts:S3649', 'src/repo.ts', 95, 'BLOCKER'),
    ],
  };

  const report = SonarParityComparator.compare({
    winhood: wh,
    sonarCloud: {
      executionState: 'EXECUTED',
      projectKey: 'org_multi_occ',
      commitSha: 'deadbeef1234',
      executionDurationMs: 2100,
      issues: [
        {
          key: 'sc-occ-1',
          rule: 'typescript:S3649',
          severity: 'BLOCKER',
          type: 'VULNERABILITY',
          component: 'org_multi_occ:src/repo.ts',
          line: 10,
          message: 'SQLi #1',
        },
        {
          key: 'sc-occ-2',
          rule: 'typescript:S3649',
          severity: 'BLOCKER',
          type: 'VULNERABILITY',
          component: 'org_multi_occ:src/repo.ts',
          line: 43, // within +/-3 proximity of line 42
          message: 'SQLi #2',
        },
        {
          key: 'sc-occ-3',
          rule: 'typescript:S3649',
          severity: 'BLOCKER',
          type: 'VULNERABILITY',
          component: 'org_multi_occ:src/repo.ts',
          line: 160, // far from line 95 -> unmatched Sonar-only
          message: 'SQLi #3',
        },
      ],
    },
    deterministicTimestamp: '2026-12-11T00:00:00.000Z',
  });

  // Must NOT collapse the 3 occurrences into 1!
  assert.equal(report.findingsComparison.matchingMode, 'OCCURRENCE_LEVEL_PROXIMITY');
  assert.equal(report.findingsComparison.matchedCount, 2);
  assert.equal(report.findingsComparison.winhoodOnlyCount, 1);
  assert.equal(report.findingsComparison.sonarOnlyCount, 1);
  assert.equal(report.findingsComparison.matched[0]?.matchBasis, 'EXACT_LINE');
  assert.equal(report.findingsComparison.matched[1]?.matchBasis, 'PROXIMITY_LINE');
  assert.equal(report.findingsComparison.matched[1]?.lineDelta, 1);

  const ind = report.findingsComparison.benchmarkIndicators;
  assert.equal(ind.precision, Number((2 / 3).toFixed(4)));
  assert.equal(ind.recall, Number((2 / 3).toFixed(4)));
  assert.equal(ind.f1Score, Number((2 / 3).toFixed(4)));
  assert.equal(ind.falsePositiveRate, Number((1 / 3).toFixed(4)));
  assert.equal(ind.falseNegativeRate, Number((1 / 3).toFixed(4)));
  assert.equal(ind.equivalentRuleCoveragePercent, 100);
  assert.equal(report.executionDurationComparison?.speedupRatio, 5);
  assert.equal(report.commitSha, 'deadbeef1234');
});

