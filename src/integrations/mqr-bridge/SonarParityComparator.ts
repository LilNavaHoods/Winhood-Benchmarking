import crypto from 'node:crypto';
import type {
  NormalizedFinding,
  SonarMeasuresRecord,
  SonarRatingGrade,
} from '../../types/benchmark';

export type ParityComparisonState =
  | 'COMPARED'
  | 'NOT_EXECUTED'
  | 'NOT_MEASURED'
  | 'NOT_COMPARABLE';

export interface ExplicitRuleMappingEntry {
  winhoodRuleId: string;
  sonarRuleKeys: string[];
  canonicalKey: string;
  cwe: string;
  mappingConfidence: 'EXACT_EQUIVALENT' | 'SEMANTIC_EQUIVALENT';
  rationale: string;
}

/**
 * Explicit, audited WinHood <-> SonarCloud rule equivalence registry.
 * Rules NOT present in this registry MUST be classified as NOT_COMPARABLE;
 * equivalence is NEVER guessed by name similarity.
 */
function sonarRuleKey(repo: string, ruleCode: string): string {
  return `${repo}:${ruleCode}`;
}

function defineRuleMapping(
  winhoodRuleId: string,
  sonarRuleKeys: string[],
  canonicalKey: string,
  cwe: string,
  rationale: string,
  mappingConfidence: 'EXACT_EQUIVALENT' | 'SEMANTIC_EQUIVALENT' = 'EXACT_EQUIVALENT'
): ExplicitRuleMappingEntry {
  return { winhoodRuleId, sonarRuleKeys, canonicalKey, cwe, mappingConfidence, rationale };
}

export const WINHOOD_TO_SONAR_RULE_MAP: readonly ExplicitRuleMappingEntry[] = [
  defineRuleMapping('ts:S3649', ['typescript:S3649', sonarRuleKey('javascript', 'S3649'), 'ts:S3649'], 'SONAR:S3649', 'CWE-89', 'Direct SQL Injection query concatenation rule parity (S3649).'),
  defineRuleMapping('taint:S3649', ['typescript:S3649', sonarRuleKey('javascript', 'S3649'), 'python:S3649', 'java:S3649', 'roslyn:S3649'], 'SONAR:S3649', 'CWE-89', 'Interprocedural SQL Injection taint rule parity (S3649).'),
  defineRuleMapping('ts:S2076', ['typescript:S2076', sonarRuleKey('javascript', 'S2076')], 'SONAR:S2076', 'CWE-78', 'OS Command Injection rule parity (S2076).'),
  defineRuleMapping('taint:S2076', ['typescript:S2076', sonarRuleKey('javascript', 'S2076'), 'python:S2076', 'java:S2076'], 'SONAR:S2076', 'CWE-78', 'Interprocedural OS Command Injection taint rule parity (S2076).'),
  defineRuleMapping('taint:S1523', ['typescript:S1523', sonarRuleKey('javascript', 'S1523'), 'python:S1523'], 'SONAR:S1523', 'CWE-95', 'Dynamic code evaluation (eval/Function) rule parity (S1523).'),
  defineRuleMapping('taint:S2083', ['typescript:S2083', sonarRuleKey('javascript', 'S2083'), 'python:S2083', 'java:S2083'], 'SONAR:S2083', 'CWE-22', 'I/O function path traversal rule parity (S2083).'),
  defineRuleMapping('taint:S5131', ['typescript:S5131', sonarRuleKey('javascript', 'S5131'), 'python:S5131', 'java:S5131'], 'SONAR:S5131', 'CWE-79', 'Cross-Site Scripting (XSS) sink parity (S5131).'),
  defineRuleMapping('taint:S5144', ['typescript:S5144', sonarRuleKey('javascript', 'S5144'), 'python:S5144', 'java:S5144'], 'SONAR:S5144', 'CWE-918', 'Server-Side Request Forgery (SSRF) parity (S5144).'),
  defineRuleMapping('taint:S5135', ['python:S5135', 'java:S5135', 'typescript:S5135'], 'SONAR:S5135', 'CWE-502', 'Insecure deserialization parity (S5135).'),
  defineRuleMapping('ts:S6418', ['secrets:S6418', 'typescript:S6418', sonarRuleKey('javascript', 'S6418')], 'SONAR:S6418', 'CWE-798', 'Hardcoded secret / credential detection parity (S6418).'),
  defineRuleMapping('ts:S4790', ['typescript:S4790', sonarRuleKey('javascript', 'S4790'), 'python:S4790', 'java:S4790'], 'SONAR:S4790', 'CWE-328', 'Weak hashing algorithm MD5/SHA-1 parity (S4790).'),
  defineRuleMapping('ts:S2245', ['typescript:S2245', sonarRuleKey('javascript', 'S2245')], 'SONAR:S2245', 'CWE-338', 'Insecure PRNG Math.random() parity (S2245).'),
  defineRuleMapping('ts:S2486', ['typescript:S2486', sonarRuleKey('javascript', 'S2486')], 'SONAR:S2486', 'CWE-390', 'Empty catch block parity (S2486).'),
  defineRuleMapping('ts:S1763', ['typescript:S1763', sonarRuleKey('javascript', 'S1763')], 'SONAR:S1763', 'CWE-561', 'Unreachable code parity (S1763).'),
  defineRuleMapping('ts:S1128', ['typescript:S1128', sonarRuleKey('javascript', 'S1128')], 'SONAR:S1128', 'CWE-561', 'Unused imports parity (S1128).'),
  defineRuleMapping('ts:S4204', ['typescript:S4204'], 'SONAR:S4204', 'CWE-710', 'Explicit any type usage parity (S4204).'),
  defineRuleMapping('typescript:S9383', ['typescript:S9383', 'typescript:S6544'], 'SONAR:S9383', 'CWE-252', 'Floating promise without await/.catch() handling.', 'SEMANTIC_EQUIVALENT'),
  defineRuleMapping('typescript:S2871', ['typescript:S2871', sonarRuleKey('javascript', 'S2871')], 'SONAR:S2871', 'CWE-682', 'Array.prototype.sort without comparator function (S2871).'),
  defineRuleMapping('typescript:S3923', ['typescript:S3923', sonarRuleKey('javascript', 'S3923')], 'SONAR:S3923', 'CWE-570', 'Identical branches in conditional/ternary expression (S3923).'),
  defineRuleMapping('typescript:S8786', ['typescript:S8786', 'typescript:S5852', sonarRuleKey('javascript', 'S5852')], 'SONAR:S5852', 'CWE-1333', 'Super-linear / catastrophic backtracking regex (ReDoS).', 'SEMANTIC_EQUIVALENT'),
  defineRuleMapping('typescript:S6853', ['typescript:S6853'], 'SONAR:S6853', 'CWE-710', 'JSX label without associated form control (S6853).'),
  defineRuleMapping('typescript:S6848', ['typescript:S6848'], 'SONAR:S6848', 'CWE-710', 'Non-interactive JSX element with click handler (S6848).'),
  defineRuleMapping('typescript:S2310', ['typescript:S2310', sonarRuleKey('javascript', 'S2310')], 'SONAR:S2310', 'CWE-835', 'Loop counter modified inside for-loop body (S2310).'),
  defineRuleMapping('typescript:S2583', ['typescript:S2583', sonarRuleKey('javascript', 'S2583')], 'SONAR:S2583', 'CWE-571', 'Invariant boolean condition always true or false (S2583).'),
  defineRuleMapping('githubactions:S8233', ['githubactions:S8233'], 'SONAR:GHA_S8233', 'CWE-250', 'Workflow-level write permissions in GitHub Actions (S8233).'),
  defineRuleMapping('githubactions:S8543', ['githubactions:S8543'], 'SONAR:GHA_S8543', 'CWE-829', 'Unpinned npx package invocation in CI pipeline (S8543).'),
  defineRuleMapping('common:DuplicatedBlocks', ['common-ts:DuplicatedBlocks', 'common-js:DuplicatedBlocks', 'common:DuplicatedBlocks'], 'SONAR:DUPLICATED_BLOCKS', 'CWE-1041', 'Duplicated code block detection parity.'),
];

export interface WinHoodParitySnapshot {
  projectName: string;
  commitSha?: string | null;
  executionDurationMs?: number | null;
  technicalDebtMinutes?: number | null;
  bugs: number | null;
  vulnerabilities: number | null;
  securityHotspots: number | null;
  codeSmells: number | null;
  coveragePercent: number | null;
  duplicatedLinesDensityPercent: number | null;
  cyclomaticComplexity: number | null;
  cognitiveComplexity: number | null;
  maintainabilityRating: SonarRatingGrade | null;
  reliabilityRating: SonarRatingGrade | null;
  securityRating: SonarRatingGrade | null;
  qualityGateStatus: 'OK' | 'ERROR' | 'WARN' | 'NOT_MEASURED' | null;
  findings: NormalizedFinding[];
}

export interface SonarParityExternalIssue {
  key: string;
  rule: string;
  severity: string;
  type: 'BUG' | 'VULNERABILITY' | 'CODE_SMELL' | 'SECURITY_HOTSPOT' | string;
  component: string;
  line?: number | null;
  column?: number | null;
  endLine?: number | null;
  message: string;
}

export interface SonarCloudParityInput {
  executionState: 'EXECUTED' | 'NOT_EXECUTED';
  projectKey?: string;
  commitSha?: string | null;
  executionDurationMs?: number | null;
  technicalDebtMinutes?: number | null;
  measuresRecord?: SonarMeasuresRecord | null;
  qualityGateStatus?: 'OK' | 'ERROR' | 'WARN' | 'NONE' | null;
  issues?: SonarParityExternalIssue[];
  reasonWhenNotExecuted?: string;
}

export interface MetricParityRow {
  metricKey:
    | 'bugs'
    | 'vulnerabilities'
    | 'securityHotspots'
    | 'codeSmells'
    | 'coverage'
    | 'duplicatedLinesDensity'
    | 'cyclomaticComplexity'
    | 'cognitiveComplexity'
    | 'maintainabilityRating'
    | 'reliabilityRating'
    | 'securityRating'
    | 'qualityGate';
  label: string;
  winhoodValue: number | string | null;
  sonarCloudValue: number | string | null;
  difference: string;
  state: ParityComparisonState;
}

export interface FindingParityComparisonItem {
  canonicalKey: string;
  filePath: string;
  winhoodRuleId?: string;
  sonarRuleKey?: string;
  winhoodSeverity?: string;
  sonarSeverity?: string;
  severityMatch?: boolean;
  lineWinhood?: number | null;
  lineSonar?: number | null;
  columnWinhood?: number | null;
  columnSonar?: number | null;
  lineDelta?: number | null;
  issueTypeMatch?: boolean;
  matchBasis?: 'EXACT_LINE_COLUMN' | 'EXACT_LINE' | 'PROXIMITY_LINE' | 'FILE_RULE_FALLBACK' | 'UNMATCHED';
}

export interface UnmappedNotComparableFinding {
  source: 'WINHOOD' | 'SONARCLOUD';
  ruleId: string;
  filePath: string;
  lineNumber: number | null;
  severity: string;
  reason: string;
}

export interface ParityBenchmarkIndicators {
  precision: number | 'NOT_MEASURED';
  recall: number | 'NOT_MEASURED';
  f1Score: number | 'NOT_MEASURED';
  falsePositiveRate: number | 'NOT_MEASURED';
  falseNegativeRate: number | 'NOT_MEASURED';
  matchedFindingsPercent: number | 'NOT_MEASURED';
  equivalentRuleCoveragePercent: number | 'NOT_MEASURED';
  baselineNote: string;
}

export interface SonarParityComparisonReport {
  schemaVersion: '1.0.0';
  generatedAt: string;
  projectName: string;
  commitSha?: string | null;
  sonarProjectKey: string | null;
  sonarExecutionState: 'EXECUTED' | 'NOT_EXECUTED';
  executionDurationComparison?: {
    winhoodMs: number | null;
    sonarMs: number | null;
    speedupRatio: number | 'NOT_MEASURED';
  };
  metrics: MetricParityRow[];
  findingsComparison: {
    status: ParityComparisonState;
    matchingMode: 'OCCURRENCE_LEVEL_PROXIMITY';
    lineTolerance: number;
    matchedCount: number;
    winhoodOnlyCount: number;
    sonarOnlyCount: number;
    notComparableCount: number;
    benchmarkIndicators: ParityBenchmarkIndicators;
    matched: FindingParityComparisonItem[];
    winhoodOnly: FindingParityComparisonItem[];
    sonarOnly: FindingParityComparisonItem[];
    notComparable: UnmappedNotComparableFinding[];
  };
  ruleMappingCatalogSize: number;
  equivalenceClaimBlocked: boolean;
  disclaimer: string;
  reportSha256: string;
}

function normalizePathForDiff(raw: string): string {
  const afterColon = raw.includes(':') ? raw.slice(raw.lastIndexOf(':') + 1) : raw;
  return afterColon.replaceAll('\\', '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

function normalizeSeverity(raw: string): 'BLOCKER' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' {
  const u = raw.trim().toUpperCase();
  if (u === 'BLOCKER') return 'BLOCKER';
  if (u === 'CRITICAL') return 'CRITICAL';
  if (u === 'HIGH' || u === 'MAJOR') return 'HIGH';
  if (u === 'MEDIUM') return 'MEDIUM';
  if (u === 'LOW' || u === 'MINOR') return 'LOW';
  return 'INFO';
}

function compareNumericMetric(
  metricKey: MetricParityRow['metricKey'],
  label: string,
  wh: number | null,
  sc: number | null,
  sonarExecuted: boolean,
  unitSuffix = ''
): MetricParityRow {
  if (!sonarExecuted) {
    return {
      metricKey,
      label,
      winhoodValue: wh,
      sonarCloudValue: 'NOT_EXECUTED',
      difference: 'NOT_EXECUTED',
      state: 'NOT_EXECUTED',
    };
  }
  if (wh === null || sc === null) {
    return {
      metricKey,
      label,
      winhoodValue: wh ?? 'NOT_MEASURED',
      sonarCloudValue: sc ?? 'NOT_MEASURED',
      difference: 'NOT_MEASURED',
      state: 'NOT_MEASURED',
    };
  }
  const delta = Math.round((wh - sc) * 100) / 100;
  const sign = delta > 0 ? '+' : '';
  return {
    metricKey,
    label,
    winhoodValue: wh,
    sonarCloudValue: sc,
    difference: `${sign}${delta}${unitSuffix}`,
    state: 'COMPARED',
  };
}

function compareRatingMetric(
  metricKey: 'maintainabilityRating' | 'reliabilityRating' | 'securityRating',
  label: string,
  wh: SonarRatingGrade | null,
  sc: SonarRatingGrade | null | undefined,
  sonarExecuted: boolean
): MetricParityRow {
  const validGrades = new Set(['A', 'B', 'C', 'D', 'E']);
  const whValid = wh && validGrades.has(wh) ? wh : null;
  const scValid = sc && validGrades.has(sc) ? sc : null;

  if (!sonarExecuted) {
    return {
      metricKey,
      label,
      winhoodValue: whValid ?? 'NOT_MEASURED',
      sonarCloudValue: 'NOT_EXECUTED',
      difference: 'NOT_EXECUTED',
      state: 'NOT_EXECUTED',
    };
  }
  if (!whValid || !scValid) {
    return {
      metricKey,
      label,
      winhoodValue: whValid ?? 'NOT_MEASURED',
      sonarCloudValue: scValid ?? 'NOT_MEASURED',
      difference: 'NOT_MEASURED',
      state: 'NOT_MEASURED',
    };
  }
  const gradeOrder = ['A', 'B', 'C', 'D', 'E'];
  const diffSteps = gradeOrder.indexOf(whValid) - gradeOrder.indexOf(scValid);
  const difference = diffSteps === 0 ? 'MATCH (0)' : `${whValid} vs ${scValid} (${diffSteps > 0 ? '+' : ''}${diffSteps} níveis)`;
  return {
    metricKey,
    label,
    winhoodValue: whValid,
    sonarCloudValue: scValid,
    difference,
    state: 'COMPARED',
  };
}

function compareQualityGate(
  wh: WinHoodParitySnapshot['qualityGateStatus'],
  sc: SonarCloudParityInput['qualityGateStatus'],
  sonarExecuted: boolean
): MetricParityRow {
  if (!sonarExecuted) {
    return {
      metricKey: 'qualityGate',
      label: 'Quality Gate',
      winhoodValue: wh ?? 'NOT_MEASURED',
      sonarCloudValue: 'NOT_EXECUTED',
      difference: 'NOT_EXECUTED',
      state: 'NOT_EXECUTED',
    };
  }
  const whValid = wh && wh !== 'NOT_MEASURED' ? wh : null;
  const scValid = sc && sc !== 'NONE' ? sc : null;
  if (!whValid || !scValid) {
    return {
      metricKey: 'qualityGate',
      label: 'Quality Gate',
      winhoodValue: whValid ?? 'NOT_MEASURED',
      sonarCloudValue: scValid ?? 'NOT_MEASURED',
      difference: 'NOT_MEASURED',
      state: 'NOT_MEASURED',
    };
  }
  return {
    metricKey: 'qualityGate',
    label: 'Quality Gate',
    winhoodValue: whValid,
    sonarCloudValue: scValid,
    difference: whValid === scValid ? 'MATCH' : `DIVERGENT (${whValid} vs ${scValid})`,
    state: 'COMPARED',
  };
}

function buildRuleLookupMaps() {
  const whToCanonical = new Map<string, ExplicitRuleMappingEntry>();
  const sonarToCanonical = new Map<string, ExplicitRuleMappingEntry>();
  for (const entry of WINHOOD_TO_SONAR_RULE_MAP) {
    whToCanonical.set(entry.winhoodRuleId, entry);
    for (const sk of entry.sonarRuleKeys) {
      sonarToCanonical.set(sk, entry);
    }
  }
  return { whToCanonical, sonarToCanonical };
}

interface WhOccurrence {
  ruleId: string;
  severity: string;
  line: number;
  column: number | null;
  issueType: string;
  filePath: string;
  canonicalKey: string;
}

interface ScOccurrence {
  ruleId: string;
  severity: string;
  line: number | null;
  column: number | null;
  issueType: string;
  filePath: string;
  canonicalKey: string;
}

interface OccurrenceCandidatePair {
  whIdx: number;
  scIdx: number;
  cost: number;
  lineDelta: number | null;
  matchBasis: 'EXACT_LINE_COLUMN' | 'EXACT_LINE' | 'PROXIMITY_LINE' | 'FILE_RULE_FALLBACK';
}

function buildEmptyFindingsComparison(
  status: 'NOT_EXECUTED' | 'NOT_MEASURED',
  baselineNote: string,
): SonarParityComparisonReport['findingsComparison'] {
  return {
    status,
    matchingMode: 'OCCURRENCE_LEVEL_PROXIMITY',
    lineTolerance: 3,
    matchedCount: 0,
    winhoodOnlyCount: 0,
    sonarOnlyCount: 0,
    notComparableCount: 0,
    benchmarkIndicators: {
      precision: 'NOT_MEASURED',
      recall: 'NOT_MEASURED',
      f1Score: 'NOT_MEASURED',
      falsePositiveRate: 'NOT_MEASURED',
      falseNegativeRate: 'NOT_MEASURED',
      matchedFindingsPercent: 'NOT_MEASURED',
      equivalentRuleCoveragePercent: 'NOT_MEASURED',
      baselineNote,
    },
    matched: [],
    winhoodOnly: [],
    sonarOnly: [],
    notComparable: [],
  };
}

function inferWhIssueType(f: NormalizedFinding): string {
  if (f.issueKind === 'SECURITY_HOTSPOT') return 'SECURITY_HOTSPOT';
  const cat = (f.category || '').toUpperCase();
  if (cat === 'SAST' || cat === 'SECURITY' || cat === 'SCA' || cat === 'SECRETS') return 'VULNERABILITY';
  if (cat === 'RELIABILITY' || cat === 'BUG') return 'BUG';
  return 'CODE_SMELL';
}

function scoreCandidatePair(
  whIdx: number,
  scIdx: number,
  whItem: WhOccurrence,
  scItem: ScOccurrence,
  lineTolerance: number,
): OccurrenceCandidatePair | null {
  const typePenalty = whItem.issueType === scItem.issueType ? 0 : 0.25;
  if (scItem.line === null) {
    return { whIdx, scIdx, cost: 100 + typePenalty, lineDelta: null, matchBasis: 'FILE_RULE_FALLBACK' };
  }
  const delta = Math.abs(whItem.line - scItem.line);
  if (delta > lineTolerance) return null;
  if (delta === 0 && whItem.column !== null && scItem.column !== null && whItem.column === scItem.column) {
    return { whIdx, scIdx, cost: typePenalty, lineDelta: 0, matchBasis: 'EXACT_LINE_COLUMN' };
  }
  if (delta === 0) {
    return { whIdx, scIdx, cost: 1 + typePenalty, lineDelta: 0, matchBasis: 'EXACT_LINE' };
  }
  return { whIdx, scIdx, cost: 2 + delta + typePenalty, lineDelta: delta, matchBasis: 'PROXIMITY_LINE' };
}

function matchOccurrenceBucket(
  whItems: WhOccurrence[],
  scItems: ScOccurrence[],
  lineTolerance: number,
  matched: FindingParityComparisonItem[],
  winhoodOnly: FindingParityComparisonItem[],
  sonarOnly: FindingParityComparisonItem[],
): void {
  const candidates: OccurrenceCandidatePair[] = [];
  for (let wi = 0; wi < whItems.length; wi += 1) {
    for (let si = 0; si < scItems.length; si += 1) {
      const scored = scoreCandidatePair(wi, si, whItems[wi]!, scItems[si]!, lineTolerance);
      if (scored) candidates.push(scored);
    }
  }
  candidates.sort((a, b) => a.cost - b.cost);

  const usedWh = new Set<number>();
  const usedSc = new Set<number>();
  for (const pair of candidates) {
    if (usedWh.has(pair.whIdx) || usedSc.has(pair.scIdx)) continue;
    usedWh.add(pair.whIdx);
    usedSc.add(pair.scIdx);
    const whItem = whItems[pair.whIdx]!;
    const scItem = scItems[pair.scIdx]!;
    matched.push({
      canonicalKey: whItem.canonicalKey,
      filePath: whItem.filePath,
      winhoodRuleId: whItem.ruleId,
      sonarRuleKey: scItem.ruleId,
      winhoodSeverity: whItem.severity,
      sonarSeverity: scItem.severity,
      severityMatch: whItem.severity === scItem.severity,
      lineWinhood: whItem.line,
      lineSonar: scItem.line,
      columnWinhood: whItem.column,
      columnSonar: scItem.column,
      lineDelta: pair.lineDelta,
      issueTypeMatch: whItem.issueType === scItem.issueType,
      matchBasis: pair.matchBasis,
    });
  }

  for (let wi = 0; wi < whItems.length; wi += 1) {
    if (usedWh.has(wi)) continue;
    const whItem = whItems[wi]!;
    winhoodOnly.push({
      canonicalKey: whItem.canonicalKey,
      filePath: whItem.filePath,
      winhoodRuleId: whItem.ruleId,
      winhoodSeverity: whItem.severity,
      lineWinhood: whItem.line,
      columnWinhood: whItem.column,
      matchBasis: 'UNMATCHED',
    });
  }

  for (let si = 0; si < scItems.length; si += 1) {
    if (usedSc.has(si)) continue;
    const scItem = scItems[si]!;
    sonarOnly.push({
      canonicalKey: scItem.canonicalKey,
      filePath: scItem.filePath,
      sonarRuleKey: scItem.ruleId,
      sonarSeverity: scItem.severity,
      lineSonar: scItem.line,
      columnSonar: scItem.column,
      matchBasis: 'UNMATCHED',
    });
  }
}

function computeParityBenchmarkIndicators(
  tp: number,
  fp: number,
  fn: number,
  whCoveredCanonicalRules: Set<string>,
  scObservedCanonicalRules: Set<string>,
): SonarParityComparisonReport['findingsComparison']['benchmarkIndicators'] {
  const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 'NOT_MEASURED';
  const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 'NOT_MEASURED';
  const f1Score =
    typeof precision === 'number' && typeof recall === 'number' && precision + recall > 0
      ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4))
      : 'NOT_MEASURED';
  const falsePositiveRate = tp + fp > 0 ? Number((fp / (tp + fp)).toFixed(4)) : 'NOT_MEASURED';
  const falseNegativeRate = tp + fn > 0 ? Number((fn / (tp + fn)).toFixed(4)) : 'NOT_MEASURED';
  const totalUnion = tp + fp + fn;
  const matchedFindingsPercent =
    totalUnion > 0 ? Number(((tp / totalUnion) * 100).toFixed(2)) : 'NOT_MEASURED';

  let coveredRules = 0;
  for (const ruleKey of scObservedCanonicalRules) {
    if (whCoveredCanonicalRules.has(ruleKey)) coveredRules += 1;
  }
  const equivalentRuleCoveragePercent =
    scObservedCanonicalRules.size > 0
      ? Number(((coveredRules / scObservedCanonicalRules.size) * 100).toFixed(2))
      : 'NOT_MEASURED';

  return {
    precision,
    recall,
    f1Score,
    falsePositiveRate,
    falseNegativeRate,
    matchedFindingsPercent,
    equivalentRuleCoveragePercent,
    baselineNote:
      'Indicadores calculados sobre ocorrências individuais de regras explicitamente mapeadas usando o conjunto de issues do Sonar como referência comparativa (regras não mapeadas isoladas em NOT_COMPARABLE).',
  };
}

function compareFindingsSet(
  whFindings: NormalizedFinding[],
  sonarIssues: SonarParityExternalIssue[] | undefined,
  sonarExecuted: boolean
): SonarParityComparisonReport['findingsComparison'] {
  if (!sonarExecuted) {
    return buildEmptyFindingsComparison(
      'NOT_EXECUTED',
      'Sonar não executado; indicadores comparativos registrados como NOT_MEASURED.',
    );
  }
  if (!Array.isArray(sonarIssues)) {
    return buildEmptyFindingsComparison(
      'NOT_MEASURED',
      'Lista de issues do Sonar ausente; indicadores comparativos registrados como NOT_MEASURED.',
    );
  }

  const LINE_TOLERANCE = 3;
  const { whToCanonical, sonarToCanonical } = buildRuleLookupMaps();
  const notComparable: UnmappedNotComparableFinding[] = [];
  const whGroups = new Map<string, WhOccurrence[]>();
  const scGroups = new Map<string, ScOccurrence[]>();
  const whCoveredCanonicalRules = new Set<string>();
  const scObservedCanonicalRules = new Set<string>();

  for (const f of whFindings) {
    const filePath = normalizePathForDiff(f.filePath);
    const mapping = whToCanonical.get(f.originalRuleId);
    if (!mapping) {
      notComparable.push({
        source: 'WINHOOD',
        ruleId: f.originalRuleId,
        filePath,
        lineNumber: f.lineNumber,
        severity: normalizeSeverity(f.severity),
        reason: 'NOT_COMPARABLE: regra sem mapeamento explícito na tabela WINHOOD_TO_SONAR_RULE_MAP.',
      });
      continue;
    }
    whCoveredCanonicalRules.add(mapping.canonicalKey);
    const key = `${mapping.canonicalKey}::${filePath}`;
    const list = whGroups.get(key) ?? [];
    list.push({
      ruleId: f.originalRuleId,
      severity: normalizeSeverity(f.severity),
      line: f.lineNumber,
      column: typeof f.columnStart === 'number' ? f.columnStart : null,
      issueType: inferWhIssueType(f),
      filePath,
      canonicalKey: mapping.canonicalKey,
    });
    whGroups.set(key, list);
  }

  for (const s of sonarIssues) {
    const filePath = normalizePathForDiff(s.component);
    const mapping = sonarToCanonical.get(s.rule);
    if (!mapping) {
      notComparable.push({
        source: 'SONARCLOUD',
        ruleId: s.rule,
        filePath,
        lineNumber: s.line ?? null,
        severity: normalizeSeverity(s.severity),
        reason: 'NOT_COMPARABLE: regra SonarCloud sem mapeamento explícito na tabela WINHOOD_TO_SONAR_RULE_MAP.',
      });
      continue;
    }
    scObservedCanonicalRules.add(mapping.canonicalKey);
    const key = `${mapping.canonicalKey}::${filePath}`;
    const list = scGroups.get(key) ?? [];
    list.push({
      ruleId: s.rule,
      severity: normalizeSeverity(s.severity),
      line: s.line ?? null,
      column: typeof s.column === 'number' ? s.column : null,
      issueType: String(s.type || 'CODE_SMELL').toUpperCase(),
      filePath,
      canonicalKey: mapping.canonicalKey,
    });
    scGroups.set(key, list);
  }

  const matched: FindingParityComparisonItem[] = [];
  const winhoodOnly: FindingParityComparisonItem[] = [];
  const sonarOnly: FindingParityComparisonItem[] = [];
  const allGroupKeys = new Set<string>([...whGroups.keys(), ...scGroups.keys()]);

  for (const key of allGroupKeys) {
    const whItems = [...(whGroups.get(key) ?? [])].sort((a, b) => a.line - b.line);
    const scItems = [...(scGroups.get(key) ?? [])].sort((a, b) => (a.line ?? 0) - (b.line ?? 0));
    matchOccurrenceBucket(whItems, scItems, LINE_TOLERANCE, matched, winhoodOnly, sonarOnly);
  }

  const benchmarkIndicators = computeParityBenchmarkIndicators(
    matched.length,
    winhoodOnly.length,
    sonarOnly.length,
    whCoveredCanonicalRules,
    scObservedCanonicalRules,
  );
  const totalUnion = matched.length + winhoodOnly.length + sonarOnly.length;

  return {
    status: totalUnion > 0 ? 'COMPARED' : notComparable.length > 0 ? 'NOT_COMPARABLE' : 'COMPARED',
    matchingMode: 'OCCURRENCE_LEVEL_PROXIMITY',
    lineTolerance: LINE_TOLERANCE,
    matchedCount: matched.length,
    winhoodOnlyCount: winhoodOnly.length,
    sonarOnlyCount: sonarOnly.length,
    notComparableCount: notComparable.length,
    benchmarkIndicators,
    matched,
    winhoodOnly,
    sonarOnly,
    notComparable,
  };
}

function buildNumericParityRows(
  winhood: WinHoodParitySnapshot,
  scMeasures: SonarMeasuresRecord['metrics'] | undefined,
  sonarExecuted: boolean
): MetricParityRow[] {
  const m = scMeasures;
  const specs: Array<{
    key: MetricParityRow['metricKey'];
    label: string;
    wh: number | null;
    sc: number | null;
    unit?: string;
  }> = [
    { key: 'bugs', label: 'Bugs', wh: winhood.bugs, sc: m?.bugs ?? null },
    { key: 'vulnerabilities', label: 'Vulnerabilities', wh: winhood.vulnerabilities, sc: m?.vulnerabilities ?? null },
    { key: 'securityHotspots', label: 'Security Hotspots', wh: winhood.securityHotspots, sc: m?.securityHotspots ?? null },
    { key: 'codeSmells', label: 'Code Smells', wh: winhood.codeSmells, sc: m?.codeSmells ?? null },
    { key: 'coverage', label: 'Coverage (%)', wh: winhood.coveragePercent, sc: m?.coveragePercent ?? null, unit: '%' },
    {
      key: 'duplicatedLinesDensity',
      label: 'Duplicated Lines Density (%)',
      wh: winhood.duplicatedLinesDensityPercent,
      sc: m?.duplicatedLinesDensityPercent ?? null,
      unit: '%',
    },
    { key: 'cyclomaticComplexity', label: 'Cyclomatic Complexity', wh: winhood.cyclomaticComplexity, sc: m?.cyclomaticComplexity ?? null },
    { key: 'cognitiveComplexity', label: 'Cognitive Complexity', wh: winhood.cognitiveComplexity, sc: m?.cognitiveComplexity ?? null },
  ];
  return specs.map((s) => compareNumericMetric(s.key, s.label, s.wh, s.sc, sonarExecuted, s.unit ?? ''));
}

function buildRatingAndGateRows(
  winhood: WinHoodParitySnapshot,
  sonarCloud: SonarCloudParityInput,
  sonarExecuted: boolean
): MetricParityRow[] {
  const m = sonarCloud.measuresRecord?.metrics;
  return [
    compareRatingMetric('maintainabilityRating', 'Maintainability Rating', winhood.maintainabilityRating, m?.maintainabilityRating, sonarExecuted),
    compareRatingMetric('reliabilityRating', 'Reliability Rating', winhood.reliabilityRating, m?.reliabilityRating, sonarExecuted),
    compareRatingMetric('securityRating', 'Security Rating', winhood.securityRating, m?.securityRating, sonarExecuted),
    compareQualityGate(winhood.qualityGateStatus, sonarCloud.qualityGateStatus ?? null, sonarExecuted),
  ];
}

function buildParityDisclaimer(
  sonarExecuted: boolean,
  equivalenceClaimBlocked: boolean,
  comparedMetricsCount: number,
  reasonWhenNotExecuted?: string
): string {
  if (!sonarExecuted) {
    return (
      reasonWhenNotExecuted ||
      'SonarCloud NÃO executado neste ambiente (integração opcional sem credenciais autorizadas). Nenhuma equivalência é declarada.'
    );
  }
  if (equivalenceClaimBlocked) {
    return `Comparação parcial (${comparedMetricsCount}/12 métricas medidas em ambas as ferramentas). Métricas ausentes permanecem NOT_MEASURED e regras sem mapeamento explícito permanecem NOT_COMPARABLE.`;
  }
  return 'Comparação objetiva executada sobre as 12 métricas oficiais com tabela explícita de equivalência de regras. Diferenças refletem divergências reais entre motores independentes.';
}

export class SonarParityComparator {
  public static compare(params: {
    winhood: WinHoodParitySnapshot;
    sonarCloud: SonarCloudParityInput;
    deterministicTimestamp?: string;
  }): SonarParityComparisonReport {
    const generatedAt = params.deterministicTimestamp ?? new Date().toISOString();
    const sonarExecuted = params.sonarCloud.executionState === 'EXECUTED';
    const scMeasures = params.sonarCloud.measuresRecord?.metrics;

    const metrics: MetricParityRow[] = [
      ...buildNumericParityRows(params.winhood, scMeasures, sonarExecuted),
      ...buildRatingAndGateRows(params.winhood, params.sonarCloud, sonarExecuted),
    ];

    const findingsComparison = compareFindingsSet(
      params.winhood.findings,
      params.sonarCloud.issues,
      sonarExecuted
    );

    const comparedMetricsCount = metrics.filter((m) => m.state === 'COMPARED').length;
    const equivalenceClaimBlocked = !sonarExecuted || comparedMetricsCount < 12;
    const disclaimer = buildParityDisclaimer(
      sonarExecuted,
      equivalenceClaimBlocked,
      comparedMetricsCount,
      params.sonarCloud.reasonWhenNotExecuted
    );

    const whDuration = params.winhood.executionDurationMs ?? null;
    const scDuration = params.sonarCloud.executionDurationMs ?? null;
    const speedupRatio =
      whDuration !== null && scDuration !== null && whDuration > 0
        ? Number((scDuration / whDuration).toFixed(2))
        : ('NOT_MEASURED' as const);

    const body = {
      schemaVersion: '1.0.0' as const,
      generatedAt,
      projectName: params.winhood.projectName,
      commitSha: params.winhood.commitSha ?? params.sonarCloud.commitSha ?? null,
      sonarProjectKey: params.sonarCloud.projectKey ?? null,
      sonarExecutionState: params.sonarCloud.executionState,
      executionDurationComparison: {
        winhoodMs: whDuration,
        sonarMs: scDuration,
        speedupRatio,
      },
      metrics,
      findingsComparison,
      ruleMappingCatalogSize: WINHOOD_TO_SONAR_RULE_MAP.length,
      equivalenceClaimBlocked,
      disclaimer,
    };

    const reportSha256 = crypto
      .createHash('sha256')
      .update(JSON.stringify(body), 'utf8')
      .digest('hex');

    return {
      ...body,
      reportSha256,
    };
  }

  public static renderMarkdown(report: SonarParityComparisonReport): string {
    const rows = report.metrics
      .map(
        (m) =>
          `| ${m.label} | ${m.winhoodValue ?? 'NOT_MEASURED'} | ${m.sonarCloudValue ?? 'NOT_MEASURED'} | ${m.difference} | ${m.state} |`
      )
      .join('\n');

    return [
      `# Comparação Objetiva — WinHood vs SonarCloud (${report.projectName})`,
      '',
      `- **Gerado em:** ${report.generatedAt}`,
      `- **SonarCloud Estado:** \`${report.sonarExecutionState}\``,
      `- **Projeto Sonar:** \`${report.sonarProjectKey ?? 'N/A'}\``,
      `- **Regras mapeadas explicitamente:** ${report.ruleMappingCatalogSize}`,
      `- **SHA-256:** \`${report.reportSha256}\``,
      '',
      `> ${report.disclaimer}`,
      '',
      '| Métrica | WinHood | SonarCloud | Diferença | Estado |',
      '| --- | --- | --- | --- | --- |',
      rows,
      '',
      '## Comparação de Achados por Arquivo / Regra Mapeada',
      '',
      `- **Estado:** \`${report.findingsComparison.status}\``,
      `- **Coincidentes (ambas ferramentas):** ${report.findingsComparison.matchedCount}`,
      `- **Exclusivos WinHood (mapeados):** ${report.findingsComparison.winhoodOnlyCount}`,
      `- **Exclusivos SonarCloud (mapeados):** ${report.findingsComparison.sonarOnlyCount}`,
      `- **Não comparáveis (\`NOT_COMPARABLE\` — sem mapeamento explícito):** ${report.findingsComparison.notComparableCount}`,
    ].join('\n');
  }
}
