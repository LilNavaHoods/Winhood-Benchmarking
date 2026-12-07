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

export const WINHOOD_TO_SONAR_RULE_MAP: readonly ExplicitRuleMappingEntry[] = [
  {
    winhoodRuleId: 'ts:S3649',
    sonarRuleKeys: ['typescript:S3649', sonarRuleKey('javascript', 'S3649'), 'ts:S3649'],
    canonicalKey: 'SONAR:S3649',
    cwe: 'CWE-89',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Direct SQL Injection query concatenation rule parity (S3649).',
  },
  {
    winhoodRuleId: 'taint:S3649',
    sonarRuleKeys: ['typescript:S3649', sonarRuleKey('javascript', 'S3649'), 'python:S3649', 'java:S3649', 'roslyn:S3649'],
    canonicalKey: 'SONAR:S3649',
    cwe: 'CWE-89',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Interprocedural SQL Injection taint rule parity (S3649).',
  },
  {
    winhoodRuleId: 'ts:S2076',
    sonarRuleKeys: ['typescript:S2076', sonarRuleKey('javascript', 'S2076')],
    canonicalKey: 'SONAR:S2076',
    cwe: 'CWE-78',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'OS Command Injection rule parity (S2076).',
  },
  {
    winhoodRuleId: 'taint:S2076',
    sonarRuleKeys: ['typescript:S2076', sonarRuleKey('javascript', 'S2076'), 'python:S2076', 'java:S2076'],
    canonicalKey: 'SONAR:S2076',
    cwe: 'CWE-78',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Interprocedural OS Command Injection taint rule parity (S2076).',
  },
  {
    winhoodRuleId: 'taint:S1523',
    sonarRuleKeys: ['typescript:S1523', sonarRuleKey('javascript', 'S1523'), 'python:S1523'],
    canonicalKey: 'SONAR:S1523',
    cwe: 'CWE-95',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Dynamic code evaluation (eval/Function) rule parity (S1523).',
  },
  {
    winhoodRuleId: 'taint:S2083',
    sonarRuleKeys: ['typescript:S2083', sonarRuleKey('javascript', 'S2083'), 'python:S2083', 'java:S2083'],
    canonicalKey: 'SONAR:S2083',
    cwe: 'CWE-22',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'I/O function path traversal rule parity (S2083).',
  },
  {
    winhoodRuleId: 'taint:S5131',
    sonarRuleKeys: ['typescript:S5131', sonarRuleKey('javascript', 'S5131'), 'python:S5131', 'java:S5131'],
    canonicalKey: 'SONAR:S5131',
    cwe: 'CWE-79',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Cross-Site Scripting (XSS) sink parity (S5131).',
  },
  {
    winhoodRuleId: 'taint:S5144',
    sonarRuleKeys: ['typescript:S5144', sonarRuleKey('javascript', 'S5144'), 'python:S5144', 'java:S5144'],
    canonicalKey: 'SONAR:S5144',
    cwe: 'CWE-918',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Server-Side Request Forgery (SSRF) parity (S5144).',
  },
  {
    winhoodRuleId: 'taint:S5135',
    sonarRuleKeys: ['python:S5135', 'java:S5135', 'typescript:S5135'],
    canonicalKey: 'SONAR:S5135',
    cwe: 'CWE-502',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Insecure deserialization parity (S5135).',
  },
  {
    winhoodRuleId: 'ts:S6418',
    sonarRuleKeys: ['secrets:S6418', 'typescript:S6418', sonarRuleKey('javascript', 'S6418')],
    canonicalKey: 'SONAR:S6418',
    cwe: 'CWE-798',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Hardcoded secret / credential detection parity (S6418).',
  },
  {
    winhoodRuleId: 'ts:S4790',
    sonarRuleKeys: ['typescript:S4790', sonarRuleKey('javascript', 'S4790'), 'python:S4790', 'java:S4790'],
    canonicalKey: 'SONAR:S4790',
    cwe: 'CWE-328',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Weak hashing algorithm MD5/SHA-1 parity (S4790).',
  },
  {
    winhoodRuleId: 'ts:S2245',
    sonarRuleKeys: ['typescript:S2245', sonarRuleKey('javascript', 'S2245')],
    canonicalKey: 'SONAR:S2245',
    cwe: 'CWE-338',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Insecure PRNG Math.random() parity (S2245).',
  },
  {
    winhoodRuleId: 'ts:S2486',
    sonarRuleKeys: ['typescript:S2486', sonarRuleKey('javascript', 'S2486')],
    canonicalKey: 'SONAR:S2486',
    cwe: 'CWE-390',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Empty catch block parity (S2486).',
  },
  {
    winhoodRuleId: 'ts:S1763',
    sonarRuleKeys: ['typescript:S1763', sonarRuleKey('javascript', 'S1763')],
    canonicalKey: 'SONAR:S1763',
    cwe: 'CWE-561',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Unreachable code parity (S1763).',
  },
  {
    winhoodRuleId: 'ts:S1128',
    sonarRuleKeys: ['typescript:S1128', sonarRuleKey('javascript', 'S1128')],
    canonicalKey: 'SONAR:S1128',
    cwe: 'CWE-561',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Unused imports parity (S1128).',
  },
  {
    winhoodRuleId: 'ts:S4204',
    sonarRuleKeys: ['typescript:S4204'],
    canonicalKey: 'SONAR:S4204',
    cwe: 'CWE-710',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Explicit any type usage parity (S4204).',
  },
  {
    winhoodRuleId: 'typescript:S9383',
    sonarRuleKeys: ['typescript:S9383', 'typescript:S6544'],
    canonicalKey: 'SONAR:S9383',
    cwe: 'CWE-252',
    mappingConfidence: 'SEMANTIC_EQUIVALENT',
    rationale: 'Floating promise without await/.catch() handling.',
  },
  {
    winhoodRuleId: 'typescript:S2871',
    sonarRuleKeys: ['typescript:S2871', sonarRuleKey('javascript', 'S2871')],
    canonicalKey: 'SONAR:S2871',
    cwe: 'CWE-682',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Array.prototype.sort without comparator function (S2871).',
  },
  {
    winhoodRuleId: 'typescript:S3923',
    sonarRuleKeys: ['typescript:S3923', sonarRuleKey('javascript', 'S3923')],
    canonicalKey: 'SONAR:S3923',
    cwe: 'CWE-570',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Identical branches in conditional/ternary expression (S3923).',
  },
  {
    winhoodRuleId: 'typescript:S8786',
    sonarRuleKeys: ['typescript:S8786', 'typescript:S5852', sonarRuleKey('javascript', 'S5852')],
    canonicalKey: 'SONAR:S5852',
    cwe: 'CWE-1333',
    mappingConfidence: 'SEMANTIC_EQUIVALENT',
    rationale: 'Super-linear / catastrophic backtracking regex (ReDoS).',
  },
  {
    winhoodRuleId: 'typescript:S6853',
    sonarRuleKeys: ['typescript:S6853'],
    canonicalKey: 'SONAR:S6853',
    cwe: 'CWE-710',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'JSX label without associated form control (S6853).',
  },
  {
    winhoodRuleId: 'typescript:S6848',
    sonarRuleKeys: ['typescript:S6848'],
    canonicalKey: 'SONAR:S6848',
    cwe: 'CWE-710',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Non-interactive JSX element with click handler (S6848).',
  },
  {
    winhoodRuleId: 'typescript:S2310',
    sonarRuleKeys: ['typescript:S2310', sonarRuleKey('javascript', 'S2310')],
    canonicalKey: 'SONAR:S2310',
    cwe: 'CWE-835',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Loop counter modified inside for-loop body (S2310).',
  },
  {
    winhoodRuleId: 'typescript:S2583',
    sonarRuleKeys: ['typescript:S2583', sonarRuleKey('javascript', 'S2583')],
    canonicalKey: 'SONAR:S2583',
    cwe: 'CWE-571',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Invariant boolean condition always true or false (S2583).',
  },
  {
    winhoodRuleId: 'githubactions:S8233',
    sonarRuleKeys: ['githubactions:S8233'],
    canonicalKey: 'SONAR:GHA_S8233',
    cwe: 'CWE-250',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Workflow-level write permissions in GitHub Actions (S8233).',
  },
  {
    winhoodRuleId: 'githubactions:S8543',
    sonarRuleKeys: ['githubactions:S8543'],
    canonicalKey: 'SONAR:GHA_S8543',
    cwe: 'CWE-829',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Unpinned npx package invocation in CI pipeline (S8543).',
  },
  {
    winhoodRuleId: 'common:DuplicatedBlocks',
    sonarRuleKeys: ['common-ts:DuplicatedBlocks', 'common-js:DuplicatedBlocks', 'common:DuplicatedBlocks'],
    canonicalKey: 'SONAR:DUPLICATED_BLOCKS',
    cwe: 'CWE-1041',
    mappingConfidence: 'EXACT_EQUIVALENT',
    rationale: 'Duplicated code block detection parity.',
  },
];

export interface WinHoodParitySnapshot {
  projectName: string;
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
  message: string;
}

export interface SonarCloudParityInput {
  executionState: 'EXECUTED' | 'NOT_EXECUTED';
  projectKey?: string;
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
}

export interface UnmappedNotComparableFinding {
  source: 'WINHOOD' | 'SONARCLOUD';
  ruleId: string;
  filePath: string;
  lineNumber: number | null;
  severity: string;
  reason: string;
}

export interface SonarParityComparisonReport {
  schemaVersion: '1.0.0';
  generatedAt: string;
  projectName: string;
  sonarProjectKey: string | null;
  sonarExecutionState: 'EXECUTED' | 'NOT_EXECUTED';
  metrics: MetricParityRow[];
  findingsComparison: {
    status: ParityComparisonState;
    matchedCount: number;
    winhoodOnlyCount: number;
    sonarOnlyCount: number;
    notComparableCount: number;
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

function compareFindingsSet(
  whFindings: NormalizedFinding[],
  sonarIssues: SonarParityExternalIssue[] | undefined,
  sonarExecuted: boolean
): SonarParityComparisonReport['findingsComparison'] {
  if (!sonarExecuted) {
    return {
      status: 'NOT_EXECUTED',
      matchedCount: 0,
      winhoodOnlyCount: 0,
      sonarOnlyCount: 0,
      notComparableCount: 0,
      matched: [],
      winhoodOnly: [],
      sonarOnly: [],
      notComparable: [],
    };
  }
  if (!Array.isArray(sonarIssues)) {
    return {
      status: 'NOT_MEASURED',
      matchedCount: 0,
      winhoodOnlyCount: 0,
      sonarOnlyCount: 0,
      notComparableCount: 0,
      matched: [],
      winhoodOnly: [],
      sonarOnly: [],
      notComparable: [],
    };
  }

  const { whToCanonical, sonarToCanonical } = buildRuleLookupMaps();
  const notComparable: UnmappedNotComparableFinding[] = [];
  const whBucket = new Map<string, { ruleId: string; severity: string; line: number; filePath: string; canonicalKey: string }>();
  const scBucket = new Map<string, { ruleId: string; severity: string; line: number | null; filePath: string; canonicalKey: string }>();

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
    const key = `${mapping.canonicalKey}::${filePath}`;
    if (!whBucket.has(key)) {
      whBucket.set(key, {
        ruleId: f.originalRuleId,
        severity: normalizeSeverity(f.severity),
        line: f.lineNumber,
        filePath,
        canonicalKey: mapping.canonicalKey,
      });
    }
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
    const key = `${mapping.canonicalKey}::${filePath}`;
    if (!scBucket.has(key)) {
      scBucket.set(key, {
        ruleId: s.rule,
        severity: normalizeSeverity(s.severity),
        line: s.line ?? null,
        filePath,
        canonicalKey: mapping.canonicalKey,
      });
    }
  }

  const matched: FindingParityComparisonItem[] = [];
  const winhoodOnly: FindingParityComparisonItem[] = [];
  const sonarOnly: FindingParityComparisonItem[] = [];

  for (const [key, whItem] of whBucket.entries()) {
    const scItem = scBucket.get(key);
    if (scItem) {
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
      });
    } else {
      winhoodOnly.push({
        canonicalKey: whItem.canonicalKey,
        filePath: whItem.filePath,
        winhoodRuleId: whItem.ruleId,
        winhoodSeverity: whItem.severity,
        lineWinhood: whItem.line,
      });
    }
  }

  for (const [key, scItem] of scBucket.entries()) {
    if (!whBucket.has(key)) {
      sonarOnly.push({
        canonicalKey: scItem.canonicalKey,
        filePath: scItem.filePath,
        sonarRuleKey: scItem.ruleId,
        sonarSeverity: scItem.severity,
        lineSonar: scItem.line,
      });
    }
  }

  const hasComparable = matched.length + winhoodOnly.length + sonarOnly.length > 0;
  return {
    status: hasComparable ? 'COMPARED' : notComparable.length > 0 ? 'NOT_COMPARABLE' : 'COMPARED',
    matchedCount: matched.length,
    winhoodOnlyCount: winhoodOnly.length,
    sonarOnlyCount: sonarOnly.length,
    notComparableCount: notComparable.length,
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

    const body = {
      schemaVersion: '1.0.0' as const,
      generatedAt,
      projectName: params.winhood.projectName,
      sonarProjectKey: params.sonarCloud.projectKey ?? null,
      sonarExecutionState: params.sonarCloud.executionState,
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
