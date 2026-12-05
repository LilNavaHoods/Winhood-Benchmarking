import type {
  FindingValidationLifecycleState,
  NormalizedFinding,
  SeverityLevel,
  VulnerabilityValidationState,
} from '../types/benchmark';

export type CoreSeverityFilter = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type RemediationStatusBucket =
  | 'ALL'
  | 'OPEN_PENDING'
  | 'IN_REMEDIATION'
  | 'REMEDIATED'
  | 'RISK_ACCEPTED'
  | 'DISMISSED_FP'
  | 'CONFIRMED'
  | 'PROBABLE'
  | 'FIXED_PENDING_RETEST'
  | 'VERIFIED_RESOLVED'
  | 'ACCEPTED_RISK'
  | 'FALSE_POSITIVE'
  | 'NOT_REPRODUCIBLE'
  | 'INCONCLUSIVE'
  | 'NOT_TESTED';

export interface SecuritySuiteFilterState {
  /** Selected severities (empty array = Todas as gravidades: Critical, High, Medium, Low) */
  severities: CoreSeverityFilter[];
  /** Selected remediation status bucket or specific lifecycle state */
  remediationStatus: RemediationStatusBucket;
  /** Selected validation state (6-state matrix filter) */
  validationState: 'ALL' | VulnerabilityValidationState;
  /** Selected software ID ('ALL' or specific softwareId) */
  softwareId: string;
  /** Selected finding category ('ALL' or SAST, SCA, SECRETS, etc.) */
  category: string;
  /** Free-text search across title, ruleId, filePath, CWE, CVE, SHA-256 */
  searchQuery: string;
}

export const DEFAULT_SECURITY_SUITE_FILTERS: SecuritySuiteFilterState = {
  severities: [],
  remediationStatus: 'ALL',
  validationState: 'ALL',
  softwareId: 'ALL',
  category: 'ALL',
  searchQuery: '',
};

export interface ResolvedFindingRemediationInfo {
  validationState6: VulnerabilityValidationState;
  lifecycleState: FindingValidationLifecycleState;
  remediationBucket:
    | 'OPEN_PENDING'
    | 'IN_REMEDIATION'
    | 'REMEDIATED'
    | 'RISK_ACCEPTED'
    | 'DISMISSED_FP';
  remediationLabel: string;
  isExempt: boolean;
}

/**
 * Normalizes a benchmark SeverityLevel into one of the 4 canonical severity buckets
 * (Critical, High, Medium, Low) for consistent filtering and aggregation.
 */
export function normalizeFindingSeverityBucket(severity: SeverityLevel): CoreSeverityFilter {
  switch (severity) {
    case 'BLOCKER':
    case 'CRITICAL':
      return 'CRITICAL';
    case 'HIGH':
      return 'HIGH';
    case 'MEDIUM':
      return 'MEDIUM';
    case 'LOW':
    case 'INFO':
    default:
      return 'LOW';
  }
}

const VALIDATION_TO_LIFECYCLE_MAP: Record<VulnerabilityValidationState, FindingValidationLifecycleState> = {
  CONFIRMADA: 'CONFIRMED',
  PROVAVEL: 'PROBABLE',
  FALSO_POSITIVO: 'FALSE_POSITIVE',
  NAO_REPRODUZIVEL: 'NOT_REPRODUCIBLE',
  INCONCLUSIVA: 'INCONCLUSIVE',
  NAO_TESTADA: 'NOT_TESTED',
};

const VALIDATION_STATUS_TO_LIFECYCLE_MAP: Record<string, FindingValidationLifecycleState> = {
  ACCEPTED: 'ACCEPTED_RISK',
  ACCEPTED_RISK: 'ACCEPTED_RISK',
  FALSE_POSITIVE_REVIEWED: 'FALSE_POSITIVE',
  FALSE_POSITIVE: 'FALSE_POSITIVE',
  FIXED_PENDING_RETEST: 'FIXED_PENDING_RETEST',
  VERIFIED_RESOLVED: 'VERIFIED_RESOLVED',
  NOT_REPRODUCIBLE: 'NOT_REPRODUCIBLE',
  INCONCLUSIVE: 'INCONCLUSIVE',
  NOT_TESTED: 'NOT_TESTED',
  UNVERIFIED: 'NOT_TESTED',
  PROBABLE: 'PROBABLE',
  CONFIRMED: 'CONFIRMED',
  VALIDATED: 'CONFIRMED',
};

const LIFECYCLE_TO_VALIDATION6_MAP: Record<FindingValidationLifecycleState, VulnerabilityValidationState> = {
  OPEN: 'PROVAVEL',
  CORRELATED_DEDUPLICATED: 'FALSO_POSITIVO',
  UNVERIFIED: 'NAO_TESTADA',
  WONT_FIX: 'CONFIRMADA',
  CONFIRMED: 'CONFIRMADA',
  FIXED_PENDING_RETEST: 'CONFIRMADA',
  VERIFIED_RESOLVED: 'CONFIRMADA',
  ACCEPTED_RISK: 'CONFIRMADA',
  VALIDATED: 'CONFIRMADA',
  ACCEPTED: 'CONFIRMADA',
  PROBABLE: 'PROVAVEL',
  FALSE_POSITIVE: 'FALSO_POSITIVO',
  FALSE_POSITIVE_REVIEWED: 'FALSO_POSITIVO',
  NOT_REPRODUCIBLE: 'NAO_REPRODUZIVEL',
  INCONCLUSIVE: 'INCONCLUSIVA',
  NOT_TESTED: 'NAO_TESTADA',
};

const LIFECYCLE_TO_BUCKET_MAP: Record<
  FindingValidationLifecycleState,
  ResolvedFindingRemediationInfo['remediationBucket']
> = {
  OPEN: 'OPEN_PENDING',
  CORRELATED_DEDUPLICATED: 'DISMISSED_FP',
  UNVERIFIED: 'OPEN_PENDING',
  WONT_FIX: 'RISK_ACCEPTED',
  FIXED_PENDING_RETEST: 'IN_REMEDIATION',
  VERIFIED_RESOLVED: 'REMEDIATED',
  ACCEPTED_RISK: 'RISK_ACCEPTED',
  ACCEPTED: 'RISK_ACCEPTED',
  FALSE_POSITIVE: 'DISMISSED_FP',
  FALSE_POSITIVE_REVIEWED: 'DISMISSED_FP',
  NOT_REPRODUCIBLE: 'DISMISSED_FP',
  INCONCLUSIVE: 'DISMISSED_FP',
  CONFIRMED: 'OPEN_PENDING',
  VALIDATED: 'OPEN_PENDING',
  PROBABLE: 'OPEN_PENDING',
  NOT_TESTED: 'OPEN_PENDING',
};

const LIFECYCLE_TO_LABEL_MAP: Record<FindingValidationLifecycleState, string> = {
  OPEN: 'Aberto / Pendente de Remediação',
  CORRELATED_DEDUPLICATED: 'Correlacionado / Deduplicado',
  UNVERIFIED: 'Pendente de Triagem (Não Verificado)',
  WONT_FIX: 'Não Será Corrigido (Won\'t Fix)',
  FIXED_PENDING_RETEST: 'Em Remediação (Aguardando Reteste)',
  VERIFIED_RESOLVED: 'Remediado & Verificado (Resolvido)',
  ACCEPTED_RISK: 'Risco Aceito (Exceção Governança)',
  ACCEPTED: 'Risco Aceito (Exceção Governança)',
  FALSE_POSITIVE: 'Descartado (Falso Positivo)',
  FALSE_POSITIVE_REVIEWED: 'Descartado (Falso Positivo)',
  NOT_REPRODUCIBLE: 'Não Reproduzível',
  INCONCLUSIVE: 'Inconclusivo',
  NOT_TESTED: 'Pendente de Triagem (Não Testado)',
  PROBABLE: 'Aberto / Pendente (Provável)',
  CONFIRMED: 'Aberto / Pendente de Remediação',
  VALIDATED: 'Aberto / Pendente de Remediação',
};

const EXEMPT_LIFECYCLE_STATES = new Set<FindingValidationLifecycleState>([
  'VERIFIED_RESOLVED',
  'ACCEPTED_RISK',
  'ACCEPTED',
  'FALSE_POSITIVE',
  'FALSE_POSITIVE_REVIEWED',
  'NOT_REPRODUCIBLE',
  'INCONCLUSIVE',
]);

function normalizeEffectiveLifecycle(
  finding: Pick<NormalizedFinding, 'validationStatus' | 'lifecycleState'>,
  validationOverride?: VulnerabilityValidationState,
  lifecycleOverride?: FindingValidationLifecycleState
): FindingValidationLifecycleState {
  if (lifecycleOverride) return lifecycleOverride;
  if (validationOverride) return VALIDATION_TO_LIFECYCLE_MAP[validationOverride];
  if (finding.lifecycleState) {
    if (finding.lifecycleState === 'VALIDATED') return 'CONFIRMED';
    if (finding.lifecycleState === 'ACCEPTED') return 'ACCEPTED_RISK';
    if (finding.lifecycleState === 'FALSE_POSITIVE_REVIEWED') return 'FALSE_POSITIVE';
    return finding.lifecycleState;
  }
  return VALIDATION_STATUS_TO_LIFECYCLE_MAP[finding.validationStatus || ''] || 'CONFIRMED';
}

/**
 * Resolves the 6-state validation state, 9-state lifecycle state, and high-level
 * remediation bucket for a NormalizedFinding.
 */
export function resolveFindingRemediationInfo(
  finding: Pick<NormalizedFinding, 'validationStatus' | 'lifecycleState'>,
  validationOverride?: VulnerabilityValidationState,
  lifecycleOverride?: FindingValidationLifecycleState
): ResolvedFindingRemediationInfo {
  const effectiveLifecycle = normalizeEffectiveLifecycle(finding, validationOverride, lifecycleOverride);
  const validationState6 =
    validationOverride || LIFECYCLE_TO_VALIDATION6_MAP[effectiveLifecycle] || 'NAO_TESTADA';
  const remediationBucket = LIFECYCLE_TO_BUCKET_MAP[effectiveLifecycle] || 'OPEN_PENDING';
  const remediationLabel =
    LIFECYCLE_TO_LABEL_MAP[effectiveLifecycle] || 'Aberto / Pendente de Remediação';
  const isExempt = EXEMPT_LIFECYCLE_STATES.has(effectiveLifecycle);

  return {
    validationState6,
    lifecycleState: effectiveLifecycle,
    remediationBucket,
    remediationLabel,
    isExempt,
  };
}

export function matchesRemediationStatusFilter(
  info: ResolvedFindingRemediationInfo,
  filter: RemediationStatusBucket
): boolean {
  if (filter === 'ALL') return true;
  if (
    filter === 'OPEN_PENDING' ||
    filter === 'IN_REMEDIATION' ||
    filter === 'REMEDIATED' ||
    filter === 'RISK_ACCEPTED' ||
    filter === 'DISMISSED_FP'
  ) {
    return info.remediationBucket === filter;
  }
  return info.lifecycleState === filter;
}

function findingMatchesSearchQuery(f: NormalizedFinding, query: string): boolean {
  const fields = [
    f.title,
    f.filePath,
    f.originalRuleId,
    f.toolName,
    f.softwareName,
    f.evidenceSha256,
    f.cwe || '',
    f.cve || '',
    f.remediation || '',
  ];
  return fields.some((val) => val.toLowerCase().includes(query));
}

export function filterSecuritySuiteFindings(
  findings: NormalizedFinding[],
  filters: SecuritySuiteFilterState,
  overrides?: {
    validationMap?: Record<string, VulnerabilityValidationState>;
    lifecycleMap?: Record<string, FindingValidationLifecycleState>;
  }
): NormalizedFinding[] {
  const activeSeverities = filters.severities;
  const query = filters.searchQuery.trim().toLowerCase();

  return findings.filter((f) => {
    if (filters.softwareId !== 'ALL' && f.softwareId !== filters.softwareId) return false;
    if (filters.category !== 'ALL' && f.category !== filters.category) return false;
    if (activeSeverities.length > 0 && !activeSeverities.includes(normalizeFindingSeverityBucket(f.severity))) {
      return false;
    }

    const remInfo = resolveFindingRemediationInfo(
      f,
      overrides?.validationMap?.[f.id],
      overrides?.lifecycleMap?.[f.id]
    );

    if (!matchesRemediationStatusFilter(remInfo, filters.remediationStatus)) return false;
    if (filters.validationState !== 'ALL' && remInfo.validationState6 !== filters.validationState) {
      return false;
    }
    if (query.length > 0 && !findingMatchesSearchQuery(f, query)) return false;
    return true;
  });
}

export interface SecurityFindingsFilterMetrics {
  totalFindings: number;
  filteredCount: number;
  bySeverity: Record<CoreSeverityFilter, number>;
  byRemediationBucket: {
    OPEN_PENDING: number;
    IN_REMEDIATION: number;
    REMEDIATED: number;
    RISK_ACCEPTED: number;
    DISMISSED_FP: number;
  };
  filteredEffortMinutes: number;
  hasActiveFilters: boolean;
}

export function computeSecurityFindingsFilterMetrics(
  allFindings: NormalizedFinding[],
  filteredFindings: NormalizedFinding[],
  filters: SecuritySuiteFilterState,
  overrides?: {
    validationMap?: Record<string, VulnerabilityValidationState>;
    lifecycleMap?: Record<string, FindingValidationLifecycleState>;
  }
): SecurityFindingsFilterMetrics {
  const bySeverity: Record<CoreSeverityFilter, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };

  const byRemediationBucket = {
    OPEN_PENDING: 0,
    IN_REMEDIATION: 0,
    REMEDIATED: 0,
    RISK_ACCEPTED: 0,
    DISMISSED_FP: 0,
  };

  for (const f of allFindings) {
    const sevBucket = normalizeFindingSeverityBucket(f.severity);
    bySeverity[sevBucket] += 1;

    const remInfo = resolveFindingRemediationInfo(
      f,
      overrides?.validationMap?.[f.id],
      overrides?.lifecycleMap?.[f.id]
    );
    byRemediationBucket[remInfo.remediationBucket] += 1;
  }

  const filteredEffortMinutes = filteredFindings.reduce(
    (sum, f) => sum + (f.remediationEffortMinutes || 15),
    0
  );

  const hasActiveFilters =
    filters.severities.length > 0 ||
    filters.remediationStatus !== 'ALL' ||
    filters.validationState !== 'ALL' ||
    filters.softwareId !== 'ALL' ||
    filters.category !== 'ALL' ||
    filters.searchQuery.trim().length > 0;

  return {
    totalFindings: allFindings.length,
    filteredCount: filteredFindings.length,
    bySeverity,
    byRemediationBucket,
    filteredEffortMinutes,
    hasActiveFilters,
  };
}
