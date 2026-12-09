import type { ForensicDissectionReport } from './forensic';
export type { ForensicDissectionReport };

export type AppEnvironment = 'PRODUCTION' | 'DEMO' | 'TEST' | 'DEVELOPMENT';

export type SourceIngestionState =
  | 'METADATA_ONLY'
  | 'SOURCE_IMPORTED'
  | 'SOURCE_PARTIAL'
  | 'SOURCE_VALIDATED'
  | 'SOURCE_FAILED'
  | 'DEMO_FIXTURE'
  | 'TEST_FIXTURE'
  | 'PUBLIC_DOCUMENTATION_ONLY';

export type SourceAvailabilityKind =
  | 'FULL_SOURCE'
  | 'PARTIAL_SOURCE'
  | 'PUBLIC_DOCUMENTATION_ONLY'
  | 'CLOSED_SOURCE'
  | 'RUNTIME_ACCESS'
  | 'MANUAL_ASSESSMENT';

export type DataOrigin =
  | 'USER_SOURCE'
  | 'GITHUB_SOURCE'
  | 'GITLAB_SOURCE'
  | 'EXTERNAL_TOOL'
  | 'OFFICIAL_MARKET_SOURCE'
  | 'DEMO_FIXTURE'
  | 'TEST_FIXTURE'
  | 'INTERNAL_MEASUREMENT'
  | 'STATIC_ANALYSIS'
  | 'METADATA_ONLY'
  | 'PUBLIC_DOCUMENTATION_ONLY';

export type ExecutionMode =
  | 'REAL_STATIC_ANALYSIS'
  | 'REAL_RUNTIME_TEST'
  | 'REAL_EXTERNAL_TOOL'
  | 'REAL_MARKET_RESEARCH'
  | 'CONTRACT_SIMULATION'
  | 'DEMONSTRATION'
  | 'MANUAL_ASSESSMENT';

export type AssessmentMode = 'INDIVIDUAL' | 'AB_COMPARE' | 'MARKET_COMPETITOR';

export type CategoryAssessmentStatus =
  | 'ASSESSED'
  | 'PARTIAL'
  | 'NOT_ASSESSED'
  | 'NOT_APPLICABLE'
  | 'NOT_COMPARABLE'
  | 'INCONCLUSIVE'
  | 'INSUFFICIENT_COVERAGE'
  | 'FAILED_VALIDATION';

export interface SourceManifest {
  softwareId: string;
  sourceType: string;
  sourceUrl: string;
  branch: string;
  commitSha: string;
  treeSha: string;
  artifactSha256: string;
  importedAt: string;
  ingestionState?: SourceIngestionState;
  sourceAvailability?: SourceAvailabilityKind;
  importStatus:
    | 'DISCOVERING'
    | 'FETCHING'
    | 'VALIDATING'
    | 'COMPLETE'
    | 'PARTIAL'
    | 'FAILED'
    | 'AUTHENTICATION_FAILED'
    | 'RATE_LIMITED'
    | 'UNSUPPORTED_CONTENT'
    | 'SOURCE_MISSING';
  filesDiscovered?: number;
  filesReceived?: number;
  filesEligible?: number;
  filesAnalyzed?: number;
  filesIgnored?: number;
  filesExcluded?: number;
  filesFailed?: number;
  filesPartiallyProcessed?: number;
  unsupportedFiles?: number;
  discoveredFilesCount?: number;
  ingestedFilesCount?: number;
  analyzedFilesCount?: number;
  excludedFilesCount?: number;
  failedFilesCount?: number;
  totalBytes?: number;
  sourceProvider?: string;
  authenticationMode?: string;
  provenanceEvidence: string;
  failureReasons?: string[];
}

export type VeracityClassification =
  | 'NOT_AVAILABLE'
  | 'NOT_INSTALLED'
  | 'NOT_CONFIGURED'
  | 'NOT_AUTHORIZED'
  | 'NOT_EXECUTED'
  | 'QUEUED'
  | 'RUNNING'
  | 'SUCCESS_VALIDATED'
  | 'SUCCESS_WITH_WARNINGS'
  | 'PARTIAL'
  | 'INCOMPLETE_COVERAGE'
  | 'EMPTY_ERROR'
  | 'EXECUTION_FAILED'
  | 'TOOL_NOT_INSTALLED'
  | 'TOOL_NOT_CONFIGURED'
  | 'AUTHENTICATION_FAILED'
  | 'INVALID_OUTPUT'
  | 'PARSING_ERROR'
  | 'TIMEOUT'
  | 'CANCELLED'
  | 'NOT_SUPPORTED'
  | 'CONTRACT_SIMULATION'
  | 'SOURCE_MISSING';

export type SeverityLevel = 'BLOCKER' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type SoftwareQualityAttribute = 'SECURITY' | 'RELIABILITY' | 'MAINTAINABILITY';

export type CleanCodeAttribute = 'CONSISTENT' | 'INTENTIONAL' | 'ADAPTABLE' | 'RESPONSIBLE';

export type BenchmarkCategoryKey =
  | 'functionality'
  | 'code_quality'
  | 'security'
  | 'performance'
  | 'architecture'
  | 'database'
  | 'reliability'
  | 'compatibility'
  | 'usability'
  | 'installation'
  | 'privacy'
  | 'documentation';

export type VisualReportCategoryKey =
  | 'all'
  | 'database'
  | 'security'
  | 'auth_passwords'
  | 'web_network'
  | 'code_quality'
  | 'performance';

export interface CodeExecutionFlowStep {
  stepOrder: number;
  stepIndex?: number;
  nodeType: 'SOURCE' | 'PROPAGATOR' | 'SANITIZER_MISSING' | 'SINK';
  nodeKind?: 'SOURCE' | 'PROPAGATOR' | 'SANITIZER_MISSING' | 'SINK';
  filePath: string;
  lineNumber: number;
  endLineNumber?: number;
  columnStart?: number;
  columnEnd?: number;
  symbolName: string;
  codeSnippet: string;
  snippet?: string;
  contextBefore?: string[];
  contextAfter?: string[];
  explanation: string;
}

export interface MqrCategoryImpact {
  softwareQuality: SoftwareQualityAttribute;
  qualityAttribute?: SoftwareQualityAttribute;
  benchmarkCategory: BenchmarkCategoryKey;
  category?: BenchmarkCategoryKey;
  severity: SeverityLevel;
  scoreDeduction: number;
  rationale: string;
}

export interface CategoryEvaluationReason {
  id: string;
  category: BenchmarkCategoryKey;
  impactType: 'PENALTY' | 'BONUS' | 'CAP_APPLIED' | 'METRIC_THRESHOLD';
  originType?: 'PENALTY' | 'BONUS' | 'CAP_APPLIED' | 'METRIC_THRESHOLD' | 'FINDING_PENALTY';
  toolName?: string;
  scoreDelta: number;
  severity: SeverityLevel;
  ruleId: string;
  cwe?: string;
  cve?: string;
  title: string;
  whyExplanation: string;
  filePath?: string;
  lineNumber?: number;
  endLineNumber?: number;
  columnStart?: number;
  columnEnd?: number;
  codeSnippet?: string;
  contextBefore?: string[];
  contextAfter?: string[];
  executionFlow?: CodeExecutionFlowStep[];
  remediationSummary?: string;
  compliantCodeExample?: string;
  remediationEffortMinutes?: number;
  findingId?: string;
}

export interface Project {
  id: string;
  name: string;
  category?: string;
  domainTags?: string[];
  defaultQualityProfileIds?: string[];
  defaultQualityGateId?: string;
  enabledCategories?: BenchmarkCategoryKey[];
  objective: string;
  description: string;
  owner: string;
  createdAt: string;
  updatedAt: string;
  history: Array<{
    timestamp: string;
    action: string;
    actor: string;
    details: string;
  }>;
}

export interface FileInventoryItem {
  relativePath: string;
  extension: string;
  language: string;
  sizeBytes: number;
  linesOfCode: number;
  sha256: string;
  eligibleForAnalysis: boolean;
}

export type FindingValidationLifecycleState =
  | 'OPEN'
  | 'VALIDATED'
  | 'ACCEPTED'
  | 'FALSE_POSITIVE_REVIEWED'
  | 'CORRELATED_DEDUPLICATED'
  | 'UNVERIFIED'
  | 'CONFIRMED'
  | 'PROBABLE'
  | 'FALSE_POSITIVE'
  | 'INCONCLUSIVE'
  | 'NOT_REPRODUCIBLE'
  | 'NOT_TESTED'
  | 'ACCEPTED_RISK'
  | 'WONT_FIX'
  | 'FIXED_PENDING_RETEST'
  | 'VERIFIED_RESOLVED';

export type CriterionVerificationMethod =
  | 'STATIC_ANALYSIS'
  | 'AST_ANALYSIS'
  | 'TAINT_ANALYSIS'
  | 'STATIC_PATTERN'
  | 'SBOM_CORRELATION'
  | 'FUNCTIONAL_TEST'
  | 'RUNTIME_TEST'
  | 'RUNTIME_EXECUTION'
  | 'PERFORMANCE_TEST'
  | 'EXTERNAL_TOOL'
  | 'EXTERNAL_SARIF_IMPORT'
  | 'MANUAL_ASSESSMENT'
  | 'DOCUMENTATION_REVIEW'
  | 'CONTRACT_VALIDATION';

export interface EvaluationCriterionDefinition {
  id: string;
  name: string;
  description: string;
  domain: string;
  dimension: BenchmarkCategoryKey;
  objective: string;
  verificationMethod: CriterionVerificationMethod;
  requiredTools: string[];
  prerequisites: string[];
  applicabilityConditions: string[];
  mandatoryEvidence: string[];
  interpretationRule: string;
  severity: SeverityLevel;
  weight: number;
  scoringRule: string;
  version: string;
  maintenanceState: 'ACTIVE' | 'DEPRECATED' | 'EXPERIMENTAL';
  knownLimitations: string[];
}

export interface CriterionEvaluationOutcome {
  criterionId: string;
  criterionName: string;
  dimension: BenchmarkCategoryKey;
  domain: string;
  verificationMethod: CriterionVerificationMethod;
  status:
    | 'PASSED_VALIDATED'
    | 'FAILED_VALIDATED'
    | 'INCONCLUSIVE'
    | 'NOT_VERIFIED'
    | 'NOT_APPLICABLE'
    | 'NOT_EXECUTED';
  verificationLevel:
    | 'VALIDATED_BY_TEST'
    | 'IMPLEMENTATION_FOUND'
    | 'POTENTIAL_IMPLEMENTATION'
    | 'NOT_FOUND'
    | 'NOT_APPLICABLE'
    | 'INCONCLUSIVE';
  scoreImpact: number;
  evidenceSummary: string;
  evidenceReferences: string[];
  limitations: string[];
  evaluatedAt: string;
}

export interface DomainSpecializedProfile {
  id: string;
  name: string;
  domainKey: string;
  profileKind: 'GENERAL_DIMENSION' | 'DOMAIN_SPECIALIZED';
  profileType?: 'GENERAL_DIMENSION' | 'DOMAIN_SPECIALIZED';
  description: string;
  recommendedCategories: BenchmarkCategoryKey[];
  enabledCategories: BenchmarkCategoryKey[];
  notApplicableCategories: BenchmarkCategoryKey[];
  weights: Record<BenchmarkCategoryKey, number>;
  requiredCriteriaIds: string[];
  specializedChecks: string[];
  targetApplications: string[];
}

export interface DimensionComparabilityEntry {
  category: BenchmarkCategoryKey;
  comparable: boolean;
  status: 'COMPARABLE' | 'PARTIALLY_COMPARABLE' | 'NOT_COMPARABLE' | 'NOT_APPLICABLE';
  coverageBySoftware: Record<string, number>;
  sourceAvailabilityBySoftware: Record<string, SourceAvailabilityKind>;
  commonCriteriaCount: number;
  notes: string;
}

export interface ComparabilityManifest {
  projectId: string;
  sourceRepository: string;
  commitSha: string;
  workingTreeClean: boolean;
  configHashSha256: string;
  analyticalProfile: string;
  engineVersion: string;
  ruleCatalogSha256: string;
  weightsHashSha256: string;
  analyticalDepth: string;
  osPlatform: string;
  cpuArch: string;
  runtimeVersion: string;
  eligibleFilesScopeHash: string;
  taxonomyVersion: string;
  taxonomyMappingSha256: string;
  executedAt: string;
  evidenceIntegrityVerified: boolean;
}

export interface ComparabilityReport {
  overallComparable: boolean;
  overallStatus?: 'COMPARABLE' | 'PARTIALLY_COMPARABLE' | 'INCONCLUSIVE_COMPARISON' | 'NOT_COMPARABLE';
  comparabilityClassification?: 'STRICTLY_COMPARABLE' | 'QUALIFIED_COMPARISON' | 'NOT_COMPARABLE';
  canDeclareOfficialWinner: boolean;
  domainCompatible: boolean;
  objectiveCompatible: boolean;
  scopeCompatible: boolean;
  methodologyCompatible: boolean;
  environmentCompatible: boolean;
  sourceAvailabilityCompatible: boolean;
  algorithmVersionMatches: boolean;
  blockingReasons: string[];
  warnings: string[];
  sourceAvailabilityBySoftware: Record<string, SourceAvailabilityKind>;
  dimensionMatrix: DimensionComparabilityEntry[];
  comparabilityManifests?: Record<string, ComparabilityManifest>;
}

export type ManifestVerificationState =
  | 'GENERATED'
  | 'SIGNED'
  | 'VERIFIED'
  | 'INVALID'
  | 'TAMPERED'
  | 'UNVERIFIABLE';

export interface SignedEvidenceManifest {
  manifestId: string;
  runId: string;
  algorithmVersion: string;
  generatedAt: string;
  recordsCount: number;
  genesisHash: string;
  merkleOrChainRootSha256: string;
  rootChainSha256?: string;
  manifestPayloadSha256: string;
  digitalSignatureHmacSha256: string;
  hmacSignature?: string;
  signatureAlgorithm?: 'HMAC-SHA256' | 'HMAC-SHA256+ED25519';
  signingKeyId: string;
  keyId?: string;
  ed25519Signature?: string | null;
  ed25519PublicKeyPem?: string | null;
  ed25519KeyId?: string | null;
  sourceHashes?: string[];
  toolsHash?: string;
  resultsHash?: string;
  configHash?: string;
  scopeSummary?: string;
  datasetVersion?: string;
  engineVersion?: string;
  rulePackVersions?: Record<string, string>;
  ruleCatalogSha256?: string;
  artifactHashes?: Record<string, string>;
  gateDecision?: string;
  gateVersion?: string;
  gateHash?: string;
  authenticityProofType:
    | 'HMAC_SHA256_PROTECTED_SERVER_KEY'
    | 'HMAC_SHA256_AND_ED25519'
    | 'HMAC_SHA256_AND_ED25519_ASYMMETRIC';
  integrityNote: string;
  provenanceMetadata?: {
    winhoodVersion: string;
    inputProjectSha256?: string | null;
    analyzedFileHashesCount?: number;
    analyzedFilesRootSha256?: string | null;
    externalAnalyzers?: Array<{
      toolId: string;
      version: string | null;
      status: string;
    }>;
    dockerImageDigests?: Record<string, string>;
    appliedConfigSha256?: string | null;
    intelligenceSources?: string[];
    scaDataVersion?: string | null;
    scaDataUpdatedAt?: string | null;
    scaFreshnessStatus?: string | null;
    outputReportSha256?: string | null;
    executionStatus?: string;
    limitations?: string[];
    cryptographicScopeDisclaimer: string;
  };
  verificationState: ManifestVerificationState;
  verified: boolean;
}

export interface PreAnalysisSummary {
  softwareId: string;
  softwareName: string;
  softwareVersion: string;
  ingestionState: SourceIngestionState;
  sourceAvailability: SourceAvailabilityKind;
  integrityVerified: boolean;
  calculatedPackageSha256: string;
  filesDiscovered: number;
  filesReceived: number;
  filesEligible: number;
  eligibleFiles: number;
  totalFiles: number;
  totalLinesOfCode: number;
  filesIgnored: number;
  filesUnsupported: number;
  availableTools: string[];
  missingTools: string[];
  applicableCriteriaCount: number;
  verifiableCriteriaCount: number;
  notApplicableCriteriaCount: number;
  nonExecutableCriteriaCount: number;
  notApplicableCategories: BenchmarkCategoryKey[];
  inferredDomain: string;
  recommendedProfileName: string;
  requiresFormalAuthorization: boolean;
  limitations: string[];
  warnings: string[];
  estimatedPotentialCoveragePercent: number;
}

export interface Software {
  id: string;
  projectId: string;
  name: string;
  vendor: string;
  description: string;
  category?: string;
  domainTags?: string[];
  functionalDomain?: string;
  defaultQualityProfileIds?: string[];
  defaultQualityGateId?: string;
  enabledCategories?: BenchmarkCategoryKey[];
  version: string;
  languages: string[];
  architecture: string;
  operatingSystem: string;
  distributionModel: string;
  licenseType: string;
  officialUrl: string;
  repositoryUrl: string;
  repoUrl?: string;
  documentationUrl: string;
  owner: string;
  notes: string;
  sourceType:
    | 'GIT_REPO'
    | 'GIT_REPOSITORY'
    | 'ARCHIVE'
    | 'LOCAL_AUTHORIZED'
    | 'LOCAL_UPLOAD'
    | 'COMPILED_BINARY'
    | 'CONTAINER'
    | 'EXECUTION_ENV'
    | 'PUBLIC_DOCUMENTATION_ONLY'
    | 'METADATA_ONLY';
  ingestionState?: SourceIngestionState;
  sourceIngestionState?: SourceIngestionState;
  sourceAvailability?: SourceAvailabilityKind;
  gitProvider?: string;
  commitHash: string;
  packageSha256: string;
  sourceHash?: string;
  verifiedSha256?: string;
  createdAt: string;
  updatedAt?: string;
  dataOrigin?: DataOrigin;
  executionMode?: ExecutionMode;
  sourceManifest?: Partial<SourceManifest> & {
    discoveredFilesCount?: number;
    ingestedFilesCount?: number;
    analyzedFilesCount?: number;
    excludedFilesCount?: number;
    failedFilesCount?: number;
    totalBytes?: number;
    provenanceEvidence: string;
  };
  isMarketCompetitor?: boolean;
  competitorCandidate?: MarketCompetitorCandidate;
  competitorMetadata?: {
    isOpenSource: boolean;
    approvedByUser: boolean;
    similarityScore?: number;
  };
  inventory: {
    totalFiles: number;
    discoveredFilesCount?: number;
    receivedFilesCount?: number;
    eligibleFiles: number;
    analyzedFilesCount?: number;
    ignoredFilesCount?: number;
    excludedFilesCount?: number;
    unsupportedFilesCount?: number;
    errorFilesCount?: number;
    partiallyProcessedFilesCount?: number;
    totalLinesOfCode: number;
    totalSizeBytes: number;
    languageBreakdown: Record<string, number>;
    primaryLanguage?: string;
    languages?: string[];
    frameworks?: string[];
    dependenciesIdentified?: string[];
    fileExtensions?: string[];
    cyclomaticComplexityTotal?: number;
    category?: string;
    domainTags?: string[];
    entropyViolationsCount?: number;
    estimatedHoursTechDebt?: number;
    files: FileInventoryItem[];
    isolatedStoragePath: string;
    verifiedIntegrity: boolean;
    languageCoverageBreakdown?: LanguageCoverageEntry[];
  };
  sourceFilesContent?: Record<string, string>;
  sourceCodeFiles?: Array<Record<string, unknown>>;
}

export interface LanguageCoverageEntry {
  language: string;
  tier: 'A' | 'B' | 'C';
  filesCount: number;
  loc: number;
  codeLines: number;
  commentLines: number;
  analyticalDepth:
    | 'FULL_AST'
    | 'TREE_SITTER_AST'
    | 'STRUCTURAL_AST'
    | 'IAC_STRUCTURAL'
    | 'PARTIAL_RECOVERY'
    | 'UNSUPPORTED';
  parserKind:
    | 'BABEL_AST'
    | 'TREE_SITTER_WASM'
    | 'STRUCTURAL_PARSER'
    | 'IAC_PARSER'
    | 'UNSUPPORTED';
  parserEngine: string;
  limitations: string[];
}

export type ToolIntegrationType = 'NATIVE' | 'LOCAL_CLI' | 'REMOTE_API';

export type ToolAdapterVerifiableState =
  | 'NATIVE_AVAILABLE'
  | 'EXTERNAL_BINARY_DETECTED'
  | 'EXTERNAL_CONFIGURED'
  | 'EXTERNAL_CONNECTION_VERIFIED'
  | 'EXTERNAL_EXECUTION_VERIFIED'
  | 'NOT_INSTALLED'
  | 'NOT_CONFIGURED'
  | 'NOT_CONNECTED'
  | 'EXECUTION_FAILED'
  | 'PARTIAL'
  | 'NOT_MEASURED';

export type ToolResultCompletenessState =
  | 'COMPLETE'
  | 'PARTIAL'
  | 'EMPTY'
  | 'INCONCLUSIVE'
  | 'NOT_EXECUTED';

export interface ToolAdapterInfo {
  id: string;
  name: string;
  vendor: string;
  version: string;
  category: 'CODE_QUALITY' | 'SECURITY_DEVSECOPS' | 'ARCHITECTURE' | 'QA_FUNCTIONAL' | 'PERFORMANCE' | 'DATABASE' | 'OS_INSTALL';
  analysisType: string;
  integrationType?: ToolIntegrationType;
  executionMethod: 'NATIVE_AST_ENGINE' | 'CLI_BINARY' | 'EXTERNAL_API' | 'SANDBOX_WORKER';
  canonicalFormat: 'SARIF_2_1_0' | 'CYCLONEDX_1_5' | 'JUNIT_XML' | 'OTLP_METRICS' | 'ARCH_GRAPH_JSON' | 'SNAPSHOT_DIFF';
  status:
    | 'OPERATIONAL'
    | 'FERRAMENTA NÃO INSTALADA'
    | 'INTEGRAÇÃO CONFIGURADA'
    | 'INTEGRAÇÃO NÃO CONFIGURADA'
    | 'ACESSO NÃO AUTORIZADO'
    | 'DISABLED';
  adapterState?: ToolAdapterVerifiableState;
  nativeAvailable?: boolean;
  externalBinaryDetected?: boolean;
  externalVersion?: string | null;
  configurationValid?: boolean;
  connectionState?: 'VERIFIED' | 'NOT_CONNECTED' | 'NOT_APPLICABLE';
  executionVerified?: boolean;
  resultCompleteness?: ToolResultCompletenessState;
  binaryDetected: boolean;
  configured: boolean;
  signatureHash: string | null;
  availabilityState?: ToolLifecycleState;
  configurationState?: ToolLifecycleState;
  readinessState?: ToolLifecycleState;
  executionState?: ToolLifecycleState;
  executionStatus?: 'MEASURED' | 'NOT_INSTALLED' | 'NOT_MEASURED' | 'FAILED';
  unavailableReason?: string | null;
  description: string;
  supportedLanguages: string[];
  lastExecutionAt: string | null;
  lastExitCode: number | null;
}

export interface NormalizedFinding {
  id: string;
  runId: string;
  softwareId: string;
  softwareName: string;
  softwareVersion: string;
  toolId: string;
  toolName: string;
  toolVersion: string;
  detectionMethod?: CriterionVerificationMethod;
  originType?:
    | 'WINHOOD_NATIVE_STATIC'
    | 'WINHOOD_TAINT_AST'
    | 'WINHOOD_SCA_ENGINE'
    | 'EXTERNAL_TOOL_EXECUTION'
    | 'IMPORTED_REPORT'
    | 'MANUAL_AUDIT'
    | 'RUNTIME_REPRODUCED';
  category: 'CODE_QUALITY' | 'SAST' | 'SCA' | 'SECRETS' | 'SBOM' | 'ARCHITECTURE' | 'DATABASE' | 'DAST' | 'IAC' | 'OS_SANDBOX';
  originalRuleId: string;
  ruleId?: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  cleanCodeAttribute: CleanCodeAttribute;
  mqrImpacts: MqrCategoryImpact[];
  isNewCode: boolean;
  filePath: string;
  lineNumber: number;
  endLineNumber?: number;
  columnStart?: number;
  columnEnd?: number;
  component: string;
  snippet: string;
  codeSnippet?: string;
  contextBefore?: string[];
  contextAfter?: string[];
  whyItIsAnIssue: string;
  evaluationImpactSummary: string;
  executionFlows?: CodeExecutionFlowStep[];
  compliantCodeExample?: string;
  remediationEffortMinutes: number;
  cwe?: string;
  cve?: string;
  cvss?: number;
  epss?: number;
  cisaKev?: boolean;
  remediation: string;
  evidenceSha256: string;
  fingerprint?: string;
  issueKind?: 'ISSUE' | 'SECURITY_HOTSPOT';
  hotspotReviewStatus?: 'TO_REVIEW' | 'ACKNOWLEDGED' | 'FIXED' | 'SAFE';
  inheritedFromRunId?: string;
  triageExpiresAt?: string | null;
  validationStatus: FindingValidationLifecycleState;
  lifecycleState?: FindingValidationLifecycleState;
  retestHistory?: Array<{
    timestamp: string;
    actor: string;
    previousStatus: FindingValidationLifecycleState;
    newStatus: FindingValidationLifecycleState;
    notes: string;
    evidenceHash: string;
  }>;
  collectedAt: string;
}

export interface ToolExecutionRecord {
  id: string;
  runId: string;
  softwareId: string;
  toolId: string;
  toolName: string;
  toolVersion: string;
  integrationType?: ToolIntegrationType;
  executionMethod?: 'NATIVE_AST_ENGINE' | 'CLI_BINARY' | 'EXTERNAL_API' | 'SANDBOX_WORKER' | 'NOT_EXECUTED';
  executionStatus?: 'MEASURED' | 'NOT_INSTALLED' | 'NOT_MEASURED' | 'FAILED';
  commandExecuted?: string | null;
  scopeExecuted?: string | null;
  inputArtifactsSha256?: string | null;
  unavailableReason?: string | null;
  resultCompleteness?: ToolResultCompletenessState;
  configurationUsed?: Record<string, unknown>;
  configHash?: string;
  sourceHash?: string;
  commitHash?: string;
  workingDirectory?: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  exitCode: number | null;
  stdout?: string;
  stderr?: string;
  veracityStatus: VeracityClassification;
  eligibleFilesCount: number;
  analyzedFilesCount: number;
  errorFilesCount?: number;
  coveragePercent: number;
  parsingErrorsCount: number;
  schemaValidated: boolean;
  canonicalFormat: string;
  rawOutputSha256: string;
  failureReasons?: string[];
  persistedEvidenceIds?: string[];
  logs: string[];
}

export interface Veracity19Checks {
  sourceReceived: boolean;
  integrityVerified: boolean;
  commitIdentified: boolean;
  toolExists: boolean;
  versionIdentified: boolean;
  configValidated: boolean;
  toolStarted: boolean;
  executionCompleted: boolean;
  exitCodeRecorded: boolean;
  outputReceived: boolean;
  outputParsed: boolean;
  formatValidated: boolean;
  coverageCalculated: boolean;
  failuresRecorded: boolean;
  evidencePersisted: boolean;
  evidenceHashVerified: boolean;
  matchesSoftware: boolean;
  matchesCommit: boolean;
  eligibleForScoring: boolean;
  // Legacy aliases
  toolExecuted?: boolean;
  artifactsReceived?: boolean;
  eligibleFilesIdentified?: boolean;
  filesEffectivelyAnalyzed?: boolean;
  parsingErrorsChecked?: boolean;
  reportGenerated?: boolean;
  schemaValidated?: boolean;
  evidenceStored?: boolean;
  persistenceConfirmed?: boolean;
}

export interface VeracityAuditMatrixRow {
  checkKey: keyof Veracity19Checks;
  checkId?: string;
  label?: string;
  passed: boolean;
  claimedStatus?: string;
  observedFact?: string;
  reconciledStatus?: 'VERIFIED' | 'FAILED' | 'NOT_APPLICABLE';
  justification: string;
  evidenceReference: string;
}

export interface VeracityCheckResult {
  runId: string;
  softwareId: string;
  softwareName: string;
  overallClassification: VeracityClassification;
  checks: Veracity19Checks;
  auditMatrix?: VeracityAuditMatrixRow[];
  overallCoveragePercent: number;
  coverageBreakdown?: MultiLayerCoverageBreakdown;
  warnings: string[];
  blockingReasons: string[];
  auditedAt: string;
}

export interface CategoryScoreDetail {
  category: BenchmarkCategoryKey;
  status: CategoryAssessmentStatus;
  rawScore: number | null;
  finalScore: number | null;
  score: number | null;
  rating?: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  weight: number;
  weightPercent?: number;
  effectiveWeight?: number;
  originalWeight?: number;
  remediationEffortMinutes?: number;
  coveragePercent: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  toolsUsed: string[];
  limitations: string[];
  evidenceCount: number;
  evaluationReasons: CategoryEvaluationReason[];
  criteriaOutcomes?: CriterionEvaluationOutcome[];
  testsTotal?: number;
  testsPassed?: number;
  testsFailed?: number;
  testsNotExecuted?: number;
  rawMetricSummary?: Record<string, unknown>;
  measurementState?: MetricMeasurementState;
  metricProvenance?: MetricProvenanceRecord[];
}

export interface MarketCompetitorCandidate {
  id: string;
  name: string;
  vendor: string;
  version?: string;
  description: string;
  officialUrl: string;
  documentationUrl: string;
  repositoryUrl?: string;
  publicRepoUrl?: string;
  marketSourceUrl?: string;
  category: string;
  estimatedSimilarityPercent: number;
  similarityScore: number;
  similarityOrigin?: 'HEURISTIC_METADATA_SIMILARITY';
  isMeasuredBenchmark?: false;
  similarityDisclaimer?: string;
  similarityBreakdown: {
    purpose: number;
    features: number;
    audience: number;
    platform: number;
    distribution: number;
    integrations: number;
    purposeMatch: number;
    featuresMatch: number;
    audienceMatch: number;
    platformMatch: number;
    distributionMatch: number;
    integrationsMatch: number;
  };
  matchReasons: string[];
  matchReasonSummary?: string;
  computedMatchScore?: number;
  equivalentFeatures: string[];
  distinctFeatures: string[];
  featuresIdentified?: string[];
  sources: Array<{ title: string; url: string; date: string; confidence: 'HIGH' | 'MEDIUM' | 'LOW' }>;
  researchDate: string;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  isOpenSource: boolean;
  openSource?: boolean;
  sourceAvailability: 'FULL_SOURCE' | 'PARTIAL_SOURCE' | 'CLOSED_SOURCE' | 'PUBLIC_DOCUMENTATION_ONLY';
  analysisScope?: 'FULL_SOURCE' | 'PARTIAL_SOURCE' | 'CLOSED_SOURCE' | 'PUBLIC_DOCUMENTATION_ONLY';
  approvedByUser: boolean;
  approvedAt?: string;
}

export interface PenaltyCapTriggered {
  ruleId: string;
  category: BenchmarkCategoryKey | 'overall';
  reason: string;
  maxAllowedScore: number;
  originalScore: number;
  cappedScore: number;
}

export interface QualityGateConditionDetail {
  metricKey: string;
  label: string;
  threshold: string;
  actualValue: string;
  status: 'PASSED' | 'FAILED' | 'WARN_FUDGE_FACTOR' | 'INCONCLUSIVE' | 'NOT_EVALUATED';
  failureReason?: string;
}

export type ExecutiveQualityGateDecision =
  | 'APROVADO'
  | 'APROVADO COM RESSALVAS'
  | 'REPROVADO'
  | 'INCONCLUSIVO'
  | 'NÃO AVALIADO'
  | 'APPROVED'
  | 'APPROVED_WITH_RESERVATIONS'
  | 'BLOCKED'
  | 'INCONCLUSIVE'
  | 'REJECTED';

export interface SoftwareScoreCard {
  softwareId: string;
  softwareName: string;
  softwareVersion: string;
  categoryScores: Record<BenchmarkCategoryKey, number | null>;
  groupedScores: {
    functionalScore: number;
    securityScore: number;
    technicalScore: number;
    performanceScore: number;
    architectureScore: number;
    qualityScore: number;
    overallScore: number;
  };
  separatedIndicators?: {
    technicalScore: number | null;
    scopeCoveragePercent: number;
    measuredCoveragePercent?: number;
    evidenceConfidence: 'HIGH' | 'MEDIUM' | 'LOW';
    qualityGateDecision: ExecutiveQualityGateDecision;
    veracityState: VeracityClassification;
  };
  measuredCoveragePercent?: number;
  weightRenormalization?: {
    applied: boolean;
    excludedCategories: BenchmarkCategoryKey[];
    originalWeightSum: number;
    measuredWeightSum: number;
    redistributedWeightPercent: number;
    explanation: string;
  };
  originalWeights?: Record<BenchmarkCategoryKey, number>;
  effectiveWeights?: Record<BenchmarkCategoryKey, number>;
  classificationLabel:
    | 'Inexistente'
    | 'Crítico'
    | 'Insuficiente'
    | 'Adequado'
    | 'Muito bom'
    | 'Excelente'
    | 'Inconclusivo / Cobertura Insuficiente';
  penaltyCapsTriggered: PenaltyCapTriggered[];
  advantages: string[];
  deficiencies: string[];
  risks: string[];
  metricsSummary: {
    bugs: number;
    codeSmells: number;
    vulnerabilities: number;
    criticalVulns: number;
    highVulns: number;
    mediumVulns: number;
    lowVulns: number;
    secretsExposed: number;
    duplicatedLinesPercent: number;
    deadCodeSymbols: number;
    avgCyclomaticComplexity: number;
    avgCognitiveComplexity: number;
    technicalDebtMinutes: number;
    testCoveragePercent: number | null;
    circularDependencies: number;
    couplingIndex: number;
    cohesionIndex: number;
    dbSchemaIssues: number;
    functionalTestsTotal: number;
    functionalTestsPassed: number;
    functionalTestsFailed: number;
    p50LatencyMs: number;
    p95LatencyMs: number;
    p99LatencyMs: number;
    throughputRps: number;
    memoryMb: number;
    cpuPercent: number;
    startupTimeMs: number;
  };
  categoryDetails?: Record<BenchmarkCategoryKey, CategoryScoreDetail>;
  runtimeMetrics?: {
    status: 'MEASURED' | 'NOT_MEASURED';
    reason?: string;
    p50LatencyMs?: number;
    p90LatencyMs?: number;
    p95LatencyMs?: number;
    p99LatencyMs?: number;
    throughputRps?: number;
    cpuPercent?: number;
    memoryRssMb?: number;
    memoryMb?: number;
    memoryPeakMb?: number;
    startupTimeMs?: number;
    shutdownTimeMs?: number;
    diskUsageMb?: number;
    errorRatePercent?: number;
    measuredAt?: string;
    hardwareInfo?: string;
    loadProfile?: string;
  };
  staticMetrics?: {
    loc: number;
    kloc?: number;
    bugsPerKloc?: number;
    codeSmellsPerKloc?: number;
    technicalDebtRatioPercent?: number;
    cyclomaticComplexity: number;
    cognitiveComplexity: number;
    duplicatedLinesPercent: number;
    testCoveragePercent?: number;
    couplingIndex: number;
    cohesionIndex: number;
    circularDependenciesCount: number;
    layerViolationsCount: number;
    riskIndicators: string[];
  };
  qualityGate?: {
    gateName?: string;
    status: 'PASSED' | 'FAILED' | 'WARN' | 'INCONCLUSIVE' | 'NOT_EVALUATED';
    executiveDecision?: ExecutiveQualityGateDecision;
    fudgeFactorApplied?: boolean;
    conditionsMet: number;
    conditionsFailed: number;
    failedMetrics: string[];
    conditions?: QualityGateConditionDetail[];
  };
  ratings?: {
    reliability: 'A' | 'B' | 'C' | 'D' | 'E';
    security: 'A' | 'B' | 'C' | 'D' | 'E';
    maintainability: 'A' | 'B' | 'C' | 'D' | 'E';
    securityReview?: 'A' | 'B' | 'C' | 'D' | 'E';
    securityReviewPercent?: number;
  };
  securityReviewRating?: 'A' | 'B' | 'C' | 'D' | 'E';
  securityReviewPercent?: number;
  veracity?: VeracityCheckResult;
  isPartialEvaluation?: boolean;
  unmeasuredCategories?: BenchmarkCategoryKey[];
  metricProvenance?: Record<string, MetricProvenanceRecord>;
  sonarNativeResults?: {
    available: boolean;
    sourceInstanceUrl?: string | null;
    sonarVersion?: string | null;
    nativeScore?: number | null;
    reliabilityRating?: 'A' | 'B' | 'C' | 'D' | 'E' | null;
    securityRating?: 'A' | 'B' | 'C' | 'D' | 'E' | null;
    maintainabilityRating?: 'A' | 'B' | 'C' | 'D' | 'E' | null;
    qualityGateStatus?: string | null;
    note?: string;
  };
  winhoodCalculatedResults?: {
    compositeScore: number | null;
    algorithmVersion: string;
    assessedCategoriesCount: number;
    totalCategoriesCount: number;
  };
  sbomSummary?: SbomDocumentBundle | null;
  scaCorrelations?: ScaVulnerabilityCorrelation[];
  languageCoverageBreakdown?: LanguageCoverageEntry[];
}

export interface BenchmarkRunProgress {
  percent: number;
  stageLabel: string;
  estimatedRemainingSeconds: number | null;
  estimationBasis?: 'HISTORICAL_COMPARABLE_RUNS' | 'UNAVAILABLE_FIRST_RUN';
  currentTool?: string;
  currentSoftwareName?: string;
  processedFiles: number;
  totalFiles: number;
  elapsedTimeMs?: number;
  recentEvents?: string[];
  errorsCount?: number;
  cancellable?: boolean;
}

export interface BenchmarkProfileConfig {
  id: string;
  name: string;
  description: string;
  domainKey?: string;
  profileKind?: 'GENERAL_DIMENSION' | 'DOMAIN_SPECIALIZED';
  enabledCategories?: BenchmarkCategoryKey[];
  notApplicableCategories?: BenchmarkCategoryKey[];
  weights: Record<BenchmarkCategoryKey, number>;
  selectedAdapters: string[];
  qualityProfileIds?: string[];
  qualityGateId?: string;
  analyzeNewCodeOnly?: boolean;
  referenceBranch?: string;
  enablePenaltyCaps: boolean;
  equivalenceEnvironment: {
    cpuCoresLimit: number;
    memoryMbLimit: number;
    osTarget: string;
    workloadConcurrency: number;
    dastFormalAuthorization?: boolean;
    authorizedByOwner?: string;
  };
}

export interface ArchitectureGraphData {
  softwareId: string;
  softwareName: string;
  modules: Array<{
    id: string;
    name: string;
    layer: 'PRESENTATION' | 'APPLICATION' | 'DOMAIN' | 'INFRASTRUCTURE' | 'DATABASE' | 'UTILITY';
    loc: number;
    afferentCoupling: number;
    efferentCoupling: number;
    instability: number;
    unusedExports: number;
  }>;
  edges: Array<{
    from: string;
    to: string;
    isCircular: boolean;
    isLayerViolation: boolean;
  }>;
  circularChains: string[][];
  layerViolations: string[];
}

export interface FunctionalEquivalenceRow {
  featureId: string;
  featureName: string;
  domainCategory: string;
  essential: boolean;
  requirement?: string;
  objective?: string;
  preconditions?: string[];
  inputs?: string[];
  procedure?: string;
  expectedResult?: string;
  version?: string;
  resultsBySoftware: Record<
    string,
    {
      status:
        | 'PASSED_VALIDATED'
        | 'FAILED_VALIDATED'
        | 'FAILED'
        | 'NOT_IMPLEMENTED'
        | 'NOT_APPLICABLE'
        | 'NOT_EXECUTED'
        | 'INCONCLUSIVE'
        | 'BLOCKED'
        | 'SIMULATED'
        | 'VISUAL_ONLY';
      verificationLevel?:
        | 'VALIDATED_BY_TEST'
        | 'IMPLEMENTATION_FOUND'
        | 'POTENTIAL_IMPLEMENTATION'
        | 'NOT_FOUND'
        | 'NOT_APPLICABLE'
        | 'INCONCLUSIVE';
      obtainedResult?: string;
      executionTimeMs: number | null;
      assertionCount: number;
      evidenceLog: string;
      limitations?: string[];
    }
  >;
}

export interface WindowsSandboxSnapshotDiff {
  softwareId: string;
  softwareName: string;
  sandboxEnvironment: string;
  executionStatus?: 'EXECUTED_REAL_SANDBOX' | 'NOT_EXECUTED_HOST_UNAVAILABLE' | 'STATIC_MANIFEST_INSPECTION';
  t0BaselineHash: string | null;
  t1PostInstallHash: string | null;
  t2PostUninstallHash: string | null;
  filesCreatedT1: string[];
  registryKeysModifiedT1: string[];
  servicesRegisteredT1: string[];
  processesSpawnedT1: string[];
  networkEndpointsContacted: string[];
  residualFilesT2: string[];
  residualRegistryKeysT2: string[];
  unexpectedMutations: string[];
  cleanUninstall: boolean | null;
}

export interface EvidenceRecord {
  id: string;
  runId: string;
  softwareId: string;
  softwareName: string;
  version: string;
  commitHash?: string;
  sourceHash?: string;
  criterionId?: string;
  evidenceType?: 'STATIC_AST_FINDING' | 'TOOL_RAW_OUTPUT' | 'VERACITY_ATTESTATION' | 'MANIFEST_SIGNATURE';
  origin?: string;
  responsibleActor?: string;
  category: string;
  toolName: string;
  toolVersion: string;
  timestamp: string;
  resultSummary: string;
  severity: SeverityLevel;
  fileOrComponent: string;
  validationStatus: VeracityClassification;
  sha256: string;
  rawPayloadPreview: string;
  inheritedFromRunId?: string;
  immutableIndex: number;
  previousRecordSha256: string;
}

export interface BenchmarkRun {
  id: string;
  projectId: string;
  projectName: string;
  profileName: string;
  profileId?: string;
  functionalDomain?: string;
  evaluationObjective?: string;
  wizardMode?: 'QUICK' | 'CUSTOM' | 'ADVANCED';
  softwareIds: string[];
  status: 'RUNNING' | 'COMPLETED' | 'COMPLETED_WITH_WARNINGS' | 'INCOMPLETE' | 'FAILED' | 'CANCELLED';
  startedAt: string;
  completedAt: string;
  algorithmVersion: string;
  methodologyVersion?: string;
  enabledCategories?: BenchmarkCategoryKey[];
  notApplicableCategories?: BenchmarkCategoryKey[];
  qualityGateId?: string;
  originalWeights?: Record<BenchmarkCategoryKey, number>;
  weightsUsed: Record<BenchmarkCategoryKey, number>;
  equivalenceEnvironment: BenchmarkProfileConfig['equivalenceEnvironment'];
  environmentEquivalent: boolean;
  comparabilityReport?: ComparabilityReport;
  signedManifest?: SignedEvidenceManifest;
  evidenceVerification?: {
    valid: boolean;
    verificationState: ManifestVerificationState;
    verifiedAt: string;
    message: string;
    tamperedIndices: number[];
  };
  criteriaOutcomesBySoftware?: Record<string, CriterionEvaluationOutcome[]>;
  progress?: BenchmarkRunProgress;
  scoreCards: SoftwareScoreCard[];
  categoryDetails?: Record<BenchmarkCategoryKey, CategoryScoreDetail>;
  toolExecutions: ToolExecutionRecord[];
  veracityResults: VeracityCheckResult[];
  findings: NormalizedFinding[];
  architectureGraphs: ArchitectureGraphData[];
  functionalMatrix: FunctionalEquivalenceRow[];
  sandboxDiffs: WindowsSandboxSnapshotDiff[];
  evidenceChain: EvidenceRecord[];
  winnerSoftwareId: string | null;
  assessmentMode?: AssessmentMode;
  environmentMode?: AppEnvironment;
  dataOrigin?: DataOrigin;
  qualityGate?: {
    gateName?: string;
    status: 'PASSED' | 'FAILED' | 'WARN' | 'INCONCLUSIVE' | 'NOT_EVALUATED';
    executiveDecision?: ExecutiveQualityGateDecision;
    fudgeFactorApplied?: boolean;
    conditionsMet: number;
    conditionsFailed: number;
    failedMetrics: string[];
    conditions?: QualityGateConditionDetail[];
  };
  ratings?: {
    reliability: 'A' | 'B' | 'C' | 'D' | 'E';
    security: 'A' | 'B' | 'C' | 'D' | 'E';
    maintainability: 'A' | 'B' | 'C' | 'D' | 'E';
  };
  isPartialEvaluation?: boolean;
  benchmarkMatchDecision?: BenchmarkMatchDecision;
  sbomsBySoftware?: Record<string, SbomDocumentBundle>;
  scaCorrelationsBySoftware?: Record<string, ScaVulnerabilityCorrelation[]>;
  forensicDissection?: ForensicDissectionReport;
  forensicDissectionsBySoftware?: Record<string, ForensicDissectionReport>;
  referenceSnapshotsUsed?: ReferenceSnapshotRecord[];
  unifiedExecutions?: UnifiedExecutionRecord[];
  executionRecords?: UnifiedExecutionRecord[];
  languageCoverageBreakdown?: LanguageCoverageEntry[];
  executiveSummary: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actor: string;
  role: 'LOCAL_OPERATOR' | 'REMOTE_OPERATOR' | 'ADMIN' | 'SECURITY_LEAD' | 'AUDITOR' | 'QA_ENGINEER' | 'SYSTEM';
  action: string;
  entityType: string;
  entityId: string;
  details: string;
  integrityHash: string;
}

export type VulnerabilityValidationState =
  | 'CONFIRMADA'
  | 'PROVAVEL'
  | 'FALSO_POSITIVO'
  | 'NAO_REPRODUZIVEL'
  | 'INCONCLUSIVA'
  | 'NAO_TESTADA';

export type SecurityAssessmentModuleKey =
  | 'SECURITY_ASSESSMENT'
  | 'AUTOMATED_PENTEST'
  | 'RED_TEAM_SIMULATION'
  | 'ATTACK_SURFACE_ANALYSIS'
  | 'VULNERABILITY_VALIDATION'
  | 'ATTACK_PATH_ANALYSIS'
  | 'API_SECURITY_TESTING'
  | 'AUTH_AUTHZ_TESTING'
  | 'DATABASE_SECURITY_ASSESSMENT'
  | 'CRYPTOGRAPHY_ASSESSMENT'
  | 'DEPENDENCY_SUPPLY_CHAIN'
  | 'STRESS_RESILIENCE_TESTING'
  | 'WINDOWS_SECURITY_ASSESSMENT'
  | 'EVIDENCE_COLLECTION'
  | 'SECURITY_BENCHMARK_COMPARISON';

export interface StandardizedExecutionRecord {
  id: string;
  sha256: string;
  softwareId: string;
  softwareName: string;
  softwareVersion: string;
  environmentDescriptor: string;
  configurationHash: string;
  toolId: string;
  toolName: string;
  toolVersion: string;
  moduleKey: SecurityAssessmentModuleKey;
  scenarioExecuted: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  resultStatus:
    | 'EXECUTED_VALIDATED'
    | 'EXECUTED_STATIC_ONLY'
    | 'TOOL_NOT_INSTALLED'
    | 'OUT_OF_SCOPE_BLOCKED'
    | 'ABORTED_EMERGENCY'
    | 'INCONCLUSIVE';
  technicalEvidence: string;
  logs: string[];
  severity: SeverityLevel;
  impactDescription: string;
  reproducibility: 'ALTA_DETERMINISTICA' | 'MEDIA_CONDICIONAL' | 'BAIXA' | 'NAO_REPRODUZIVEL' | 'STATIC_ANALYSIS_ONLY';
  validationState: VulnerabilityValidationState;
  reexecutionHistory: Array<{
    timestamp: string;
    actor: string;
    previousState: VulnerabilityValidationState;
    newState: VulnerabilityValidationState;
    verificationNote: string;
    evidenceHash: string;
  }>;
}

export interface AttackSurfaceProfile {
  softwareId: string;
  softwareName: string;
  exposedEntryPoints: string[];
  publicApisAndControllers: string[];
  databaseConnectors: string[];
  externalProcessInvocations: string[];
  networkEndpoints: string[];
  privilegedOperations: string[];
  surfaceRiskIndex: number; // 0.00 (Mínima exposição) a 10.00 (Exposição crítica)
}

export interface AttackPathNode {
  stepOrder: number;
  layer: 'ENTRY_POINT' | 'CONTROLLER_UI' | 'SERVICE_DOMAIN' | 'PERSISTENCE_OS_SINK';
  component: string;
  filePath: string;
  lineNumber: number;
  weaknessCwe: string;
  evidenceSnippet: string;
}

export interface AttackPathChain {
  id: string;
  softwareId: string;
  softwareName: string;
  title: string;
  severity: SeverityLevel;
  validationState: VulnerabilityValidationState;
  reproducibilityEase: 'ALTA' | 'MEDIA' | 'BAIXA';
  potentialImpact: string;
  nodes: AttackPathNode[];
  mitigationControl: string;
  evidenceSha256: string;
}

export type IsolationLifecycleState =
  | 'NOT_INITIALIZED'
  | 'ISOLATION_CONFIGURED'
  | 'ISOLATION_INITIALIZED'
  | 'ISOLATION_VERIFIED'
  | 'EXECUTION_RUNNING'
  | 'EXECUTION_TERMINATED'
  | 'RECOVERY_VERIFIED'
  | 'CLEANUP_VERIFIED'
  | 'ISOLATION_FAILED';

export type ToolLifecycleState =
  | 'AVAILABLE'
  | 'UNAVAILABLE'
  | 'DETECTED'
  | 'CONFIGURED'
  | 'UNCONFIGURED'
  | 'READY'
  | 'NOT_READY'
  | 'RUNNING'
  | 'EXECUTED'
  | 'EXECUTED_STATIC'
  | 'EXECUTED_DYNAMIC'
  | 'SUCCESS'
  | 'PARTIAL'
  | 'NOT_EXECUTED'
  | 'NOT_INSTALLED'
  | 'NOT_CONFIGURED'
  | 'NOT_MEASURED'
  | 'FAILED'
  | 'BLOCKED'
  | 'NOT_APPLICABLE';

export interface ExecutionSandboxControl {
  isolationMode: 'DISPOSABLE_MICROVM' | 'RESTRICTED_CONTAINER' | 'WINDOWS_SANDBOX' | 'NODE_PERMISSION_SUBPROCESS' | 'UNAVAILABLE_HOST';
  isolationState: IsolationLifecycleState;
  isolationProvider: string;
  sandboxAvailable: boolean;
  scopeAllowlist: string[];
  networkPolicy: 'AIRGAPPED_NONE' | 'ALLOWLIST_ONLY';
  cpuLimitCores: number;
  memoryLimitMb: number;
  timeoutSeconds: number;
  snapshotBaselineId: string | null;
  recoveryVerified: boolean;
  blockedReason?: string | null;
  emergencyStopTriggered: boolean;
  emergencyStopAt?: string | null;
  emergencyStopActor?: string | null;
}

export interface SoftwareSecurityComparisonMetrics {
  softwareId: string;
  softwareName: string;
  softwareVersion: string;
  vulnerabilitiesFound: number;
  vulnerabilitiesConfirmed: number;
  vulnerabilitiesProbable: number;
  falsePositivesCount: number;
  inconclusiveCount: number;
  notTestedCount: number;
  reproducibilityScore: number;
  potentialImpactIndex: number;
  testCoveragePercent: number | null;
  testCoverageState?: MetricMeasurementState | 'PARTIAL';
  comparisonConfidencePercent: number;
  totalExecutionTimeMs: number;
  securityFailuresCount: number;
  recoveryCapabilityScore: number | null; // null quando não medido dinamicamente
  performanceUnderStressScore: number | null; // null quando não medido dinamicamente
  overallSecurityMaturityScore: number; // 0.00 a 5.00
}

export interface SecurityModuleDescriptor {
  key?: SecurityAssessmentModuleKey;
  title?: string;
  moduleId?: string;
  label?: string;
  implementationState?: 'IMPLEMENTED' | 'PLANNED';
  reason?: string;
  status:
    | 'OPERATIONAL'
    | 'PARTIAL_COVERAGE'
    | 'EXTERNAL_TOOL_REQUIRED'
    | 'NOT_EXECUTED'
    | 'BLOCKED'
    | 'FAILED'
    | 'ACTIVE'
    | 'NOT_CONFIGURED';
  availabilityState?: ToolLifecycleState;
  configurationState?: ToolLifecycleState;
  readinessState?: ToolLifecycleState;
  executionState?: ToolLifecycleState;
  coveragePercent?: number | null;
  limitations?: string[];
}

export interface SecurityAssessmentSuiteBundle {
  runId: string;
  evaluatedAt: string;
  sandboxControl: ExecutionSandboxControl;
  modulesCatalog: SecurityModuleDescriptor[];
  modules?: SecurityModuleDescriptor[];
  attackSurfaces: AttackSurfaceProfile[];
  attackPaths: AttackPathChain[];
  executionRecords: StandardizedExecutionRecord[];
  comparisonMetrics: SoftwareSecurityComparisonMetrics[];
}

// ============================================================================
// MQR_BRIDGE COMMUNITY BUILD, CLOUD, IDE & GITAR AI INTEGRATION TYPES
// ============================================================================

export type SonarConnectionState =
  | 'NOT_INSTALLED'
  | 'NOT_CONFIGURED'
  | 'CONNECTING'
  | 'CONNECTED'
  | 'AUTH_FAILED'
  | 'SERVER_UNAVAILABLE'
  | 'VERSION_UNSUPPORTED'
  | 'READY'
  | 'RUNNING'
  | 'ERROR';

export type SonarInstallationMode = 'LOCAL' | 'REMOTE' | 'CLOUD' | 'DOCKER';

export type SonarScannerType =
  | 'SONAR_SCANNER_MAVEN'
  | 'SONAR_SCANNER_GRADLE'
  | 'SONAR_SCANNER_DOTNET'
  | 'SONAR_SCANNER_NPM'
  | 'SONAR_SCANNER_PYTHON'
  | 'SONAR_SCANNER_CLI';

export interface SonarVersionMetadata {
  id: string;
  productName: 'MqrBridge Community Build' | 'SonarScanner CLI';
  version: string;
  buildNumber: string;
  releaseDate: string;
  architecture: string;
  operatingSystem: string;
  downloadUrl: string;
  officialPortalUrl: string;
  releaseNotesUrl: string;
  sizeBytes: number;
  officialSha256: string | null;
  calculatedSha256: string | null;
  checksumSource: 'OFFICIAL_SONARSOURCE_SHA256' | 'LOCAL_COMPUTED_ONLY';
  validationResult: 'VALIDATED_MATCH' | 'HASH_MISMATCH' | 'METADATA_VERIFIED_PENDING_BINARY' | 'NOT_DOWNLOADED';
  minimumRequirements: {
    javaVersion: string;
    minRamMb: number;
    minCpuCores: number;
    minDiskGb: number;
    maxMapCount: number;
    fileMax: number;
  };
  checkedAt: string;
}

export interface SonarInstallationRecord {
  id: string;
  productName: string;
  version: string;
  installDirectory: string;
  operatingSystem: string;
  architecture: string;
  downloadOriginUrl: string;
  installedAt: string | null;
  archiveSizeBytes: number;
  calculatedSha256: string | null;
  officialSha256: string | null;
  validationStatus: 'VALIDATED' | 'NOT_INSTALLED_IN_CONTAINER' | 'CHECKSUM_FAILED' | 'READY_ON_HOST';
  hostCompatibility: {
    internetAccess: boolean;
    officialDownloadReachable: boolean;
    processExecutionAllowed: boolean;
    serviceInstallationAllowed: boolean;
    filePersistenceAllowed: boolean;
    javaRuntimeAvailable: boolean;
    javaVersionDetected: string | null;
    ramAvailableMb: number;
    cpuCoresDetected: number;
    diskFreeGb: number;
    vmMaxMapCountSufficient: boolean;
    canRunLocalServerInCurrentEnv: boolean;
    blockingReasons: string[];
    hostExecutionInstructions: string[];
  };
  scriptsGenerated: {
    windowsPowerShell: string;
    linuxBash: string;
    verificationScript: string;
  };
}

export interface SonarInstanceRecord {
  id: string;
  name: string;
  mode: SonarInstallationMode;
  serverUrl: string;
  port: number;
  organizationKey?: string;
  hasTokenConfigured: boolean;
  maskedToken: string;
  tokenExpiresAt: string | null;
  connectionState: SonarConnectionState;
  version: string | null;
  edition: 'Community Build' | 'MqrBridge Cloud' | 'Developer/Enterprise (Não utilizado)' | null;
  apiCompatibility: 'WEB_API_V2_AND_V1' | 'WEB_API_V1_LEGACY' | 'UNSUPPORTED' | 'UNKNOWN';
  lastVerifiedAt: string | null;
  lastErrorMessage: string | null;
  permissionsVerified: {
    browse: boolean;
    executeAnalysis: boolean;
    administerQualityGates: boolean;
    provisioning: boolean;
  };
}

export interface SonarScannerRecord {
  id: string;
  scannerType: SonarScannerType;
  displayName: string;
  version: string;
  targetEcosystem: string;
  binaryDetected: boolean;
  executablePath: string;
  downloadUrl: string;
  officialSha256: string;
  cachedInToolsDir: boolean;
  lastUsedAt: string | null;
}

export interface SonarProjectRecord {
  id: string;
  instanceId: string;
  softwareId: string;
  softwareName: string;
  softwareRole: 'SOFTWARE_A' | 'SOFTWARE_B';
  projectKey: string;
  projectName: string;
  branch: string;
  commitHash: string;
  softwareVersion: string;
  scmFullCloneAvailable: boolean;
  scmLimitationWarning: string | null;
  qualityProfileKey: string;
  qualityProfileName: string;
  qualityGateName: string;
  scannerSelected: SonarScannerType;
  scannerPropertiesUsed: Record<string, string>;
  exclusionReasonsRecorded: string[];
  createdAt: string;
  lastAnalysisAt: string | null;
}

export type SonarSyncExecutionState =
  | 'NOT_CONNECTED'
  | 'NOT_CONFIGURED'
  | 'SCANNER_NOT_FOUND'
  | 'SOURCE_DIRECTORY_INVALID'
  | 'SCANNER_NOT_EXECUTED'
  | 'SCANNER_FAILED'
  | 'REPORT_TASK_MISSING'
  | 'COMPUTE_ENGINE_PENDING'
  | 'COMPUTE_ENGINE_FAILED'
  | 'ANALYSIS_SUCCESS'
  | 'RESULTS_IMPORTED'
  | 'ANALYSIS_PARTIAL'
  | 'CACHED_REUSED';

export interface SonarTaskRecord {
  id: string;
  executionId: string;
  ceTaskId: string | null;
  instanceId: string;
  projectKey: string;
  softwareId: string;
  status: 'PENDING' | 'IN_PROGRESS' | 'SUCCESS' | 'FAILED' | 'CANCELED' | 'NOT_EXECUTED';
  submittedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  executionTimeMs: number;
  pollAttempts: number;
  backoffStrategy: string;
  errorCode: string | null;
  errorMessage: string | null;
  analysisId: string | null;
  evidenceSha256: string;
}

export type SonarStandardMeasurementState =
  | 'MEASURED'
  | 'NOT_MEASURED'
  | 'NOT_COMPUTED'
  | 'NOT_SUPPORTED'
  | 'API_ERROR'
  | 'PARTIAL'
  | 'INCONCLUSIVE'
  | 'FAILED';

export type SonarRatingGrade = 'A' | 'B' | 'C' | 'D' | 'E' | 'NOT_MEASURED';

export type SonarQualityModelMode = 'MQR' | 'STANDARD_EXPERIENCE' | 'HYBRID';

export interface SonarNormalizedMetricItem {
  originalKey: string;
  originalName: string;
  normalizedName: string;
  qualityModel: 'MQR' | 'STANDARD';
  sourceVersion: string;
  rawValue: string | null;
  numericValue: number | null;
  ratingValue: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  availabilityState: SonarStandardMeasurementState;
  unit: 'COUNT' | 'PERCENT' | 'RATING' | 'MINUTES' | 'LINES' | 'RATIO' | 'STATUS';
  scope: 'OVERALL_CODE' | 'NEW_CODE';
}

export interface SonarOverallCodeMetrics {
  bugs: number | null;
  vulnerabilities: number | null;
  codeSmells: number | null;
  securityHotspots: number | null;
  securityHotspotsReviewedPercent: number | null;
  reliabilityRating: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  securityRating: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  maintainabilityRating: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  securityReviewRating: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  coveragePercent: number | null;
  lineCoveragePercent: number | null;
  branchCoveragePercent: number | null;
  conditionCoveragePercent: number | null;
  linesToCover: number | null;
  uncoveredLines: number | null;
  conditionsToCover: number | null;
  uncoveredConditions: number | null;
  coveredConditions: number | null;
  duplicatedLinesDensityPercent: number | null;
  duplicatedLines: number | null;
  duplicatedBlocks: number | null;
  technicalDebtMinutes: number | null;
  cyclomaticComplexity: number | null;
  cognitiveComplexity: number | null;
  ncloc: number | null;
  softwareQualityReliabilityIssues?: number | null;
  softwareQualitySecurityIssues?: number | null;
  softwareQualityMaintainabilityIssues?: number | null;
}

export interface SonarNewCodeMetrics {
  definitionType:
    | 'PREVIOUS_VERSION'
    | 'NUMBER_OF_DAYS'
    | 'SPECIFIC_VERSION'
    | 'SPECIFIC_DATE'
    | 'PULL_REQUEST'
    | 'REFERENCE_BRANCH'
    | 'UNKNOWN';
  definitionValue: string | null;
  periodDate: string | null;
  scmLimitationNote: string | null;
  newBugs: number | null;
  newVulnerabilities: number | null;
  newCodeSmells: number | null;
  newSecurityHotspots: number | null;
  newSecurityHotspotsReviewedPercent: number | null;
  newReliabilityRating: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  newSecurityRating: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  newMaintainabilityRating: 'A' | 'B' | 'C' | 'D' | 'E' | null;
  newCoveragePercent: number | null;
  newLinesToCover: number | null;
  newUncoveredLines: number | null;
  newConditionsToCover: number | null;
  newUncoveredConditions: number | null;
  newCoveredConditions: number | null;
  newDuplicatedLinesDensityPercent: number | null;
  newLines: number | null;
  newTechnicalDebtMinutes: number | null;
}

export interface SonarHotspotsBreakdown {
  totalIdentified: number | null;
  reviewedCount: number | null;
  unreviewedCount: number | null;
  reviewedSafeCount: number | null;
  reviewedVulnerableCount: number | null;
  reviewedFixedCount: number | null;
  acceptedRiskCount: number | null;
  reviewPercent: number | null;
  measurementState: SonarStandardMeasurementState;
}

export interface SonarPaginationSummary {
  endpoint?: string;
  status?: 'COMPLETE' | 'PARTIAL' | 'FAILED' | 'NOT_AVAILABLE';
  completeness?: 'COMPLETE' | 'PARTIAL' | 'FAILED' | 'NOT_AVAILABLE';
  state?: 'COMPLETE' | 'PARTIAL' | 'FAILED' | 'NOT_AVAILABLE';
  totalExpected: number | null;
  totalReceived: number;
  pendingCount: number | null;
  totalReported?: number;
  fetchedRecords?: number;
  hitSonarSearchLimit10k?: boolean;
  pagesFetched: number;
  pageSize: number;
  errorMessage?: string | null;
}

export interface SonarMeasuresRecord {
  id: string;
  analysisId: string;
  projectKey: string;
  softwareId: string;
  softwareName: string;
  commitHash: string;
  measuredAt: string;
  measurementState?: SonarStandardMeasurementState;
  qualityModel?: SonarQualityModelMode;
  metricStates?: Record<string, SonarStandardMeasurementState>;
  normalizedMetrics?: SonarNormalizedMetricItem[];
  overallCode?: SonarOverallCodeMetrics;
  newCode?: SonarNewCodeMetrics;
  metrics: {
    bugs: number | null;
    vulnerabilities: number | null;
    securityHotspots: number | null;
    securityHotspotsReviewedPercent: number | null;
    codeSmells: number | null;
    cyclomaticComplexity: number | null;
    cognitiveComplexity: number | null;
    duplicatedLinesDensityPercent: number | null;
    duplicatedBlocks: number | null;
    duplicatedLines: number | null;
    ncloc: number | null;
    technicalDebtMinutes: number | null;
    maintainabilityRating: SonarRatingGrade;
    reliabilityRating: SonarRatingGrade;
    securityRating: SonarRatingGrade;
    securityReviewRating?: SonarRatingGrade;
    coveragePercent: number | null;
    lineCoveragePercent?: number | null;
    branchCoveragePercent?: number | null;
    conditionCoveragePercent?: number | null;
    linesToCover: number | null;
    uncoveredLines: number | null;
    conditionsToCover: number | null;
    uncoveredConditions?: number | null;
    coveredConditions?: number | null;
    newCodeCoveragePercent: number | null;
    coverageReportSource: string;
    coverageMeasurementState?: SonarStandardMeasurementState;
  };
  rawApiResponseHash: string;
}

export interface SonarIssueRecord {
  id: string;
  issueKey: string;
  analysisId: string;
  projectKey: string;
  softwareId: string;
  softwareName: string;
  type: 'BUG' | 'VULNERABILITY' | 'CODE_SMELL' | 'SECURITY_HOTSPOT';
  severity: 'BLOCKER' | 'CRITICAL' | 'MAJOR' | 'MINOR' | 'INFO';
  ruleKey: string;
  ruleName: string;
  isExternalImportedRule: boolean;
  externalOriginTool: string | null;
  externalOriginVersion: string | null;
  originalRuleId: string;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  filePath: string;
  lineNumber: number;
  message: string;
  effortMinutes: number;
  remediationGuidance: string;
  hotspotReviewStatus?: 'TO_REVIEW' | 'REVIEWED_SAFE' | 'REVIEWED_FIXED' | 'REVIEWED_ACKNOWLEDGED' | 'REVIEWED_VULNERABLE';
  hotspotResolution?: 'FIXED' | 'SAFE' | 'ACKNOWLEDGED' | null;
  hotspotStatus?: 'TO_REVIEW' | 'REVIEWED';
  cleanCodeAttribute?: string;
  impacts?: Array<{ softwareQuality: 'SECURITY' | 'RELIABILITY' | 'MAINTAINABILITY'; severity: 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | 'BLOCKER' }>;
  evidenceSnippet: string;
  evidenceSha256: string;
}

export interface SonarQualityGateCondition {
  metricKey: string;
  metricLabel: string;
  scope?: 'NEW_CODE' | 'OVERALL_CODE';
  comparator: 'GT' | 'LT' | 'EQ' | 'NE';
  errorThreshold: string;
  actualValue: string;
  status: 'OK' | 'ERROR' | 'WARN' | 'NONE' | 'NOT_COMPUTED';
  reasonText?: string;
}

export interface SonarQualityGateRecord {
  id: string;
  gateId?: string | null;
  analysisId: string;
  projectKey: string;
  softwareId: string;
  softwareName: string;
  gateName: string;
  gateNameVerified?: boolean;
  status: 'OK' | 'ERROR' | 'WARN' | 'NONE' | 'NOT_COMPUTED' | 'API_ERROR';
  availabilityState?: SonarStandardMeasurementState;
  displayLabel:
    | 'APROVADO'
    | 'REPROVADO'
    | 'ALERTA'
    | 'NÃO AVALIADO'
    | 'NÃO CALCULADO'
    | 'NÃO COMPUTADO'
    | 'ERRO DE API';
  fudgeFactorStatus?: 'APPLIED_SHORT_CHANGESET' | 'NOT_APPLIED' | 'UNKNOWN';
  fudgeFactorExplanation?: string;
  explanationSummary?: string;
  conditionsMetCount: number;
  conditionsFailedCount: number;
  conditionsNotComputedCount?: number;
  failedMetrics: string[];
  conditions: SonarQualityGateCondition[];
  evaluatedAt: string;
}

export type SonarProfileVerificationState =
  | 'VERIFIED_SONAR_WAY'
  | 'VERIFIED_CUSTOM'
  | 'NOT_VERIFIED'
  | 'NOT_QUERIED'
  | 'API_ERROR';

export interface SonarQualityProfileRecord {
  id: string;
  key: string;
  name: string;
  language: string;
  activeRulesCount: number | null;
  isDefault: boolean;
  isBuiltIn?: boolean;
  updatedAt: string | null;
  origin?: 'SONAR_API_VERIFIED' | 'UNVERIFIED_DEFAULT';
  verificationState?: SonarProfileVerificationState;
  rulesSignature?: string | null;
}

export interface SonarAnalysisRecord {
  id: string;
  runId: string;
  instanceId: string;
  projectId?: string;
  projectKey: string;
  softwareId: string;
  softwareName: string;
  softwareVersion: string;
  commitHash: string;
  scannerUsed: SonarScannerType | string;
  scannerVersion: string;
  sonarVersion: string;
  qualityProfileName: string;
  qualityProfileVerificationState?: SonarProfileVerificationState;
  qualityProfileVerification?: {
    profileName: string;
    profileKey: string;
    language: string;
    isBuiltIn: boolean;
    isDefault: boolean;
    verificationState: SonarProfileVerificationState;
  };
  qualityModelMode?: SonarQualityModelMode;
  qualityGateStatus: 'OK' | 'ERROR' | 'WARN' | 'NONE' | 'NOT_COMPUTED' | 'API_ERROR';
  startedAt: string;
  completedAt: string;
  status: 'COMPLETED' | 'COMPLETED_WITH_WARNINGS' | 'PARTIAL' | 'FAILED' | 'CACHED_REUSED';
  sonarExecutionState?: SonarSyncExecutionState;
  isContractTestInstance?: boolean;
  cacheHit: boolean;
  cacheKeySha256: string;
  measuresId: string;
  qualityGateId: string;
  issuesCount: number;
  externalIssuesImportedCount: number;
  issuesPagination?: SonarPaginationSummary;
  hotspotsPagination?: SonarPaginationSummary;
  hotspotsBreakdown?: SonarHotspotsBreakdown;
  intermediateWarnings?: string[];
  evidenceSha256: string;
}

export type BackendConnectivityState =
  | 'STARTING'
  | 'ONLINE'
  | 'OFFLINE'
  | 'AUTH_REQUIRED'
  | 'API_ERROR'
  | 'RECOVERING'
  | 'STOPPING';

export interface SonarExecutionLogRecord {
  id: string;
  timestamp: string;
  component: 'SONAR_SERVER' | 'SONAR_SCANNER' | 'SONAR_WEB_API' | 'SONAR_CLOUD' | 'LIFECYCLE_MANAGER' | 'GITAR_AI';
  level: 'INFO' | 'WARN' | 'ERROR';
  action: string;
  message: string;
  redactedTokenSafe: boolean;
}

// Gitar AI Integration Types (Section 9)
export type GitarConnectionState =
  | 'NOT_CONFIGURED'
  | 'CONNECTING'
  | 'CONNECTED'
  | 'AUTH_FAILED'
  | 'PROVIDER_UNAVAILABLE'
  | 'ERROR';

export type GitProviderType = 'GITHUB' | 'GITLAB' | 'BITBUCKET' | 'AZURE_DEVOPS';

export interface GitarIntegrationRecord {
  id: string;
  connectionState: GitarConnectionState;
  gitProvider: GitProviderType;
  apiBaseUrl: string;
  hasApiToken: boolean;
  maskedToken: string;
  explicitExternalCodeConsent: boolean;
  authorizedRepositories: string[];
  ciIntegrationsEnabled: Array<'GitHub Actions' | 'GitLab CI' | 'Bitbucket Pipelines' | 'Azure Pipelines'>;
  safetyPolicies: {
    allowDirectModificationOfOriginalFiles: false;
    autoApplyFixes: boolean;
    autoApprovePr: boolean;
    autoMergePr: boolean;
    isolatedWorkingBranchPrefix: string;
    requireHumanApprovalBeforeApply: true;
    reRunTestsAfterApprovedFix: true;
  };
  lastHealthCheckAt: string | null;
  lastErrorMessage: string | null;
}

export interface GitarReviewFinding {
  id: string;
  softwareId: string;
  softwareName: string;
  repository: string;
  pullRequestNumber: number;
  branchName: string;
  originalCommitHash: string;
  category: 'BUG' | 'SECURITY' | 'PERFORMANCE' | 'QUALITY' | 'CI_FAILURE' | 'CROSS_REPO_IMPACT';
  severity: SeverityLevel;
  title: string;
  description: string;
  filePath: string;
  lineNumber: number;
  originMethodology: 'GITAR_AST_PR_AGENT' | 'GITAR_CI_LOG_CORRELATOR';
  deduplicatedWithSonarIssueKey: string | null;
  proposedFix: {
    patchId: string;
    isolatedBranch: string;
    explanation: string;
    beforeSnippet: string;
    afterSnippet: string;
    humanApprovalStatus:
      | 'PENDING_HUMAN_APPROVAL'
      | 'APPROVED_BY_HUMAN'
      | 'REJECTED_BY_HUMAN'
      | 'VERIFIED_RESOLVED'
      | 'PERSISTENT_FAILURE';
    approvedBy: string | null;
    approvedAt: string | null;
    retestExecuted: boolean;
    retestResultSummary: string | null;
  } | null;
  createdAt: string;
  evidenceSha256: string;
}

export interface GitarCiFailureRecord {
  id: string;
  softwareId: string;
  softwareName: string;
  repository: string;
  pipelineId: string;
  ciPlatform: 'GitHub Actions' | 'GitLab CI' | 'Bitbucket Pipelines' | 'Azure Pipelines';
  branch: string;
  commitHash: string;
  failedStage: string;
  rootCauseSummary: string;
  correlatedFilePath: string;
  remediationSuggested: string;
  status: 'DIAGNOSED' | 'FIX_PROPOSED_IN_ISOLATED_BRANCH' | 'VERIFIED_PASSING' | 'PERSISTENT_FAILURE';
  detectedAt: string;
}

export interface SonarABComparisonResult {
  comparisonId: string;
  comparedAt: string;
  equivalenceVerified: boolean;
  equivalenceNotes: string[];
  sharedConditions: {
    sonarVersion: string;
    scannerVersion: string;
    qualityProfile: string;
    qualityGate: string;
    coverageCriteria: string;
    newCodeDefinition: string;
    executionOrder: 'SEQUENTIAL_SHARED_INSTANCE';
  };
  softwareA: {
    project: SonarProjectRecord;
    measures: SonarMeasuresRecord['metrics'];
    qualityGate: SonarQualityGateRecord;
    nativeSonarScore: number | null; // 0.00 - 5.00 derived strictly from Sonar ratings, or null when unmeasured
    benchmarkCompositeScore: number; // 0.00 - 5.00 calculated by Benchmark Analyzer
    externalIssuesCount: number;
    nativeIssuesCount: number;
  };
  softwareB: {
    project: SonarProjectRecord;
    measures: SonarMeasuresRecord['metrics'];
    qualityGate: SonarQualityGateRecord;
    nativeSonarScore: number | null;
    benchmarkCompositeScore: number;
    externalIssuesCount: number;
    nativeIssuesCount: number;
  };
  indicatorClassification: Array<{
    metricKey: string;
    label: string;
    sourceType: 'MQR_BRIDGE_NATIVE' | 'BENCHMARK_CALCULATED' | 'EXTERNAL_TEST_REPORT_IMPORTED';
    softwareAValue: string | number;
    softwareBValue: string | number;
    betterSoftware: 'SOFTWARE_A' | 'SOFTWARE_B' | 'TIE' | 'NOT_COLLECTED';
  }>;
}

export interface IntegrationTestStepResult {
  stepNumber: number;
  name: string;
  category: 'CORE_PIPELINE' | 'FAULT_INJECTION' | 'GITAR_VALIDATION';
  status: 'PASSED' | 'SKIPPED_HOST_DEPENDENT' | 'EXPECTED_ERROR_HANDLED' | 'FAILED';
  stateProduced: string;
  durationMs: number;
  evidenceSummary: string;
  sha256: string;
}

export interface ResourceOptimizationReport {
  measuredAt: string;
  beforeOptimization: {
    startupTimeMs: number;
    frontendBundleSizeKb: number;
    frontendInitialChunkKb: number;
    frontendChunksCount: number;
    buildTimeMs: number;
    initialPageApiRequestsCount: number;
    initialPayloadSizeKb: number;
    backendMemoryRssMb: number;
    backendHeapUsedMb: number;
    cpuIdlePercent: number;
    cpuDuringAnalysisPercent: number;
    activeProcessesCount: number;
    diskUsageKb: number;
    cacheSizeKb: number;
    benchmarkExecutionTimeMs: number;
  };
  afterOptimization: {
    startupTimeMs: number;
    frontendBundleSizeKb: number;
    frontendInitialChunkKb: number;
    frontendChunksCount: number;
    buildTimeMs: number;
    initialPageApiRequestsCount: number;
    initialPayloadSizeKb: number;
    backendMemoryRssMb: number;
    backendHeapUsedMb: number;
    cpuIdlePercent: number;
    cpuDuringAnalysisPercent: number;
    activeProcessesCount: number;
    diskUsageKb: number;
    cacheSizeKb: number;
    benchmarkExecutionTimeMs: number;
    cacheHitTimeMs: number;
  };
  externalToolsSeparation: {
    mainAppMemoryRssMb: number;
    sonarServerLocalProcessRunning: boolean;
    sonarServerMemoryMb: number;
    activeScannersMemoryMb: number;
    idleAutoShutdownMinutes: number;
    maxConcurrentSonarAnalyses: number;
  };
  uncollectedMetricsNotes: string[];
}

export interface SonarAndToolsDatabaseBundle {
  sonar_instances: SonarInstanceRecord[];
  sonar_installations: SonarInstallationRecord[];
  sonar_versions: SonarVersionMetadata[];
  sonar_scanners: SonarScannerRecord[];
  sonar_projects: SonarProjectRecord[];
  sonar_analyses: SonarAnalysisRecord[];
  sonar_tasks: SonarTaskRecord[];
  sonar_issues: SonarIssueRecord[];
  sonar_measures: SonarMeasuresRecord[];
  sonar_quality_gates: SonarQualityGateRecord[];
  sonar_quality_profiles: SonarQualityProfileRecord[];
  sonar_integrations: {
    vscodeConnectedMode: {
      configured: boolean;
      extensionDetected: boolean;
      bindingMode: 'COMMUNITY_BUILD' | 'SERVER' | 'CLOUD' | 'NOT_BOUND';
      sharedQualityProfileKey: string;
      generatedSettingsJson: string;
    };
    externalToolsSupported: Array<{
      toolId: string;
      toolName: string;
      sarifSupported: boolean;
      sonarPropertyKey: string;
      importedIssuesCount: number;
    }>;
  };
  sonar_execution_logs: SonarExecutionLogRecord[];
  gitar_integration: GitarIntegrationRecord;
  gitar_reviews: GitarReviewFinding[];
  gitar_ci_failures: GitarCiFailureRecord[];
  ab_comparisons: SonarABComparisonResult[];
  integration_test_results: IntegrationTestStepResult[];
  optimization_report: ResourceOptimizationReport;
}

export type SonarTokenStatusLabel =
  | 'VALID_ACTIVE'
  | 'EXPIRING_SOON'
  | 'EXPIRED'
  | 'NO_EXPIRATION'
  | 'INVALID_TOKEN'
  | 'NOT_CONFIGURED';

export interface SavedSonarProjectProfile {
  id: string;
  name: string;
  platform: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER';
  serverUrl: string;
  organization: string;
  projectKey: string;
  encryptedToken?: string;
  maskedToken: string;
  hasToken: boolean;
  tokenCreatedAt: string;
  tokenExpiresAt: string | null;
  tokenValidityDaysPolicy: 30 | 60 | 90 | 'NO_EXPIRATION' | 'CUSTOM';
  lastVerifiedAt: string | null;
  lastVerificationStatus: 'VALID' | 'EXPIRED' | 'INVALID' | 'UNCHECKED';
  lastExportedAt: string | null;
  lastExportedIssuesCount: number | null;
}

export interface SonarTokenVerificationResult {
  valid: boolean;
  tokenExpiresAt: string | null;
  remainingDays: number | null;
  remainingHours: number | null;
  statusLabel: SonarTokenStatusLabel;
  message: string;
}

// ============================================================================
// FORMAL VERACITY, PROVENANCE, SBOM/SCA, REFERENCE INTELLIGENCE & GOLDEN TYPES
// ============================================================================

export type MetricMeasurementState =
  | 'MEASURED'
  | 'STATIC_DERIVED'
  | 'IMPORTED'
  | 'INFERRED'
  | 'NOT_MEASURED'
  | 'UNAVAILABLE'
  | 'NOT_APPLICABLE'
  | 'FAILED'
  | 'INCONCLUSIVE';

export interface MetricProvenanceRecord {
  metricKey: string;
  value: number | string | boolean | null;
  state: MetricMeasurementState | 'PARTIAL';
  origin: string;
  method: string;
  toolName: string;
  toolVersion: string;
  measuredAt: string;
  scope: string;
  evidenceFile?: string | null;
  evidenceHash?: string | null;
  notes?: string | null;
}

export type SbomLicenseProvenance =
  | 'LOCKFILE_DECLARED'
  | 'MANIFEST_DECLARED'
  | 'NODE_MODULES_DECLARED'
  | 'KNOWN_ECOSYSTEM_REGISTRY'
  | 'UNVERIFIED';

export interface SbomComponentRecord {
  bomRef: string;
  name: string;
  version: string;
  purl: string;
  ecosystem: 'npm' | 'pypi' | 'maven' | 'golang' | 'cargo' | 'nuget' | 'generic';
  license: string;
  licenseProvenance?: SbomLicenseProvenance;
  dependencyScope: 'DIRECT' | 'TRANSITIVE' | 'DEV' | 'OPTIONAL' | 'UNKNOWN';
  dependencyPath?: string;
  versionResolutionState?: 'RESOLVED_LOCKED' | 'DECLARED_RANGE' | 'UNRESOLVED';
  manifestFile: string;
  sha256?: string | null;
}

export interface SbomSignatureRecord {
  algorithm: 'HMAC-SHA256' | 'HMAC-SHA256+ED25519';
  signedAt: string;
  payloadSha256: string;
  hmacSignature: string;
  signingKeyId: string;
  ed25519Signature?: string;
  ed25519PublicKeyPem?: string;
  ed25519KeyId?: string;
}

export interface SbomDocumentBundle {
  softwareId: string;
  softwareName: string;
  softwareVersion: string;
  generatedAt: string;
  sourceMethod: 'LOCKFILE_AND_MANIFEST_PARSER' | 'SYFT_CLI' | 'TRIVY_CLI';
  componentsCount: number;
  directCount: number;
  transitiveCount: number;
  devCount?: number;
  optionalCount?: number;
  unresolvedDependenciesCount?: number;
  unknownLicenseCount?: number;
  transitiveCoverageComplete?: boolean;
  lockfilesDetected?: string[];
  supportedFormats?: Array<'cyclonedx-1.5' | 'cyclonedx-1.7' | 'spdx-2.3' | 'spdx-3.0'>;
  structuralValidation?: {
    cyclonedxValid: boolean;
    spdxValid: boolean;
    cyclonedx17Valid?: boolean;
    spdx30Valid?: boolean;
    schemaVersionValidated?: string[];
    errors: string[];
  };
  components: SbomComponentRecord[];
  cyclonedx15Json: Record<string, unknown>;
  cyclonedx17Json?: Record<string, unknown>;
  spdx23Json: Record<string, unknown>;
  spdx30Json?: Record<string, unknown>;
  cyclonedxSha256: string;
  cyclonedx17Sha256?: string;
  spdxSha256: string;
  spdx30Sha256?: string;
  deterministicMode?: boolean;
  signature?: SbomSignatureRecord;
}

export interface ScaVulnerabilityCorrelation {
  id: string;
  softwareId: string;
  packageName: string;
  installedVersion: string;
  ecosystem: SbomComponentRecord['ecosystem'];
  dependencyScope: SbomComponentRecord['dependencyScope'];
  license: string;
  cveId: string | null;
  ghsaId: string | null;
  cweIds: string[];
  cvssScore: number | null;
  epssScore: number | null;
  epssPercentile: number | null;
  cisaKev: boolean;
  affectedVersionRange: string;
  fixedVersion: string | null;
  severity: 'BLOCKER' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  dbSource: 'OSV.dev' | 'NVD' | 'FIRST_EPSS' | 'CISA_KEV' | 'GRYPE_DB' | 'OSV_SCANNER' | 'TRIVY_DB';
  dbVersion: string;
  dbSnapshotAt: string;
  summary: string;
  evidenceSha256: string;
}

export type ReferenceSourceKey =
  | 'MQR_BRIDGE_SERVER'
  | 'MQR_BRIDGE_CLOUD'
  | 'OWASP_BENCHMARK'
  | 'OSV_DEV'
  | 'NVD_NIST'
  | 'FIRST_EPSS'
  | 'CISA_KEV'
  | 'MITRE_CWE'
  | 'PUBLIC_REPOS_VERSIONED'
  | 'INTERNAL_HISTORY';

export type ReferenceFreshnessState =
  | 'FRESH'
  | 'CACHED_VALID'
  | 'STALE'
  | 'UNAVAILABLE_USING_CACHED'
  | 'UNAVAILABLE_NO_CACHE'
  | 'FAILED';

export interface ReferenceSnapshotRecord {
  id: string;
  sourceKey: ReferenceSourceKey;
  sourceName: string;
  version: string;
  fetchedAt: string;
  originUrl: string;
  license: string;
  sha256: string;
  etag?: string | null;
  recordsCount: number;
  rulesIncluded: string[];
  toolsReferenced: string[];
  environmentTag: string;
  freshnessStatus: ReferenceFreshnessState;
  ttlHours: number;
  isOfflineFallback: boolean;
  lastError?: string | null;
  payloadSummary: Record<string, unknown>;
}

export interface BenchmarkMatchDecision {
  matchId: string;
  mode:
    | 'INDIVIDUAL'
    | 'AB_SOFTWARE'
    | 'VS_MQR_BRIDGE'
    | 'VS_PUBLIC_REFERENCE'
    | 'VS_INTERNAL_HISTORY';
  comparisonModality?: 'SAME_ENGINE' | 'CROSS_TOOL';
  comparabilityClassification?:
    | 'STRICTLY_COMPARABLE'
    | 'QUALIFIED_COMPARISON'
    | 'NOT_COMPARABLE';
  comparable: boolean;
  canDeclareOfficialWinner: boolean;
  compatibilityScorePercent: number;
  checks: Array<{
    criterion:
      | 'LANGUAGES'
      | 'FRAMEWORKS'
      | 'DOMAIN'
      | 'SCOPE'
      | 'COMMIT_BASELINE'
      | 'ENGINE_VERSIONS'
      | 'QUALITY_PROFILES'
      | 'QUALITY_GATES'
      | 'AVAILABLE_REPORTS'
      | 'EXECUTION_ENVIRONMENT'
      | 'TEST_COVERAGE';
    passed: boolean;
    severity: 'BLOCKING' | 'WARNING' | 'INFO';
    detail: string;
  }>;
  blockingReasons: string[];
  warnings: string[];
  qualifications?: string[];
  comparabilityManifests?: Record<string, ComparabilityManifest>;
}

export type GoldenDatasetRole = 'DEVELOPMENT' | 'REGRESSION' | 'INTERNAL_HOLDOUT';

export type GoldenDatasetOriginLabel =
  | 'WINHOOD_INTERNAL_DEVELOPMENT_CORPUS'
  | 'WINHOOD_INTERNAL_REGRESSION_CORPUS'
  | 'WINHOOD_INTERNAL_HOLDOUT_CORPUS'
  | 'WINHOOD_INTERNAL_CALIBRATION_CORPUS'
  | 'OWASP_BENCHMARK_OFFICIAL';

export interface GoldenValidationCaseResult {
  caseId: string;
  title: string;
  language: 'TypeScript' | 'JavaScript' | 'Python' | 'Java' | 'C#' | 'Go' | 'Rust' | 'SQL';
  category: string;
  cwe: string;
  datasetRole?: GoldenDatasetRole;
  origin?: string;
  license?: string;
  contentSha256?: string;
  contentHashVerified?: boolean;
  expectedVulnerable: boolean;
  detectedVulnerable: boolean | null;
  classification: 'TP' | 'FP' | 'TN' | 'FN' | 'INCONCLUSIVE';
  durationMs: number;
  detectedRules: string[];
}

export interface WilsonConfidenceInterval95 {
  pointEstimate: number | null;
  lower: number | null;
  upper: number | null;
  sampleSize: number;
}

export interface StatisticalAggregateMetrics {
  precision: number | null;
  recall: number | null;
  f1Score: number | null;
  truePositiveRate: number | null;
  trueNegativeRate: number | null;
  falsePositiveRate: number | null;
  falseNegativeRate: number | null;
  evaluatedStrataCount?: number;
}

export interface GoldenValidationSuiteReport {
  validationId: string;
  executedAt: string;
  engineVersion: string;
  datasetVersion: string;
  datasetRole: GoldenDatasetRole;
  datasetOriginLabel: GoldenDatasetOriginLabel;
  datasetSha256: string;
  datasetIntegrityVerified: boolean;
  integrityErrors: string[];
  declaredLanguagesTotal: number;
  languagesRepresented: string[];
  missingDeclaredLanguages: string[];
  lowSampleThreshold: number;
  sampleWarning: string | null;
  totalCases: number;
  inconclusiveCases: number;
  truePositives: number;
  falsePositives: number;
  trueNegatives: number;
  falseNegatives: number;
  precision: number | null;
  recall: number | null;
  f1Score: number | null;
  truePositiveRate?: number | null;
  trueNegativeRate?: number | null;
  falsePositiveRate: number | null;
  falseNegativeRate: number | null;
  confidenceIntervals95?: {
    precision: WilsonConfidenceInterval95;
    recall: WilsonConfidenceInterval95;
    truePositiveRate: WilsonConfidenceInterval95;
    trueNegativeRate: WilsonConfidenceInterval95;
    falsePositiveRate: WilsonConfidenceInterval95;
    falseNegativeRate: WilsonConfidenceInterval95;
  };
  macroAverages?: {
    byLanguage: StatisticalAggregateMetrics;
    byCategory: StatisticalAggregateMetrics;
  };
  microAverages?: StatisticalAggregateMetrics;
  holdoutValidationSummary?: {
    datasetVersion: string;
    datasetRole: 'INTERNAL_HOLDOUT';
    datasetOriginLabel: 'WINHOOD_INTERNAL_HOLDOUT_CORPUS';
    totalCases: number;
    inconclusiveCases: number;
    truePositives: number;
    falsePositives: number;
    trueNegatives: number;
    falseNegatives: number;
    precision: number | null;
    recall: number | null;
    f1Score: number | null;
    falsePositiveRate: number | null;
    falseNegativeRate: number | null;
    languagesRepresented: string[];
    missingDeclaredLanguages: string[];
  };
  totalDurationMs: number;
  memoryDeltaMb: number;
  limitations: string[];
  byLanguage: Record<
    string,
    {
      cases: number;
      inconclusiveCases: number;
      tp: number;
      fp: number;
      tn: number;
      fn: number;
      precision: number | null;
      recall: number | null;
      f1Score: number | null;
      tpr?: number | null;
      tnr?: number | null;
      fpr?: number | null;
      fnr?: number | null;
      precisionCi95?: WilsonConfidenceInterval95;
      recallCi95?: WilsonConfidenceInterval95;
      lowSampleWarning?: boolean;
    }
  >;
  byCategory: Record<
    string,
    {
      cases: number;
      inconclusiveCases: number;
      tp: number;
      fp: number;
      tn: number;
      fn: number;
      precision: number | null;
      recall: number | null;
      f1Score: number | null;
      tpr?: number | null;
      tnr?: number | null;
      fpr?: number | null;
      fnr?: number | null;
      precisionCi95?: WilsonConfidenceInterval95;
      recallCi95?: WilsonConfidenceInterval95;
      lowSampleWarning?: boolean;
    }
  >;
  cases: GoldenValidationCaseResult[];
  reportSha256: string;
}

export interface CoverageDimensionMetric {
  numerator: number | null;
  denominator: number | null;
  percent: number | null;
  state: MetricMeasurementState | 'PARTIAL';
  formula?: string;
  limitations?: string[];
  label?: string;
  detail?: string;
  sourceFormat?: string;
}

export interface MultiLayerCoverageBreakdown {
  ingestionCoverage?: CoverageDimensionMetric;
  analysisCoverage?: CoverageDimensionMetric;
  parsingCoverage?: CoverageDimensionMetric;
  languageCoverage?: CoverageDimensionMetric & {
    byLanguage?: Record<
      string,
      {
        filesCount: number;
        linesCount: number;
        parserKind: 'BABEL_AST' | 'STRUCTURAL_PARSER' | 'UNSUPPORTED';
      }
    >;
  };
  testCoverage?: CoverageDimensionMetric;
  ingestion?: CoverageDimensionMetric;
  analysis?: CoverageDimensionMetric;
  parsing?: CoverageDimensionMetric;
  language?: CoverageDimensionMetric & {
    byLanguage?: Record<string, unknown>;
  };
  test?: CoverageDimensionMetric;
}

export interface ParsedCoverageReportSummary {
  found: boolean;
  format: 'LCOV' | 'JACOCO_XML' | 'COBERTURA_XML' | 'ISTANBUL_JSON' | 'NONE';
  sourceFiles: string[];
  linesFound: number | null;
  linesHit: number | null;
  branchesFound: number | null;
  branchesHit: number | null;
  lineCoveragePercent: number | null;
  branchCoveragePercent: number | null;
  state: MetricMeasurementState | 'PARTIAL';
  evidenceHash: string | null;
  limitations?: string[];
  softwareId?: string;
  softwareVersion?: string;
}

export interface UnifiedExecutionRecord {
  id?: string;
  executionId?: string;
  runId: string;
  softwareId: string;
  sourceHash?: string;
  commitHash?: string;
  kind?: string;
  state?: string;
  isolationMode?: string;
  isolationState?: string;
  recoveryVerified?: boolean;
  executedAt?: string;
  durationMs?: number;
  summary?: string;
  evidenceHash?: string | null;
  metricsPayload?: Record<string, unknown>;
  toolId?: string;
  toolVersion?: string;
  executionStatus?: ToolLifecycleState;
  startedAt?: string;
  completedAt?: string;
  exitCode?: number | null;
  stdoutHash?: string;
  stderrHash?: string;
  artifactHashes?: Record<string, string>;
  metricProvenance?: MetricProvenanceRecord[];
  limitations?: string[];
}

export interface AuthorizedPerfTarget {
  id: string;
  label: string;
  origin: string;
  purpose: string;
  allowLocalhostInTest?: boolean;
  authorizedBy: string;
  createdAt: string;
}

export interface HostHardwareBenchmarkResult {
  benchmarkId: string;
  executedAt: string;
  hostSummary: {
    cpuModel: string;
    cpuCores: number;
    architecture: string;
    operatingSystem: string;
    kernelRelease: string;
    ramTotalMb: number;
    ramAvailableMb: number;
    diskFreeGb: number;
  };
  cpuBenchmark: {
    sha256OpsPerSec: number;
    matrixFlopsMflops: number;
    astParseOpsPerSec: number;
    p95LatencyMs: number;
    p99LatencyMs: number;
    singleCoreScore: number;
    multiCoreEstimatedScore: number;
  };
  memoryBenchmark: {
    bufferSizeMb: number;
    sequentialWriteMbPerSec: number;
    sequentialReadMbPerSec: number;
    allocationLatencyUs: number;
    memoryScore: number;
  };
  storageBenchmark: {
    testPayloadMb: number;
    sequentialWriteMbPerSec: number;
    sequentialReadMbPerSec: number;
    random4kIops: number;
    tempFileCleanedUp: boolean;
    storageScore: number;
  };
  overallHostScore: number;
  tier: 'S' | 'A' | 'B' | 'C';
  statisticalTelemetry: {
    warmupRoundsDiscarded: number;
    measuredRoundsCount: number;
    outliersFilteredCount: number;
    medianRoundMs: number;
    p95RoundMs: number;
    p99RoundMs: number;
    meanRoundMs: number;
    stdDevMs: number;
    iqrMs: number;
    coefficientOfVariationPercent: number;
    confidenceLevel: 'HIGH' | 'MODERATE' | 'LOW_NOISY_NEIGHBOR';
    roundSamplesMs: number[];
  };
  verificationSha256: string;
}





