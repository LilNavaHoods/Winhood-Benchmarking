import type { CodeExecutionFlowStep, SeverityLevel } from './benchmark';

export type ForensicEntrypointKind =
  | 'HTTP_ROUTE'
  | 'GRAPHQL_HANDLER'
  | 'CLI_COMMAND'
  | 'WEBSOCKET_LISTENER'
  | 'FILE_UPLOAD_PARSER';

export interface ForensicAttackEntrypoint {
  id: string;
  filePath: string;
  lineNumber: number;
  kind: ForensicEntrypointKind;
  framework: string;
  methodOrChannel: string;
  routeOrSymbol: string;
  snippet: string;
}

export type ForensicSinkKind =
  | 'SQL_NOSQL'
  | 'SHELL_PROCESS'
  | 'FILESYSTEM'
  | 'OUTBOUND_HTTP_SSRF'
  | 'DESERIALIZATION'
  | 'CRYPTO'
  | 'LLM_SDK';

export interface ForensicCriticalSink {
  id: string;
  filePath: string;
  lineNumber: number;
  kind: ForensicSinkKind;
  callee: string;
  enclosingFunction: string;
  snippet: string;
}

export interface ForensicConfirmedTaintPath {
  id: string;
  ruleId: string;
  title: string;
  cwe: string | null;
  severity: SeverityLevel;
  entrypointFile: string;
  entrypointLine: number;
  entrypointLabel: string;
  sinkFile: string;
  sinkLine: number;
  sinkLabel: string;
  snippet: string;
  steps: CodeExecutionFlowStep[];
}

export interface ForensicAttackSurfaceSection {
  entrypoints: ForensicAttackEntrypoint[];
  criticalSinks: ForensicCriticalSink[];
  confirmedPaths: ForensicConfirmedTaintPath[];
  summary: {
    entrypointsCount: number;
    criticalSinksCount: number;
    confirmedPathsCount: number;
  };
}

export interface ForensicModuleNode {
  filePath: string;
  language: string;
  loc: number;
  cyclomaticComplexity: number;
  cognitiveComplexity: number;
  fanIn: number;
  fanOut: number;
  instability: number;
  isGodFile: boolean;
  hotspotReasons: string[];
}

export interface ForensicDependencyEdge {
  from: string;
  to: string;
  importedSymbols: string[];
  lineNumber: number;
}

export interface ForensicCircularDependency {
  cycleId: string;
  nodes: string[];
  length: number;
}

export interface ForensicArchitectureSection {
  nodes: ForensicModuleNode[];
  edges: ForensicDependencyEdge[];
  circularDependencies: ForensicCircularDependency[];
  godFiles: ForensicModuleNode[];
  summary: {
    totalModules: number;
    totalEdges: number;
    circularDependenciesCount: number;
    godFilesCount: number;
    avgInstability: number;
  };
}

export type SqaleRatingLetter = 'A' | 'B' | 'C' | 'D' | 'E';

export interface ForensicDuplicatedBlock {
  blockId: string;
  language: string;
  calibrationMode: 'TOKENS_100_LINES_10' | 'JAVA_STATEMENTS_10';
  fileA: string;
  startLineA: number;
  endLineA: number;
  fileB: string;
  startLineB: number;
  endLineB: number;
  tokenCount: number;
  lineCount: number;
  fingerprintSha256: string;
  preview: string;
}

export interface ForensicCombinedCoverageMetrics {
  status: 'MEASURED' | 'NOT_MEASURED';
  combinedCoveragePercent: number | null;
  formula: '(CT + CF + LC) / (2 * B + EL)';
  ct: number | null;
  cf: number | null;
  lc: number | null;
  b: number | null;
  el: number | null;
}

export interface ForensicDuplicationAndDebtSection {
  duplicatedBlocks: ForensicDuplicatedBlock[];
  duplicatedLines: number;
  duplicatedBlocksCount: number;
  duplicatedLinesDensity: number;
  totalLoc: number;
  commentLines: number;
  commentLinesDensity: number;
  sqaleDebtMinutes: number;
  sqaleDebtRatio: number;
  sqaleRating: SqaleRatingLetter;
  combinedCoverage: ForensicCombinedCoverageMetrics;
}

export type ScaReachabilityClassification =
  | 'DIRECT_REACHABLE'
  | 'IMPORTED'
  | 'TRANSITIVE_UNREACHED';

export type KevLookupStatus = 'KNOWN_EXPLOITED' | 'NOT_IN_KEV' | 'KEV_DB_NOT_LOADED';

export interface ForensicScaCallSiteEvidence {
  filePath: string;
  lineNumber: number;
  callee: string;
  enclosingFunction: string;
}

export interface ForensicScaReachabilityItem {
  cveId: string;
  packageName: string;
  installedVersion: string;
  ecosystem: string;
  severity: SeverityLevel;
  cvssScore: number | null;
  epssScore: number | null;
  reachability: ScaReachabilityClassification;
  importedInFiles: string[];
  callSites: ForensicScaCallSiteEvidence[];
  cisaKev: boolean | null;
  kevStatus: KevLookupStatus;
  kevDateAdded?: string;
  fixedVersion?: string;
  sourceTool: string;
}

export interface ForensicScaReachabilitySection {
  kevCatalogStatus: 'LOADED' | 'KEV_DB_NOT_LOADED';
  kevCatalogPath: string | null;
  items: ForensicScaReachabilityItem[];
  summary: {
    totalCves: number;
    directReachableCount: number;
    importedCount: number;
    transitiveUnreachedCount: number;
    kevConfirmedCount: number;
  };
}

export interface ForensicFileDigestEntry {
  filePath: string;
  sha256: string;
  bytes: number;
}

export interface ForensicCustodyDigestSection {
  algorithm: 'SHA-256';
  filesCount: number;
  fileDigests: ForensicFileDigestEntry[];
  forensicReportSha256: string;
}

export type SupplyChainDestinationKind =
  | 'CONTAINER_IMAGE'
  | 'REMOTE_DOWNLOAD_EXEC'
  | 'GIT_REPOSITORY_REF'
  | 'PACKAGE_REGISTRY_REF';

export type SupplyChainExecutionRisk =
  | 'EXECUTES_CODE'
  | 'PULLS_IMAGE'
  | 'DOWNLOADS_ARTIFACT'
  | 'REFERENCE_ONLY';

export type SupplyChainRegistrationState =
  | 'VERIFICATION_SKIPPED_OFFLINE'
  | 'UNREGISTERED_FREE_FOR_TAKEOVER'
  | 'REGISTERED_ACTIVE'
  | 'VERIFICATION_INCONCLUSIVE';

export interface SupplyChainDestinationReference {
  id: string;
  kind: SupplyChainDestinationKind;
  rawReference: string;
  normalizedTarget: string;
  host: string;
  namespace: string;
  artifactName: string;
  filePath: string;
  lineNumber: number;
  snippet: string;
  hasIntegrityDigest: boolean;
  executionRisk: SupplyChainExecutionRisk;
  registrationState: SupplyChainRegistrationState;
  verificationReason?: string;
  remediation: string;
  ruleIdTriggered?: 'winhood:SC-TAKEOVER-001' | 'winhood:SC-TAKEOVER-002' | null;
}

export interface ForensicSupplyChainDestinationsSection {
  probeExecuted: boolean;
  probeTimestamp?: string | null;
  items: SupplyChainDestinationReference[];
  summary: {
    totalDestinations: number;
    unregisteredFreeForTakeoverCount: number;
    registeredActiveCount: number;
    verificationSkippedOfflineCount: number;
    verificationInconclusiveCount: number;
    missingIntegrityDigestCount: number;
  };
}

export interface ForensicDissectionReport {
  schemaVersion: '5.0.0-m5';
  runId: string;
  softwareId: string;
  softwareName: string;
  attackSurface: ForensicAttackSurfaceSection;
  architectureGraph: ForensicArchitectureSection;
  duplicationAndDebt: ForensicDuplicationAndDebtSection;
  scaReachability: ForensicScaReachabilitySection;
  custodyDigest: ForensicCustodyDigestSection;
  supplyChainDestinations?: ForensicSupplyChainDestinationsSection;
}

export interface ForensicDissectionSummary {
  runId: string;
  softwareId: string;
  softwareName: string;
  forensicReportSha256: string;
  entrypointsCount: number;
  criticalSinksCount: number;
  confirmedPathsCount: number;
  circularDependenciesCount: number;
  godFilesCount: number;
  duplicatedBlocksCount: number;
  duplicatedLinesDensity: number;
  sqaleDebtMinutes: number;
  sqaleDebtRatio: number;
  sqaleRating: SqaleRatingLetter;
  commentLinesDensity: number;
  scaTotalCves: number;
  scaDirectReachableCount: number;
  scaImportedCount: number;
  scaTransitiveUnreachedCount: number;
  filesCount: number;
  supplyChainDestinationsCount?: number;
  supplyChainTakeoverRisksCount?: number;
}
