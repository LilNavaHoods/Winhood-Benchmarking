import type {
  CodeExecutionFlowStep,
  MetricMeasurementState,
  NormalizedFinding,
  SeverityLevel,
} from '../types/benchmark';

export type SupportedAstLanguage =
  | 'TypeScript'
  | 'JavaScript'
  | 'Python'
  | 'Java'
  | 'C#'
  | 'Go'
  | 'Rust'
  | 'PHP'
  | 'C'
  | 'C++'
  | 'Kotlin'
  | 'Ruby'
  | 'Swift'
  | 'Dart'
  | 'SQL'
  | 'Shell'
  | 'PowerShell'
  | 'HTML'
  | 'CSS'
  | 'Other';

export interface AstFunctionNode {
  name: string;
  filePath: string;
  startLine: number;
  endLine: number;
  params: string[];
  cyclomaticComplexity: number;
  cognitiveComplexity: number;
  isExported: boolean;
  callsMade: AstCallSite[];
  returnValues: string[];
  variableBindings: Array<{
    varName: string;
    lineNumber: number;
    expressionText: string;
    dependencies: string[];
    isSanitized: boolean;
    sanitizerName?: string;
    sanitizerContext?:
      | 'NUMERIC'
      | 'URL_ENCODE'
      | 'HTML_ESCAPE'
      | 'PATH_BASENAME'
      | 'CRYPTO_KDF'
      | 'SQL_PREPARED'
      | 'GENERIC_SCHEMA';
  }>;
}

export interface AstCallSite {
  callee: string;
  calleeBase?: string;
  filePath: string;
  lineNumber: number;
  argsText: string[];
  argIdentifiers: string[];
  snippet: string;
  enclosingFunction: string;
  inTryBlock: boolean;
}

export interface AstImportNode {
  sourcePath: string;
  importedSymbols: Array<{ name: string; lineNumber: number; usedInBody: boolean }>;
  lineNumber: number;
}

export type CleanCodeAttributeCategory =
  | 'CONSISTENCY'
  | 'INTENTIONALITY'
  | 'ADAPTABILITY'
  | 'RESPONSIBILITY';

export type CleanCodeAttribute =
  | 'FORMATTED'
  | 'CONVENTIONAL'
  | 'IDENTIFIABLE'
  | 'CLEAR'
  | 'LOGICAL'
  | 'COMPLETE'
  | 'EFFICIENT'
  | 'FOCUSED'
  | 'DISTINCT'
  | 'MODULAR'
  | 'TESTED'
  | 'LAWFUL'
  | 'TRUSTWORTHY'
  | 'RESPECTFUL';

export const CLEAN_CODE_ATTRIBUTE_TO_CATEGORY: Record<
  CleanCodeAttribute,
  CleanCodeAttributeCategory
> = {
  FORMATTED: 'CONSISTENCY',
  CONVENTIONAL: 'CONSISTENCY',
  IDENTIFIABLE: 'CONSISTENCY',
  CLEAR: 'INTENTIONALITY',
  LOGICAL: 'INTENTIONALITY',
  COMPLETE: 'INTENTIONALITY',
  EFFICIENT: 'INTENTIONALITY',
  FOCUSED: 'ADAPTABILITY',
  DISTINCT: 'ADAPTABILITY',
  MODULAR: 'ADAPTABILITY',
  TESTED: 'ADAPTABILITY',
  LAWFUL: 'RESPONSIBILITY',
  TRUSTWORTHY: 'RESPONSIBILITY',
  RESPECTFUL: 'RESPONSIBILITY',
};

export type SoftwareQuality = 'SECURITY' | 'RELIABILITY' | 'MAINTAINABILITY';

export type SoftwareQualitySeverity = 'BLOCKER' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface SoftwareQualityImpact {
  softwareQuality: SoftwareQuality;
  severity: SoftwareQualitySeverity;
}

export type IssueKind = 'ISSUE' | 'SECURITY_HOTSPOT';

export type HotspotReviewStatus = 'TO_REVIEW' | 'ACKNOWLEDGED' | 'FIXED' | 'SAFE';

export interface RuleStandardsMapping {
  owasp2025?: string[];
  owaspLlm?: string[];
  owaspMobile2024?: string[];
  asvs?: string[];
  cweTop25?: boolean;
  pciDss?: string[];
  nistSsdf?: string[];
  disaStig?: string[];
}

export interface AstIssueCandidate {
  ruleId: string;
  title: string;
  description: string;
  category: NormalizedFinding['category'];
  severity: SeverityLevel;
  cwe?: string;
  filePath: string;
  lineNumber: number;
  endLineNumber: number;
  columnStart?: number;
  columnEnd?: number;
  snippet: string;
  remediation: string;
  detectionMethod: 'AST_ANALYSIS' | 'TAINT_ANALYSIS' | 'STATIC_PATTERN';
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  effortMinutes: number;
  executionFlows?: CodeExecutionFlowStep[];
  issueKind?: IssueKind;
  cleanCodeAttribute?: CleanCodeAttribute;
  cleanCodeCategory?: CleanCodeAttributeCategory;
  impacts?: SoftwareQualityImpact[];
  standards?: RuleStandardsMapping;
  tags?: string[];
}

export type AstAnalyticalDepth =
  | 'FULL_AST'
  | 'TREE_SITTER_AST'
  | 'STRUCTURAL_AST'
  | 'IAC_STRUCTURAL'
  | 'PARTIAL_RECOVERY'
  | 'UNSUPPORTED';

export type AstParserKind =
  | 'BABEL_AST'
  | 'TREE_SITTER_WASM'
  | 'STRUCTURAL_PARSER'
  | 'IAC_PARSER'
  | 'UNSUPPORTED';

export interface AstParseResult {
  filePath: string;
  language: SupportedAstLanguage;
  detectedFormat?: PluginSupportedLanguage;
  astParsed: boolean;
  parserKind: AstParserKind;
  analyticalDepth?: AstAnalyticalDepth;
  errorCount?: number;
  parserEngine: string;
  loc: number;
  codeLines?: number;
  commentLines?: number;
  cyclomaticComplexity: number;
  cognitiveComplexity: number;
  imports: AstImportNode[];
  functions: AstFunctionNode[];
  callSites: AstCallSite[];
  issues: AstIssueCandidate[];
  hasAuditSignals: boolean;
  hasCryptoSignals: boolean;
  hasWeakCryptoSignals: boolean;
  hasPreparedStatementSignals: boolean;
  todoCommentLines?: number[];
  limitations?: string[];
}

export interface AnalysisScope {
  runId: string;
  softwareId: string;
  softwareName: string;
  softwareVersion: string;
  commitHash?: string;
  filesMap: Record<string, string>;
  includedExtensions?: string[];
  exclusions?: string[];
}

export interface RuleDefinition {
  ruleId: string;
  title: string;
  description?: string;
  category: NormalizedFinding['category'];
  severity: SeverityLevel;
  cwe: string;
  owaspTop10?: string;
  cweTop25Rank?: number | null;
  cvssBase?: number;
  version: string;
  sinceEngineVersion: string;
  deprecated?: boolean;
  languages: SupportedAstLanguage[];
  requiresAst: boolean;
  effortMinutes: number;
  remediation: string;
  evidenceRequirement?: string;
  packId: string;
  positiveExamples?: string[];
  negativeExamples?: string[];
  issueKind?: IssueKind;
  cleanCodeAttribute?: CleanCodeAttribute;
  cleanCodeCategory?: CleanCodeAttributeCategory;
  impacts?: SoftwareQualityImpact[];
  standards?: RuleStandardsMapping;
  tags?: string[];
}

export interface RulePackMetadata {
  packId: string;
  name: string;
  version: string;
  releasedAt: string;
  rulesCount: number;
  checksumSha256: string;
  languages: SupportedAstLanguage[];
}

export interface AnalyzerExecution {
  analyzerId: string;
  analyzerName: string;
  analyzerVersion: string;
  executionMethod: 'NATIVE_AST_ENGINE' | 'CLI_BINARY' | 'NOT_EXECUTED';
  binaryDetected: boolean;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  exitCode: number | null;
  filesProcessed: number;
  filesFailed: number;
  measurementState: MetricMeasurementState | 'BLOCKED';
  stdout?: string;
  stderr?: string;
  rawOutputSha256: string;
  timedOut?: boolean;
  slaBudgetMs?: number;
}

export interface AnalyzerResult {
  execution: AnalyzerExecution;
  findings: NormalizedFinding[];
  limitations: string[];
  ruleCatalogSha256?: string;
  deterministicDigestSha256?: string;
}

export type PluginSupportedLanguage =
  | SupportedAstLanguage
  | 'Terraform'
  | 'Kubernetes'
  | 'Helm'
  | 'Dockerfile'
  | 'GitHubActions'
  | 'GitLabCI'
  | 'Ansible'
  | 'CloudFormation'
  | 'YAML'
  | 'JSON';

export interface AnalyzerPluginContext {
  scope: AnalysisScope;
  files: Array<{ filePath: string; content: string }>;
  parseResults: AstParseResult[];
  slaBudgetMs: number;
  deterministicTimestamp?: string;
}

export interface AnalyzerPluginOutput {
  pluginId: string;
  pluginVersion: string;
  filesScanned: number;
  filesFailed: number;
  candidates: AstIssueCandidate[];
  limitations: string[];
  timedOut?: boolean;
  durationMs: number;
}

export interface AnalyzerPlugin {
  id: string;
  name: string;
  version: string;
  supportedLanguages: PluginSupportedLanguage[];
  supportedExtensions: string[];
  capabilities: Array<'AST' | 'TAINT' | 'SECRETS' | 'IAC' | 'QUALITY'>;
  matchesFile: (filePath: string, content: string) => boolean;
  analyze: (ctx: AnalyzerPluginContext) => AnalyzerPluginOutput;
}

export interface DeterministicAnalysisOptions {
  deterministicTimestamp?: string;
  slaBudgetMsPerPlugin?: number;
  enablePluginIds?: string[];
}
