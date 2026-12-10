import crypto from 'node:crypto';
import {
  CLEAN_CODE_ATTRIBUTE_TO_CATEGORY,
  type AstCallSite,
  type AstFunctionNode,
  type AstImportNode,
  type AstIssueCandidate,
  type AstParseResult,
  type CleanCodeAttribute,
  type IssueKind,
  type PluginSupportedLanguage,
  type RuleDefinition,
  type RulePackMetadata,
  type RuleStandardsMapping,
  type SoftwareQualityImpact,
  type SupportedAstLanguage,
} from '../types';
import type { NormalizedFinding, SeverityLevel } from '../../types/benchmark';
import { detectPluginFormat } from '../ExtendedLanguageParsers';

export interface RuleEvaluationContext {
  filePath: string;
  content: string;
  lines: string[];
  parseResult: AstParseResult;
  detectedFormat: PluginSupportedLanguage;
}

export interface RuleMatchHit {
  lineNumber: number;
  endLineNumber?: number;
  snippet: string;
  detail?: string;
}

export interface ExecutableRuleSpec {
  definition: RuleDefinition;
  sampleFilePath: string;
  appliesTo: (ctx: RuleEvaluationContext) => boolean;
  evaluate: (ctx: RuleEvaluationContext) => RuleMatchHit[];
}

export interface RulePackBundle {
  metadata: RulePackMetadata;
  specs: ExecutableRuleSpec[];
}

export const PLACEHOLDER_SECRET_REGEX =
  /(?:replace-with-[a-z0-9_-]+|AKIAIOSFODNN7EXAMPLE|YOUR_[A-Z0-9_]+|EXAMPLE[_-]?[A-Z0-9]*|changeme|placeholder|dummy[_-]?secret|fake[_-]?key|sample[_-]?token|<[a-z0-9_-]+>|0{12,}|x{12,}|\*{6,})/i;

export function isPlaceholderSecret(text: string): boolean {
  return PLACEHOLDER_SECRET_REGEX.test(text);
}

export function computeShannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function redactSecretInSnippet(snippet: string): string {
  return snippet
    .replace(/\b((?:AKIA|ASIA)[0-9A-Z]{4})[0-9A-Z]{12}\b/g, '$1************')
    .replace(/\b((?:ghp_|github_pat_|gho_|ghu_|ghs_|glpat-|sk_live_|rk_live_|sk-proj-|sk-ant-|sk-|xox[bpa]-|npm_|pypi-)[A-Za-z0-9_-]{4})[A-Za-z0-9_.-]{6,}\b/g, '$1[REDACTED]')
    .replace(/\b(AIza[0-9A-Za-z_-]{4})[0-9A-Za-z_-]{20,}\b/g, '$1[REDACTED]')
    .replace(/\b(SG\.[A-Za-z0-9_-]{4})[A-Za-z0-9_.-]{16,}\b/g, '$1[REDACTED]')
    .replace(/(-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----)[\s\S]*/g, '$1 [REDACTED_KEY_MATERIAL]')
    .replace(/(:\s*\/\/[^:\s/]+:)([^@\s/]+)(@)/g, '$1[REDACTED]$3')
    .replace(/((?:AccountKey|SharedAccessKey|sig)\s*=\s*)([^;\s&'"]+)/gi, '$1[REDACTED]')
    .replace(/\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.)([A-Za-z0-9_-]{8,})\b/g, '$1[REDACTED_SIG]');
}

const NOSONAR_LINE_REGEX = new RegExp(`(?:\\/\\/|\\/\\*|#|--)\\s*${'NO'}SONAR\\b`, 'i');

export function isSuppressedLine(rawLine: string): boolean {
  return NOSONAR_LINE_REGEX.test(rawLine);
}

const METADATA_STRING_LINE_REGEX =
  /^(?:title|description|whyItIsAnIssue|rationale|remediation|evidenceRequirement|symbolName|beforeSnippet|afterSnippet|codeSnippet|compliantCodeExample|positiveExamples|negativeExamples|positiveTestFiles|negativeTestFiles|explanation|justification)\s*:\s*['"`[{]/;

function isStandaloneQuotedStringLine(trimmed: string): boolean {
  const quote = trimmed[0];
  if (quote !== "'" && quote !== '"' && quote !== '`') return false;
  let i = 1;
  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === quote) {
      const rest = trimmed.slice(i + 1).trim();
      return rest === '' || rest === ',';
    }
    i += 1;
  }
  return false;
}

export function isNonExecutableMetadataLine(trimmed: string): boolean {
  if (METADATA_STRING_LINE_REGEX.test(trimmed)) return true;
  if (isStandaloneQuotedStringLine(trimmed)) return true;
  if (/^(?:export\s+)?const\s+[A-Z0-9_]+_JSON\s*=\s*"/.test(trimmed)) return true;
  if (/^(?:evaluate|matcher)\s*:\s*\([^)]*\)\s*=>\s*(?:scanLines\s*\(|\/)/.test(trimmed)) return true;
  if (/^scanLines\s*\(\s*ctx\s*,\s*\(t\)\s*=>\s*\//.test(trimmed)) return true;
  if (/^\(t\)\s*=>\s*\//.test(trimmed)) return true;
  return false;
}

export function isCommentLine(trimmed: string, lang: SupportedAstLanguage): boolean {
  if (!trimmed) return true;
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) return true;
  if (lang === 'SQL' && trimmed.startsWith('--')) return true;
  if (
    (lang === 'Python' || lang === 'Ruby' || lang === 'Shell' || lang === 'PowerShell' || lang === 'Other') &&
    trimmed.startsWith('#')
  ) {
    return true;
  }
  return false;
}

export function isTestFilePath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, '/');
  return (
    /(?:^|\/)(?:__tests__|tests?|spec|fixtures?)\//i.test(normalized) ||
    /(?:\.test|\.spec|_test)\.[a-z0-9]+$/i.test(normalized)
  );
}

function computeMultiLineTemplateBodyLines(lines: string[], lang: SupportedAstLanguage): Set<number> {
  const inside = new Set<number>();
  if (lang !== 'TypeScript' && lang !== 'JavaScript') return inside;
  let inTemplate = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] || '';
    if (inTemplate) {
      inside.add(i);
    }
    let escaped = false;
    for (let j = 0; j < line.length; j++) {
      const ch = line[j];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === '`') {
        inTemplate = !inTemplate;
      }
    }
  }
  return inside;
}

export function scanLines(
  ctx: RuleEvaluationContext,
  matcher: (trimmed: string, lineIndex: number, rawLine: string) => boolean | string | null | undefined,
  options?: { includeComments?: boolean; redactSecrets?: boolean; allowSuppressed?: boolean; includeMetadataStrings?: boolean }
): RuleMatchHit[] {
  const hits: RuleMatchHit[] = [];
  const includeComments = options?.includeComments === true;
  const redact = options?.redactSecrets === true;
  const allowSuppressed = options?.allowSuppressed === true;
  const includeMetadataStrings = options?.includeMetadataStrings === true;
  const templateBodyLines = includeMetadataStrings
    ? null
    : computeMultiLineTemplateBodyLines(ctx.lines, ctx.parseResult.language);

  for (let i = 0; i < ctx.lines.length; i++) {
    if (templateBodyLines?.has(i)) continue;
    const rawLine = ctx.lines[i] || '';
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (!allowSuppressed && isSuppressedLine(rawLine)) continue;
    if (!includeComments && isCommentLine(trimmed, ctx.parseResult.language)) continue;
    if (!includeMetadataStrings && isNonExecutableMetadataLine(trimmed)) continue;
    const matched = matcher(trimmed, i, rawLine);
    if (matched) {
      hits.push({
        lineNumber: i + 1,
        endLineNumber: i + 1,
        snippet: redact ? redactSecretInSnippet(trimmed) : trimmed,
        detail: typeof matched === 'string' ? matched : undefined,
      });
    }
  }
  return hits;
}

export function scanAstFunctions(
  ctx: RuleEvaluationContext,
  predicate: (fn: AstFunctionNode) => string | boolean | null | undefined
): RuleMatchHit[] {
  const hits: RuleMatchHit[] = [];
  for (const fn of ctx.parseResult.functions) {
    const lineIdx = Math.max(0, fn.startLine - 1);
    const rawLine = ctx.lines[lineIdx] || '';
    if (isSuppressedLine(rawLine)) continue;
    const matched = predicate(fn);
    if (matched) {
      hits.push({
        lineNumber: fn.startLine,
        endLineNumber: fn.endLine,
        snippet: rawLine.trim() || `function ${fn.name}(${fn.params.join(', ')})`,
        detail: typeof matched === 'string' ? matched : undefined,
      });
    }
  }
  return hits;
}

export function scanAstCallSites(
  ctx: RuleEvaluationContext,
  predicate: (site: AstCallSite) => string | boolean | null | undefined
): RuleMatchHit[] {
  const hits: RuleMatchHit[] = [];
  for (const site of ctx.parseResult.callSites) {
    const rawLine = ctx.lines[Math.max(0, site.lineNumber - 1)] || '';
    if (isSuppressedLine(rawLine)) continue;
    const matched = predicate(site);
    if (matched) {
      hits.push({
        lineNumber: site.lineNumber,
        endLineNumber: site.lineNumber,
        snippet: site.snippet || rawLine.trim(),
        detail: typeof matched === 'string' ? matched : undefined,
      });
    }
  }
  return hits;
}

export function scanAstImports(
  ctx: RuleEvaluationContext,
  predicate: (imp: AstImportNode) => string | boolean | null | undefined
): RuleMatchHit[] {
  const hits: RuleMatchHit[] = [];
  for (const imp of ctx.parseResult.imports) {
    const rawLine = ctx.lines[Math.max(0, imp.lineNumber - 1)] || '';
    if (isSuppressedLine(rawLine)) continue;
    const matched = predicate(imp);
    if (matched) {
      hits.push({
        lineNumber: imp.lineNumber,
        endLineNumber: imp.lineNumber,
        snippet: rawLine.trim() || `import "${imp.sourcePath}"`,
        detail: typeof matched === 'string' ? matched : undefined,
      });
    }
  }
  return hits;
}

export function matchesLanguages(languages: SupportedAstLanguage[]): (ctx: RuleEvaluationContext) => boolean {
  const set = new Set<SupportedAstLanguage>(languages);
  return (ctx) => set.has(ctx.parseResult.language);
}

export function matchesFormats(formats: PluginSupportedLanguage[]): (ctx: RuleEvaluationContext) => boolean {
  const set = new Set<PluginSupportedLanguage>(formats);
  return (ctx) => set.has(ctx.detectedFormat);
}

export function matchesAnyTextFile(): (ctx: RuleEvaluationContext) => boolean {
  return (ctx) => ctx.content.length > 0;
}

export interface CompactRuleSpecInput {
  ruleId: string;
  packId: string;
  title: string;
  description: string;
  category: NormalizedFinding['category'];
  severity: SeverityLevel;
  cwe: string;
  owaspTop10?: string;
  issueKind: IssueKind;
  cleanCodeAttribute: CleanCodeAttribute;
  impacts: SoftwareQualityImpact[];
  standards: RuleStandardsMapping;
  tags: string[];
  languages: SupportedAstLanguage[];
  requiresAst: boolean;
  effortMinutes: number;
  remediation: string;
  evidenceRequirement: string;
  positiveExamples: string[];
  negativeExamples: string[];
  sampleFilePath: string;
  appliesTo: (ctx: RuleEvaluationContext) => boolean;
  evaluate: (ctx: RuleEvaluationContext) => RuleMatchHit[];
}

export function createRuleSpec(input: CompactRuleSpecInput): ExecutableRuleSpec {
  const definition: RuleDefinition = {
    ruleId: input.ruleId,
    title: input.title,
    description: input.description,
    category: input.category,
    severity: input.severity,
    cwe: input.cwe,
    owaspTop10: input.owaspTop10 || input.standards.owasp2025?.[0] || 'A04:2025',
    version: '1.0.0',
    sinceEngineVersion: '5.0.0',
    languages: input.languages,
    requiresAst: input.requiresAst,
    effortMinutes: input.effortMinutes,
    remediation: input.remediation,
    evidenceRequirement: input.evidenceRequirement,
    packId: input.packId,
    positiveExamples: input.positiveExamples,
    negativeExamples: input.negativeExamples,
    issueKind: input.issueKind,
    cleanCodeAttribute: input.cleanCodeAttribute,
    cleanCodeCategory: CLEAN_CODE_ATTRIBUTE_TO_CATEGORY[input.cleanCodeAttribute],
    impacts: input.impacts,
    standards: input.standards,
    tags: input.tags,
  };
  return {
    definition,
    sampleFilePath: input.sampleFilePath,
    appliesTo: input.appliesTo,
    evaluate: input.evaluate,
  };
}

export function buildPackMetadata(
  packId: string,
  name: string,
  specs: ExecutableRuleSpec[]
): RulePackMetadata {
  const rules = specs.map((s) => s.definition);
  const canonical = [...rules].sort((a, b) => a.ruleId.localeCompare(b.ruleId));
  const checksumSha256 = crypto
    .createHash('sha256')
    .update(JSON.stringify(canonical), 'utf8')
    .digest('hex');
  const languages = Array.from(
    new Set<SupportedAstLanguage>(rules.flatMap((r) => r.languages))
  );
  return {
    packId,
    name,
    version: '5.0.0',
    releasedAt: '2026-12-09T00:00:00.000Z',
    rulesCount: rules.length,
    checksumSha256,
    languages,
  };
}

export function buildRuleEvaluationContext(
  filePath: string,
  content: string,
  parseResult: AstParseResult
): RuleEvaluationContext {
  const detectedFormat =
    parseResult.detectedFormat || detectPluginFormat(filePath, content) || parseResult.language;
  return {
    filePath,
    content,
    lines: content.split(/\r?\n/),
    parseResult,
    detectedFormat,
  };
}

export function evaluateRuleSpecOnContext(
  spec: ExecutableRuleSpec,
  ctx: RuleEvaluationContext
): AstIssueCandidate[] {
  if (!spec.appliesTo(ctx)) return [];
  const hits = spec.evaluate(ctx);
  if (hits.length === 0) return [];
  const def = spec.definition;
  const detectionMethod: AstIssueCandidate['detectionMethod'] =
    def.requiresAst && ctx.parseResult.astParsed ? 'AST_ANALYSIS' : 'STATIC_PATTERN';

  return hits.map((hit) => ({
    ruleId: def.ruleId,
    title: def.title,
    description: hit.detail ? `${def.description || def.title} (${hit.detail})` : def.description || def.title,
    category: def.category,
    severity: def.severity,
    cwe: def.cwe,
    filePath: ctx.filePath,
    lineNumber: Math.max(1, hit.lineNumber),
    endLineNumber: Math.max(1, hit.endLineNumber || hit.lineNumber),
    snippet: hit.snippet,
    remediation: def.remediation,
    detectionMethod,
    confidence: def.requiresAst && ctx.parseResult.astParsed ? 'HIGH' : 'MEDIUM',
    effortMinutes: def.effortMinutes,
    issueKind: def.issueKind,
    cleanCodeAttribute: def.cleanCodeAttribute,
    cleanCodeCategory: def.cleanCodeCategory,
    impacts: def.impacts,
    standards: def.standards,
    tags: def.tags,
  }));
}

export function deduplicateCandidatesByLocation(
  candidates: AstIssueCandidate[]
): AstIssueCandidate[] {
  const dedupMap = new Map<string, AstIssueCandidate>();
  for (const cand of candidates) {
    const key = `${cand.filePath}|${cand.lineNumber}|${cand.ruleId}`;
    const existing = dedupMap.get(key);
    if (
      !existing ||
      (cand.detectionMethod === 'TAINT_ANALYSIS' && existing.detectionMethod !== 'TAINT_ANALYSIS')
    ) {
      dedupMap.set(key, cand);
    }
  }
  return Array.from(dedupMap.values()).sort(
    (a, b) =>
      a.filePath.localeCompare(b.filePath) ||
      a.lineNumber - b.lineNumber ||
      a.ruleId.localeCompare(b.ruleId)
  );
}
