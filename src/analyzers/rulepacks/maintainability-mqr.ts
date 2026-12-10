import {
  buildPackMetadata,
  createRuleSpec,
  matchesLanguages,
  scanAstFunctions,
  scanAstImports,
  scanLines,
  type ExecutableRuleSpec,
  type RuleEvaluationContext,
  type RulePackBundle,
} from './rulepackEngine';
import type { CleanCodeAttribute, SupportedAstLanguage } from '../types';
import type { SeverityLevel } from '../../types/benchmark';

const PACK_ID = 'winhood-pack-maintainability-mqr';
const JS_TS: SupportedAstLanguage[] = ['TypeScript', 'JavaScript'];
const CORE_LANGS: SupportedAstLanguage[] = [
  'TypeScript',
  'JavaScript',
  'Python',
  'Java',
  'C#',
  'Go',
  'Rust',
  'PHP',
  'Kotlin',
  'Ruby',
  'Swift',
  'Dart',
];

function joinParts(...parts: string[]): string {
  return parts.join('');
}

const ALLOWED_MAGIC_NUMBERS = new Set([
  '0',
  '1',
  '2',
  '10',
  '100',
  '200',
  '400',
  '404',
  '500',
  '1000',
  '1024',
  '3600',
  '10000',
  '60000',
  '100000',
  '310000',
  '600000',
  '1000000',
]);

function hasNestedTernary(line: string): boolean {
  let qCount = 0;
  let cCount = 0;
  let inQuote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === inQuote) inQuote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      inQuote = ch;
      continue;
    }
    if (ch === '?') {
      const prev = line[i - 1] || '';
      const next = line[i + 1] || '';
      if (prev !== '?' && next !== '.' && next !== '?' && next !== ':' && next !== ')' && next !== ',') {
        qCount += 1;
      }
    } else if (ch === ':' && qCount > 0) {
      cCount += 1;
    }
  }
  return qCount >= 2 && cCount >= 2;
}

function isRedundantIfElseBooleanReturn(line: string): boolean {
  const ifIdx = line.search(/\bif\s*\(/);
  if (ifIdx < 0) return false;
  const openIdx = line.indexOf('(', ifIdx);
  const closeIdx = line.indexOf(')', openIdx + 1);
  if (closeIdx <= openIdx + 1) return false;
  const tail = line
    .slice(closeIdx + 1)
    .replace(/[{};]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return tail === 'return true else return false';
}

function hasMagicNumberInIf(line: string): boolean {
  const ifIdx = line.search(/\bif\s*\(/);
  if (ifIdx < 0) return false;
  const openIdx = line.indexOf('(', ifIdx);
  const closeIdx = line.indexOf(')', openIdx + 1);
  const cond = closeIdx > openIdx ? line.slice(openIdx + 1, closeIdx) : line.slice(openIdx + 1);
  const cmpRegex = /[><=]+\s*(\d{4,})\b/g;
  let match: RegExpExecArray | null;
  while ((match = cmpRegex.exec(cond)) !== null) {
    if (match[1] && !ALLOWED_MAGIC_NUMBERS.has(match[1])) {
      return true;
    }
  }
  return false;
}

interface MntRuleInput {
  id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  cwe: string;
  cleanCodeAttribute: CleanCodeAttribute;
  tags: string[];
  languages: SupportedAstLanguage[];
  requiresAst?: boolean;
  effortMinutes: number;
  remediation: string;
  evidenceRequirement: string;
  sampleFilePath: string;
  positiveExamples: string[];
  negativeExamples: string[];
  evaluate: ExecutableRuleSpec['evaluate'];
}

function mntRule(cfg: MntRuleInput): ExecutableRuleSpec {
  const mappedSeverity =
    cfg.severity === 'BLOCKER' ? 'BLOCKER' : cfg.severity === 'CRITICAL' || cfg.severity === 'HIGH' ? 'HIGH' : cfg.severity === 'MEDIUM' ? 'MEDIUM' : 'LOW';
  return createRuleSpec({
    ruleId: `wh-mqr:${cfg.id}`,
    packId: PACK_ID,
    title: cfg.title,
    description: cfg.description,
    category: 'CODE_QUALITY',
    severity: cfg.severity,
    cwe: cfg.cwe,
    owaspTop10: 'A04:2025',
    issueKind: 'ISSUE',
    cleanCodeAttribute: cfg.cleanCodeAttribute,
    impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: mappedSeverity }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['maintainability', 'mqr', ...cfg.tags],
    languages: cfg.languages,
    requiresAst: cfg.requiresAst ?? false,
    effortMinutes: cfg.effortMinutes,
    remediation: cfg.remediation,
    evidenceRequirement: cfg.evidenceRequirement,
    positiveExamples: cfg.positiveExamples,
    negativeExamples: cfg.negativeExamples,
    sampleFilePath: cfg.sampleFilePath,
    appliesTo: matchesLanguages(cfg.languages),
    evaluate: cfg.evaluate,
  });
}

function measureMaxControlNesting(ctx: RuleEvaluationContext): { depth: number; lineNumber: number; snippet: string } {
  let braceDepth = 0;
  let maxDepth = 0;
  let maxLine = 1;
  let maxSnippet = '';
  for (let i = 0; i < ctx.lines.length; i++) {
    const t = (ctx.lines[i] || '').trim();
    if (!t || t.startsWith('//')) continue;
    const opens = (t.match(/\{/g) || []).length;
    const closes = (t.match(/\}/g) || []).length;
    braceDepth = Math.max(0, braceDepth + opens - closes);
    if (/\b(?:if|for|while|switch|try)\s*\(/.test(t) && braceDepth > maxDepth) {
      maxDepth = braceDepth;
      maxLine = i + 1;
      maxSnippet = t;
    }
  }
  return { depth: maxDepth, lineNumber: maxLine, snippet: maxSnippet };
}

function buildLongFunctionExample(bodyLines: number): string {
  const lines = ['export function oversizedHandler(x: number) {', '  let acc = x;'];
  for (let i = 0; i < bodyLines; i++) {
    lines.push(`  acc += ${i + 1};`);
  }
  lines.push('  return acc;', '}');
  return lines.join('\n');
}

function buildLongFileExample(totalLines: number): string {
  const lines: string[] = [];
  for (let i = 0; i < totalLines; i++) {
    lines.push(`export const metric_${i} = ${i};`);
  }
  return lines.join('\n');
}

function buildManyImportsExample(count: number): string {
  const lines: string[] = [];
  for (let i = 0; i < count; i++) {
    lines.push(`import { mod${i} } from "./mod${i}";`);
  }
  lines.push(`export const total = ${Array.from({ length: count }, (_, i) => `mod${i}`).join(' + ')};`);
  return lines.join('\n');
}

function buildHighComplexityFnExample(): string {
  const branches: string[] = ['export function complexRouter(a: number, b: number, c: number) {'];
  for (let i = 1; i <= 22; i++) {
    branches.push(`  if (a === ${i} && b > ${i - 1}) { return c + ${i}; }`);
  }
  branches.push('  return 0;', '}');
  return branches.join('\n');
}

function buildGodModuleExample(fnCount: number): string {
  const lines: string[] = [];
  for (let i = 0; i < fnCount; i++) {
    lines.push(`export function op${i}(v: number) { return v + ${i}; }`);
  }
  return lines.join('\n');
}

export const MAINTAINABILITY_MQR_SPECS: ExecutableRuleSpec[] = [
  // --- Complexity & Structure (10 rules) ---
  mntRule({
    id: 'MNT-001',
    title: 'Function cognitive complexity exceeds threshold (> 15)',
    description: 'Functions with cognitive complexity above 15 impose high mental load and increase defect density during maintenance.',
    severity: 'MEDIUM',
    cwe: 'CWE-1121',
    cleanCodeAttribute: 'FOCUSED',
    tags: ['complexity', 'cognitive-complexity'],
    languages: CORE_LANGS,
    requiresAst: true,
    effortMinutes: 25,
    remediation: 'Decompose nested branches and helper logic into small single-responsibility functions.',
    evidenceRequirement: 'File path, function start/end line, and measured cognitive complexity > 15.',
    sampleFilePath: 'src/complexCog.ts',
    positiveExamples: [buildHighComplexityFnExample()],
    negativeExamples: ['export function simpleRouter(a: number) { return a > 0 ? a : 0; }'],
    evaluate: (ctx) =>
      scanAstFunctions(ctx, (fn) =>
        fn.cognitiveComplexity > 15 ? `cognitive=${fn.cognitiveComplexity} > 15` : false
      ),
  }),
  mntRule({
    id: 'MNT-002',
    title: 'Function cyclomatic complexity exceeds threshold (> 20)',
    description: 'Functions exceeding cyclomatic complexity 20 contain too many linearly independent execution paths to test thoroughly.',
    severity: 'MEDIUM',
    cwe: 'CWE-1121',
    cleanCodeAttribute: 'MODULAR',
    tags: ['complexity', 'cyclomatic-complexity'],
    languages: CORE_LANGS,
    requiresAst: true,
    effortMinutes: 30,
    remediation: 'Split decision trees into lookup tables, strategy maps, or dedicated helper functions.',
    evidenceRequirement: 'File path, function start/end line, and measured cyclomatic complexity > 20.',
    sampleFilePath: 'src/complexCyc.ts',
    positiveExamples: [buildHighComplexityFnExample()],
    negativeExamples: ['export function clampScore(v: number) { return Math.min(10, Math.max(0, v)); }'],
    evaluate: (ctx) =>
      scanAstFunctions(ctx, (fn) =>
        fn.cyclomaticComplexity > 20 ? `cyclomatic=${fn.cyclomaticComplexity} > 20` : false
      ),
  }),
  mntRule({
    id: 'MNT-003',
    title: 'Control-flow nesting depth exceeds 4 levels',
    description: 'Deeply nested conditional and loop blocks reduce readability and hide edge-case paths.',
    severity: 'MEDIUM',
    cwe: 'CWE-1124',
    cleanCodeAttribute: 'CLEAR',
    tags: ['complexity', 'nesting'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Flatten nested blocks using guard clauses (early returns) and helper extractions.',
    evidenceRequirement: 'File path, line number, and control-flow nesting depth > 4.',
    sampleFilePath: 'src/nested.ts',
    positiveExamples: [
      'export function deepCheck(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean) {\n  if (a) {\n    if (b) {\n      if (c) {\n        if (d) {\n          if (e) {\n            return 1;\n          }\n        }\n      }\n    }\n  }\n  return 0;\n}',
    ],
    negativeExamples: ['export function flatCheck(a: boolean, b: boolean) {\n  if (!a || !b) return 0;\n  return 1;\n}'],
    evaluate: (ctx) => {
      const m = measureMaxControlNesting(ctx);
      return m.depth > 5 ? [{ lineNumber: m.lineNumber, endLineNumber: m.lineNumber, snippet: m.snippet }] : [];
    },
  }),
  mntRule({
    id: 'MNT-004',
    title: 'Function body length exceeds 80 lines',
    description: 'Functions spanning more than 80 lines typically combine multiple responsibilities and resist reuse.',
    severity: 'MEDIUM',
    cwe: 'CWE-1080',
    cleanCodeAttribute: 'FOCUSED',
    tags: ['size', 'modularity'],
    languages: CORE_LANGS,
    requiresAst: true,
    effortMinutes: 20,
    remediation: 'Extract coherent sub-tasks into well-named helper functions under 40 lines.',
    evidenceRequirement: 'File path, function start/end lines, and line count > 80.',
    sampleFilePath: 'src/longFn.ts',
    positiveExamples: [buildLongFunctionExample(84)],
    negativeExamples: ['export function shortFn(x: number) {\n  return x * 2;\n}'],
    evaluate: (ctx) =>
      scanAstFunctions(ctx, (fn) => {
        const span = fn.endLine - fn.startLine + 1;
        return span > 80 ? `lines=${span} > 80` : false;
      }),
  }),
  mntRule({
    id: 'MNT-005',
    title: 'Source file exceeds 600 lines of code',
    description: 'Monolithic files over 600 lines hinder navigation, code review, and modular ownership.',
    severity: 'LOW',
    cwe: 'CWE-1080',
    cleanCodeAttribute: 'MODULAR',
    tags: ['size', 'architecture'],
    languages: CORE_LANGS,
    effortMinutes: 30,
    remediation: 'Split the module by domain responsibility into focused sub-modules.',
    evidenceRequirement: 'File path and total line count > 600.',
    sampleFilePath: 'src/monolith.ts',
    positiveExamples: [buildLongFileExample(605)],
    negativeExamples: ['export const smallModule = true;'],
    evaluate: (ctx) =>
      ctx.lines.length > 600
        ? [{ lineNumber: 1, endLineNumber: ctx.lines.length, snippet: `File has ${ctx.lines.length} lines (> 600)` }]
        : [],
  }),
  mntRule({
    id: 'MNT-006',
    title: 'Function parameter list exceeds 6 parameters',
    description: 'Functions accepting more than 6 positional arguments are error-prone at call sites and hard to evolve.',
    severity: 'MEDIUM',
    cwe: 'CWE-1064',
    cleanCodeAttribute: 'CLEAR',
    tags: ['signature', 'parameters'],
    languages: CORE_LANGS,
    requiresAst: true,
    effortMinutes: 15,
    remediation: 'Group related parameters into a typed options/request object.',
    evidenceRequirement: 'File path, line number, and parameter count > 6.',
    sampleFilePath: 'src/wideParams.ts',
    positiveExamples: ['export function createInvoice(a: string, b: string, c: number, d: number, e: string, f: boolean, g: string) { return a + b + c + d + e + f + g; }'],
    negativeExamples: ['export function createInvoice(opts: { id: string; total: number }) { return opts.id; }'],
    evaluate: (ctx) =>
      scanAstFunctions(ctx, (fn) => (fn.params.length > 6 ? `params=${fn.params.length} > 6` : false)),
  }),
  mntRule({
    id: 'MNT-007',
    title: 'Function contains excessive return statements (> 5)',
    description: 'Having more than 5 return statements in a single function fragments exit paths and complicates invariant reasoning.',
    severity: 'LOW',
    cwe: 'CWE-1120',
    cleanCodeAttribute: 'FOCUSED',
    tags: ['control-flow', 'returns'],
    languages: JS_TS,
    requiresAst: true,
    effortMinutes: 10,
    remediation: 'Consolidate branches using lookup tables or helper functions with clear exit contracts.',
    evidenceRequirement: 'File path, function start/end line, and return statement count > 5.',
    sampleFilePath: 'src/manyReturns.ts',
    positiveExamples: [
      'export function mapCode(k: number) {\n  if (k === 1) return "A";\n  if (k === 2) return "B";\n  if (k === 3) return "C";\n  if (k === 4) return "D";\n  if (k === 5) return "E";\n  return "F";\n}',
    ],
    negativeExamples: ['const CODES: Record<number, string> = { 1: "A", 2: "B" };\nexport function mapCode(k: number) { return CODES[k] || "F"; }'],
    evaluate: (ctx) =>
      scanAstFunctions(ctx, (fn) => {
        const body = ctx.lines.slice(Math.max(0, fn.startLine - 1), fn.endLine).join('\n');
        const returns = (body.match(/\breturn\b/g) || []).length;
        return returns > 5 ? `returns=${returns} > 5` : false;
      }),
  }),
  mntRule({
    id: 'MNT-008',
    title: 'Boolean condition exceeds 4 logical operators (&& / ||)',
    description: 'Chaining more than 4 logical operators inside a single condition makes boolean truth tables hard to verify.',
    severity: 'LOW',
    cwe: 'CWE-1120',
    cleanCodeAttribute: 'CLEAR',
    tags: ['readability', 'boolean'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Extract meaningful boolean predicates into named variables or helper functions.',
    evidenceRequirement: 'File path, line number, and boolean expression with > 4 operators.',
    sampleFilePath: 'src/predicate.ts',
    positiveExamples: ['if (a && b && c || d && e && f) { run(); }'],
    negativeExamples: ['const isEligible = a && b;\nif (isEligible && c) { run(); }'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => ((t.match(/&&|\|\|/g) || []).length > 4)),
  }),
  mntRule({
    id: 'MNT-009',
    title: 'Deeply chained call expression (> 5 chained calls — Law of Demeter)',
    description: 'Excessive method chaining couples callers tightly to nested internal structures.',
    severity: 'LOW',
    cwe: 'CWE-1047',
    cleanCodeAttribute: 'MODULAR',
    tags: ['coupling', 'demeter'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Encapsulate traversal inside domain methods or split intermediate steps into typed variables.',
    evidenceRequirement: 'File path, line number, and call chain exceeding 5 method invocations.',
    sampleFilePath: 'src/chain.ts',
    positiveExamples: ['const val = ctx.getApp().getConfig().getDb().getPool().getClient().getId();'],
    negativeExamples: ['const client = ctx.resolveDbClient();\nconst val = client.getId();'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => ((t.match(/\.[A-Za-z_]\w*\s*\(/g) || []).length > 5)),
  }),
  mntRule({
    id: 'MNT-010',
    title: 'God module / class defines more than 20 functions in a single file',
    description: 'Modules concentrating over 20 functions indicate low cohesion and excessive blast radius.',
    severity: 'MEDIUM',
    cwe: 'CWE-1060',
    cleanCodeAttribute: 'MODULAR',
    tags: ['architecture', 'cohesion'],
    languages: CORE_LANGS,
    requiresAst: true,
    effortMinutes: 30,
    remediation: 'Decompose functions into cohesive domain sub-modules.',
    evidenceRequirement: 'File path and total parsed function count > 20.',
    sampleFilePath: 'src/godModule.ts',
    positiveExamples: [buildGodModuleExample(22)],
    negativeExamples: ['export function a(x: number) { return x + 1; }\nexport function b(x: number) { return x + 2; }'],
    evaluate: (ctx) =>
      ctx.parseResult.functions.length > 20
        ? [{ lineNumber: 1, endLineNumber: 1, snippet: `Module defines ${ctx.parseResult.functions.length} functions (> 20)` }]
        : [],
  }),

  // --- Dead Code & Redundancy (12 rules) ---
  mntRule({
    id: 'MNT-011',
    title: 'Unused imported symbol detected in module AST',
    description: 'Unused imports add dead code, inflate bundle dependency graphs, and obscure actual module dependencies.',
    severity: 'LOW',
    cwe: 'CWE-561',
    cleanCodeAttribute: 'CLEAR',
    tags: ['dead-code', 'unused-import'],
    languages: JS_TS,
    requiresAst: true,
    effortMinutes: 2,
    remediation: 'Remove unreferenced import specifiers.',
    evidenceRequirement: 'File path, line number, and unused imported identifier.',
    sampleFilePath: 'src/unusedImp.ts',
    positiveExamples: ['import { deadHelper } from "./helpers";\nexport const active = 42;'],
    negativeExamples: ['import { liveHelper } from "./helpers";\nexport const active = liveHelper(42);'],
    evaluate: (ctx) =>
      scanAstImports(ctx, (imp) => {
        const unused = imp.importedSymbols.filter((s) => !s.usedInBody);
        return unused.length > 0 ? `unused=${unused.map((u) => u.name).join(', ')}` : false;
      }),
  }),
  mntRule({
    id: 'MNT-012',
    title: 'Declared local variable never read in file scope',
    description: 'Local constants/variables assigned once and never referenced indicate incomplete refactoring or dead code.',
    severity: 'LOW',
    cwe: 'CWE-563',
    cleanCodeAttribute: 'CLEAR',
    tags: ['dead-code', 'unused-variable'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Remove unused local variables or prefix intentionally ignored parameters with _.',
    evidenceRequirement: 'File path, line number, and unreferenced local variable name.',
    sampleFilePath: 'src/unusedVar.ts',
    positiveExamples: ['export function run() {\n  const unusedTempValue = 123;\n  return 1;\n}'],
    negativeExamples: ['export function run() {\n  const usedTempValue = 123;\n  return usedTempValue;\n}'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => {
        const m = t.match(/^(?:const|let)\s+([a-z][A-Za-z0-9_]{3,})\s*=/);
        if (!m || !m[1] || m[1].startsWith('_')) return false;
        const occurrences = ctx.content.match(new RegExp(`\\b${m[1]}\\b`, 'g')) || [];
        return occurrences.length === 1;
      }),
  }),
  mntRule({
    id: 'MNT-013',
    title: 'Unreachable statement immediately following return or throw',
    description: 'Statements placed after an unconditional return or throw inside the same block are never executed.',
    severity: 'MEDIUM',
    cwe: 'CWE-561',
    cleanCodeAttribute: 'LOGICAL',
    tags: ['dead-code', 'unreachable'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Remove dead statements after return/throw or fix the enclosing conditional structure.',
    evidenceRequirement: 'File path, line number, and statement after return/throw.',
    sampleFilePath: 'src/unreachable.ts',
    positiveExamples: ['export function calc() {\n  return 10;\n  const unreachableVal = 20;\n}'],
    negativeExamples: ['export function calc() {\n  const val = 20;\n  return val;\n}'],
    evaluate: (ctx) => {
      for (let i = 0; i < ctx.lines.length - 1; i++) {
        const cur = ctx.lines[i] || '';
        const next = ctx.lines[i + 1] || '';
        const curIndent = cur.search(/\S/);
        const nextIndent = next.search(/\S/);
        const curTrim = cur.trim();
        const nextTrim = next.trim();
        if (
          curIndent >= 0 &&
          curIndent === nextIndent &&
          /^(?:return\b[^;]*;|throw\b[^;]*;)$/.test(curTrim) &&
          nextTrim.length > 0 &&
          !/^(?:\}|case\b|default\s*:|\/\/|\/\*)/.test(nextTrim)
        ) {
          return [{ lineNumber: i + 2, endLineNumber: i + 2, snippet: nextTrim }];
        }
      }
      return [];
    },
  }),
  mntRule({
    id: 'MNT-014',
    title: 'Identical branches in if/else or ternary expression',
    description: 'Conditional branches producing the exact same result indicate copy-paste bugs or dead logic.',
    severity: 'HIGH',
    cwe: 'CWE-570',
    cleanCodeAttribute: 'LOGICAL',
    tags: ['redundancy', 'duplicate-branch'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Fix the divergent branch behavior or eliminate the redundant conditional.',
    evidenceRequirement: 'File path, line number, and conditional with identical branches.',
    sampleFilePath: 'src/dupBranch.ts',
    positiveExamples: ['const tier = isPremium ? "standard" : "standard";'],
    negativeExamples: ['const tier = isPremium ? "premium" : "standard";'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\?\s*(['"][^'"]+['"]|\d+|[A-Za-z_]\w*)\s*:\s*\1(?:\s*[;),]|$)/.test(t)),
  }),
  mntRule({
    id: 'MNT-015',
    title: 'Nested ternary expression harms readability',
    description: 'Nesting conditional ternary expressions (? : inside ? :) makes precedence and branch intent difficult to parse.',
    severity: 'LOW',
    cwe: 'CWE-1120',
    cleanCodeAttribute: 'CLEAR',
    tags: ['readability', 'ternary'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Replace nested ternaries with explicit if/else statements or a lookup helper.',
    evidenceRequirement: 'File path, line number, and nested ternary expression.',
    sampleFilePath: 'src/ternary.ts',
    positiveExamples: ['const label = score > 8 ? "A" : score > 5 ? "B" : "C";'],
    negativeExamples: ['const label = score > 8 ? "A" : "B";'],
    evaluate: (ctx) => scanLines(ctx, hasNestedTernary),
  }),
  mntRule({
    id: 'MNT-016',
    title: 'Redundant explicit comparison with boolean literal (=== true / === false)',
    description: 'Comparing a boolean value explicitly against true or false adds visual noise.',
    severity: 'LOW',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'CLEAR',
    tags: ['redundancy', 'boolean'],
    languages: JS_TS,
    effortMinutes: 2,
    remediation: 'Use the boolean variable directly (if (isValid) / if (!isValid)).',
    evidenceRequirement: 'File path, line number, and === true / === false comparison.',
    sampleFilePath: 'src/boolCmp.ts',
    positiveExamples: ['if (isEnabled === true) { startService(); }'],
    negativeExamples: ['if (isEnabled) { startService(); }'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bif\s*\(\s*[A-Za-z_]\w*\s*===\s*(?:true|false)\s*\)/.test(t)),
  }),
  mntRule({
    id: 'MNT-017',
    title: 'Redundant if-else returning boolean literals directly',
    description: 'Writing `if (cond) return true; else return false;` can be simplified directly to `return Boolean(cond);`.',
    severity: 'LOW',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'CLEAR',
    tags: ['redundancy', 'boolean'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Return the boolean condition expression directly.',
    evidenceRequirement: 'File path, line number, and redundant boolean return block.',
    sampleFilePath: 'src/boolReturn.ts',
    positiveExamples: ['if (count > 0) { return true; } else { return false; }'],
    negativeExamples: ['return count > 0;'],
    evaluate: (ctx) => scanLines(ctx, isRedundantIfElseBooleanReturn),
  }),
  mntRule({
    id: 'MNT-018',
    title: 'Empty conditional or loop block ({})',
    description: 'Empty if, else, or loop blocks usually represent unfinished logic or leftover placeholders.',
    severity: 'MEDIUM',
    cwe: 'CWE-1071',
    cleanCodeAttribute: 'COMPLETE',
    tags: ['dead-code', 'empty-block'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Implement the missing behavior or remove the empty block.',
    evidenceRequirement: 'File path, line number, and empty if/else/while/for block.',
    sampleFilePath: 'src/emptyBlock.ts',
    positiveExamples: ['if (isDebugMode) {}'],
    negativeExamples: ['if (isDebugMode) { logDebugState(); }'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\b(?:if|else\s+if|for|while)\s*\([^)]*\)\s*\{\s*\}|\belse\s*\{\s*\}/.test(t)),
  }),
  mntRule({
    id: 'MNT-019',
    title: 'Duplicate case label inside switch statement',
    description: 'Repeating the same case label in a switch statement makes the second branch completely unreachable.',
    severity: 'HIGH',
    cwe: 'CWE-561',
    cleanCodeAttribute: 'LOGICAL',
    tags: ['dead-code', 'switch'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Remove or correct the duplicated switch case constant.',
    evidenceRequirement: 'File path, line number, and duplicated case label.',
    sampleFilePath: 'src/dupCase.ts',
    positiveExamples: ['switch (code) {\n  case "OK":\n    return 1;\n  case "OK":\n    return 2;\n  default:\n    return 0;\n}'],
    negativeExamples: ['switch (code) {\n  case "OK":\n    return 1;\n  case "WARN":\n    return 2;\n  default:\n    return 0;\n}'],
    evaluate: (ctx) => {
      const seen = new Set<string>();
      for (let i = 0; i < ctx.lines.length; i++) {
        const t = (ctx.lines[i] || '').trim();
        if (/^switch\s*\(/.test(t)) seen.clear();
        if ((t.startsWith('case ') || t.startsWith('case\t')) && t.endsWith(':')) {
          const label = t.slice(4, -1).trim();
          if (label && !label.includes(':')) {
            if (seen.has(label)) {
              return [{ lineNumber: i + 1, endLineNumber: i + 1, snippet: t }];
            }
            seen.add(label);
          }
        }
      }
      return [];
    },
  }),
  mntRule({
    id: 'MNT-020',
    title: 'Useless self-assignment (x = x)',
    description: 'Assigning a variable directly to itself has no effect and typically indicates a typo.',
    severity: 'MEDIUM',
    cwe: 'CWE-563',
    cleanCodeAttribute: 'LOGICAL',
    tags: ['dead-code', 'self-assignment'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Fix the target/source identifier or remove the no-op assignment.',
    evidenceRequirement: 'File path, line number, and x = x statement.',
    sampleFilePath: 'src/selfAssign.ts',
    positiveExamples: ['userName = userName;'],
    negativeExamples: ['userName = normalizedUserName;'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^([A-Za-z_]\w*)\s*=\s*\1\s*;$/.test(t)),
  }),
  mntRule({
    id: 'MNT-021',
    title: 'Redundant else block immediately following return or throw',
    description: 'An else block after an early return/throw adds unnecessary indentation without altering control flow.',
    severity: 'LOW',
    cwe: 'CWE-1120',
    cleanCodeAttribute: 'CLEAR',
    tags: ['readability', 'control-flow'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Remove the redundant else wrapper and keep the fallback code at the outer indentation level.',
    evidenceRequirement: 'File path, line number, and else following return/throw.',
    sampleFilePath: 'src/redundantElse.ts',
    positiveExamples: ['if (x < 0) { return 0; } else { return x; }'],
    negativeExamples: ['if (x < 0) { return 0; }\nreturn x;'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bif\s*\([^)]+\)\s*\{\s*(?:return|throw)\b[^}]*\}\s*else\s*\{/.test(t)),
  }),
  mntRule({
    id: 'MNT-022',
    title: 'Commented-out code block left in production source file',
    description: 'Commented-out source code bloats files and rots out of sync; version control preserves code history.',
    severity: 'LOW',
    cwe: 'CWE-1078',
    cleanCodeAttribute: 'CLEAR',
    tags: ['hygiene', 'commented-code'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Delete commented-out code statements and rely on Git history when needed.',
    evidenceRequirement: 'File path, line number, and commented-out statement.',
    sampleFilePath: 'src/legacyComment.ts',
    positiveExamples: ['// const oldResult = legacyCalculate(a, b);'],
    negativeExamples: ['// Calculate total using deterministic rounding per ISO-4217'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => t.includes(';') && /^\/\/\s*(?:const|let|var|return|export\s+function)\s+[A-Za-z_]\w*\b/.test(t),
        { includeComments: true }
      ),
  }),

  // --- Clarity, Hygiene & Evolution (18 rules) ---
  mntRule({
    id: 'MNT-023',
    title: 'Residual console.log / console.debug statement in production code',
    description: 'Leaving ad-hoc console.log or console.debug statements pollutes stdout and bypasses structured logging.',
    severity: 'LOW',
    cwe: 'CWE-532',
    cleanCodeAttribute: 'CONVENTIONAL',
    tags: ['logging', 'hygiene'],
    languages: JS_TS,
    effortMinutes: 2,
    remediation: 'Replace ad-hoc console.log calls with a structured application logger or remove debug output.',
    evidenceRequirement: 'File path, line number, and console.log/debug call.',
    sampleFilePath: 'src/service.ts',
    positiveExamples: ['console.log("debug payload:", item);'],
    negativeExamples: ['logger.info("item processed", { itemId: item.id });'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bconsole\.(?:log|debug|trace)\s*\(/.test(t)),
  }),
  mntRule({
    id: 'MNT-024',
    title: 'Residual Python print() debugging statement in service module',
    description: 'Using bare print() in Python backend services bypasses structured logging levels and observability pipelines.',
    severity: 'LOW',
    cwe: 'CWE-532',
    cleanCodeAttribute: 'CONVENTIONAL',
    tags: ['python', 'logging', 'hygiene'],
    languages: ['Python'],
    effortMinutes: 2,
    remediation: 'Use the standard Python logging module (logger.info / logger.debug).',
    evidenceRequirement: 'Python file, line number, and bare print() call.',
    sampleFilePath: 'app/service.py',
    positiveExamples: ['print("DEBUG user_id=", user_id)'],
    negativeExamples: ['logger.debug("Processing user_id=%s", user_id)'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^(?:print)\s*\(/.test(t)),
  }),
  mntRule({
    id: 'MNT-025',
    title: 'Untracked TODO / FIXME comment without issue ticket or target date',
    description: 'Orphan TODO/FIXME comments without an issue reference (e.g. JIRA-123, #45, 2026-12-31) accumulate unowned technical debt.',
    severity: 'LOW',
    cwe: 'CWE-546',
    cleanCodeAttribute: 'COMPLETE',
    tags: ['tech-debt', 'todo'],
    languages: CORE_LANGS,
    effortMinutes: 5,
    remediation: 'Resolve the TODO or attach a tracked issue ID (e.g. TODO(WH-142): ...).',
    evidenceRequirement: 'File path, line number, and untracked TODO/FIXME comment.',
    sampleFilePath: 'src/pending.ts',
    positiveExamples: ['// TODO: refactor this later'],
    negativeExamples: ['// TODO(WH-420): migrate to streaming parser by 2026-12-31'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /(?:\/\/|#|\/\*)\s*(?:TODO|FIXME)\b/i.test(t) &&
          !/(?:\([A-Z]+-\d+\)|#\d+|20\d{2}-\d{2}-\d{2})/.test(t),
        { includeComments: true }
      ),
  }),
  mntRule({
    id: 'MNT-026',
    title: 'Explicit TypeScript "any" type annotation disables static type checking',
    description: 'Using `: any` or `as any` bypasses TypeScript type safety and masks contract mismatches.',
    severity: 'LOW',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'CLEAR',
    tags: ['typescript', 'type-safety'],
    languages: ['TypeScript'],
    effortMinutes: 5,
    remediation: 'Use concrete interfaces, generics, or unknown with explicit type guards.',
    evidenceRequirement: 'TypeScript file, line number, and `: any` or `as any` usage.',
    sampleFilePath: 'src/typed.ts',
    positiveExamples: ['export function normalize(input: any) { return input; }'],
    negativeExamples: ['export function normalize(input: unknown): Record<string, unknown> { return Object(input); }'],
    evaluate: (ctx) => scanLines(ctx, (t) => /:\s*any\b|\bas\s+any\b/.test(t)),
  }),
  mntRule({
    id: 'MNT-027',
    title: 'Indiscriminate TypeScript ignore suppression directive',
    description: 'Using an inline TypeScript ignore directive hides all compiler errors on the next line without failing when the underlying issue is fixed.',
    severity: 'MEDIUM',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'TRUSTWORTHY',
    tags: ['typescript', 'suppression'],
    languages: ['TypeScript'],
    effortMinutes: 10,
    remediation: 'Fix the underlying type mismatch instead of suppressing the TypeScript compiler.',
    evidenceRequirement: 'TypeScript file, line number, and TypeScript ignore suppression comment.',
    sampleFilePath: 'src/suppressTs.ts',
    positiveExamples: [`// ${joinParts('@ts', '-ignore')}\nconst value: number = "bad";`],
    negativeExamples: ['const value: number = Number("42");'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => new RegExp(`${joinParts('@ts', '-ignore')}\\b`).test(t), { includeComments: true }),
  }),
  mntRule({
    id: 'MNT-028',
    title: 'Blanket unscoped ESLint disable directive',
    description: 'Disabling all ESLint checks with an unscoped disable comment hides security and reliability findings.',
    severity: 'MEDIUM',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'TRUSTWORTHY',
    tags: ['lint', 'suppression'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Resolve the lint issue directly or scope suppressions to a justified single rule.',
    evidenceRequirement: 'File path, line number, and unscoped ESLint disable comment.',
    sampleFilePath: 'src/suppressLint.ts',
    positiveExamples: [`/* ${joinParts('eslint', '-disable')} */\nexport const x = 1;`],
    negativeExamples: ['export const x = 1;'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => new RegExp(`(?:\\/\\/|\\/\\*)\\s*${joinParts('eslint', '-disable')}(?:-next-line)?\\s*(?:\\*\\/|$)`).test(t),
        { includeComments: true }
      ),
  }),
  mntRule({
    id: 'MNT-029',
    title: 'Inline static-gate suppression directive bypassing quality gates',
    description: 'Using inline static-gate suppression directives disables all static rules on a line without structured audit trail justification.',
    severity: 'MEDIUM',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'TRUSTWORTHY',
    tags: ['suppression', 'governance'],
    languages: CORE_LANGS,
    effortMinutes: 10,
    remediation: 'Fix the underlying finding or record an audited triage decision in the governance workflow.',
    evidenceRequirement: 'File path, line number, and inline static-gate suppression comment directive.',
    sampleFilePath: 'src/nosonarSample.ts',
    positiveExamples: [`const risky = 1; // ${joinParts('NO', 'SONAR')}`],
    negativeExamples: ['const safe = 1;'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => new RegExp(`(?:\\/\\/|\\/\\*|#)\\s*${joinParts('NO', 'SONAR')}\\b`, 'i').test(t),
        { includeComments: true, allowSuppressed: true }
      ),
  }),
  mntRule({
    id: 'MNT-030',
    title: 'Unexplained magic numeric literal in conditional business logic',
    description: 'Hardcoded multi-digit numbers directly inside business conditionals obscure domain meaning and duplicate constants.',
    severity: 'LOW',
    cwe: 'CWE-1106',
    cleanCodeAttribute: 'CLEAR',
    tags: ['magic-number', 'readability'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Extract domain numbers into descriptive named constants (e.g. MAX_RETRY_WINDOW_MS).',
    evidenceRequirement: 'File path, line number, and magic numeric threshold inside if().',
    sampleFilePath: 'src/pricing.ts',
    positiveExamples: ['if (orderTotal > 86400 && retryCount > 47) { applyFee(); }'],
    negativeExamples: ['const MAX_WINDOW_SECONDS = 86400;\nif (orderTotal > MAX_WINDOW_SECONDS) { applyFee(); }'],
    evaluate: (ctx) => scanLines(ctx, hasMagicNumberInIf),
  }),
  mntRule({
    id: 'MNT-031',
    title: 'Excessive module coupling (> 15 imports in a single module)',
    description: 'Importing more than 15 dependencies into a single file signals high efferent coupling and fragile boundaries.',
    severity: 'MEDIUM',
    cwe: 'CWE-1047',
    cleanCodeAttribute: 'MODULAR',
    tags: ['coupling', 'architecture'],
    languages: CORE_LANGS,
    requiresAst: true,
    effortMinutes: 25,
    remediation: 'Refactor into smaller cohesive modules with narrower dependency surfaces.',
    evidenceRequirement: 'File path and total import count > 15.',
    sampleFilePath: 'src/coupled.ts',
    positiveExamples: [buildManyImportsExample(17)],
    negativeExamples: ['import { helper } from "./helper";\nexport const out = helper();'],
    evaluate: (ctx) =>
      ctx.parseResult.imports.length > 15
        ? [{ lineNumber: 1, endLineNumber: 1, snippet: `Module has ${ctx.parseResult.imports.length} imports (> 15)` }]
        : [],
  }),
  mntRule({
    id: 'MNT-032',
    title: 'Legacy function-scoped var declaration used instead of const or let',
    description: 'Using var introduces hoisting and block-scope leakage bugs compared to const/let.',
    severity: 'LOW',
    cwe: 'CWE-1109',
    cleanCodeAttribute: 'CONVENTIONAL',
    tags: ['modern-js', 'scoping'],
    languages: JS_TS,
    effortMinutes: 2,
    remediation: 'Replace var with const (preferred) or block-scoped let.',
    evidenceRequirement: 'File path, line number, and var declaration.',
    sampleFilePath: 'src/legacyVar.js',
    positiveExamples: ['var counter = 0;'],
    negativeExamples: ['let counter = 0;'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^var\s+[A-Za-z_$][\w$]*/.test(t)),
  }),
  mntRule({
    id: 'MNT-033',
    title: 'Debugger statement committed in source code',
    description: 'Leaving debugger; statements halts browser DevTools or attached Node.js inspectors in runtime environments.',
    severity: 'MEDIUM',
    cwe: 'CWE-489',
    cleanCodeAttribute: 'CONVENTIONAL',
    tags: ['hygiene', 'debugger'],
    languages: JS_TS,
    effortMinutes: 2,
    remediation: 'Remove all debugger statements prior to committing code.',
    evidenceRequirement: 'File path, line number, and debugger; statement.',
    sampleFilePath: 'src/debugLeftover.ts',
    positiveExamples: ['export function step(x: number) {\n  debugger;\n  return x;\n}'],
    negativeExamples: ['export function step(x: number) {\n  return x;\n}'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^debugger\s*;?$/.test(t)),
  }),
  mntRule({
    id: 'MNT-034',
    title: 'Blocking browser dialog (window.alert / confirm / prompt) used in application code',
    description: 'Native alert/confirm/prompt dialogs freeze UI threads and fail inside sandboxed iframes.',
    severity: 'MEDIUM',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'RESPECTFUL',
    tags: ['ui', 'ux', 'iframe'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Use accessible in-app modal or toast notification components.',
    evidenceRequirement: 'File path, line number, and window.alert/confirm/prompt invocation.',
    sampleFilePath: 'src/AlertBox.tsx',
    positiveExamples: ['window.alert("Saved successfully");'],
    negativeExamples: ['showToast("Saved successfully");'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bwindow\.(?:alert|confirm|prompt)\s*\(/.test(t)),
  }),
  mntRule({
    id: 'MNT-035',
    title: 'Chained TypeScript non-null assertions (!.) bypassing null safety',
    description: 'Chaining multiple non-null assertions (a!.b!.c) defeats strictNullChecks and risks TypeError at runtime.',
    severity: 'MEDIUM',
    cwe: 'CWE-476',
    cleanCodeAttribute: 'COMPLETE',
    tags: ['typescript', 'null-safety'],
    languages: ['TypeScript'],
    effortMinutes: 10,
    remediation: 'Use optional chaining (?.) with explicit null guards or default values (??).',
    evidenceRequirement: 'TypeScript file, line number, and chained !. assertions.',
    sampleFilePath: 'src/nullAssert.ts',
    positiveExamples: ['const city = user!.profile!.address!.city;'],
    negativeExamples: ['const city = user?.profile?.address?.city ?? "Unknown";'],
    evaluate: (ctx) => scanLines(ctx, (t) => /[A-Za-z_]\w*!\.[A-Za-z_]\w*!\./.test(t)),
  }),
  mntRule({
    id: 'MNT-036',
    title: 'Wildcard namespace import (from module import *) obscures symbol provenance',
    description: 'Wildcard imports pollute local namespaces, prevent dead-code tree-shaking, and hide symbol origins.',
    severity: 'LOW',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'IDENTIFIABLE',
    tags: ['imports', 'python'],
    languages: ['Python'],
    effortMinutes: 5,
    remediation: 'Import specific named symbols explicitly (from module import symbol_a, symbol_b).',
    evidenceRequirement: 'Python file, line number, and wildcard import statement.',
    sampleFilePath: 'app/imports.py',
    positiveExamples: ['from utils.crypto import *'],
    negativeExamples: ['from utils.crypto import derive_key'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^from\s+[A-Za-z0-9_.]+\s+import\s+\*/.test(t)),
  }),
  mntRule({
    id: 'MNT-037',
    title: 'Deep relative parent import traversal (../../../../) signals architectural coupling',
    description: 'Traversing 4 or more parent directories via ../../../../ creates brittle paths tightly coupled to folder layout.',
    severity: 'LOW',
    cwe: 'CWE-1047',
    cleanCodeAttribute: 'MODULAR',
    tags: ['imports', 'architecture'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Expose a clean barrel/port module or refactor shared helpers to a common layer.',
    evidenceRequirement: 'File path, line number, and import path with >= 4 parent traversals.',
    sampleFilePath: 'src/a/b/c/d/deep.ts',
    positiveExamples: ['import { coreFn } from "../../../../shared/core";'],
    negativeExamples: ['import { coreFn } from "../shared/core";'],
    evaluate: (ctx) => scanLines(ctx, (t) => /from\s+['"](?:\.\.\/){4,}/.test(t)),
  }),
  mntRule({
    id: 'MNT-038',
    title: 'Throwing primitive string literal instead of Error object',
    description: 'Throwing raw strings loses stack traces and breaks instanceof Error handling in catch blocks.',
    severity: 'MEDIUM',
    cwe: 'CWE-755',
    cleanCodeAttribute: 'CONVENTIONAL',
    tags: ['error-handling', 'exceptions'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Throw an Error instance or custom Error subclass: throw new Error("message").',
    evidenceRequirement: 'File path, line number, and throw "..." statement.',
    sampleFilePath: 'src/errors.ts',
    positiveExamples: ['throw "Invalid configuration state";'],
    negativeExamples: ['throw new Error("Invalid configuration state");'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bthrow\s+['"`][^'"`]+['"`]/.test(t)),
  }),
  mntRule({
    id: 'MNT-039',
    title: 'Hardcoded localhost/127.0.0.1 API endpoint inside service logic',
    description: 'Hardcoding loopback service URLs inside business code breaks containerized and multi-environment deployments.',
    severity: 'LOW',
    cwe: 'CWE-547',
    cleanCodeAttribute: 'MODULAR',
    tags: ['configuration', 'portability'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Read service base URLs from environment variables with validated configuration defaults.',
    evidenceRequirement: 'File path, line number, and hardcoded localhost fetch/axios URL.',
    sampleFilePath: 'src/billingClient.ts',
    positiveExamples: ['const res = await fetch("http://localhost:4500/api/invoices");'],
    negativeExamples: ['const res = await fetch(`${config.billingBaseUrl}/api/invoices`);'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\b(?:fetch|axios\.\w+)\s*\(\s*['"]https?:\/\/(?:localhost|127\.0\.0\.1):\d+/i.test(t)),
  }),
  mntRule({
    id: 'MNT-040',
    title: 'Duplicate import statements from the same module specifier',
    description: 'Importing the same module multiple times in one file fragments dependency declarations.',
    severity: 'LOW',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'FORMATTED',
    tags: ['imports', 'hygiene'],
    languages: JS_TS,
    requiresAst: true,
    effortMinutes: 2,
    remediation: 'Merge duplicate import statements from the same module path into a single declaration.',
    evidenceRequirement: 'File path, line number, and repeated module import specifier.',
    sampleFilePath: 'src/dupImport.ts',
    positiveExamples: ['import { a } from "./utils";\nimport { b } from "./utils";\nexport const sum = a + b;'],
    negativeExamples: ['import { a, b } from "./utils";\nexport const sum = a + b;'],
    evaluate: (ctx) => {
      const seen = new Set<string>();
      return scanAstImports(ctx, (imp) => {
        if (seen.has(imp.sourcePath)) return `duplicate import "${imp.sourcePath}"`;
        seen.add(imp.sourcePath);
        return false;
      });
    },
  }),
];

export const MAINTAINABILITY_MQR_PACK: RulePackBundle = {
  metadata: buildPackMetadata(PACK_ID, 'WinHood Maintainability & MQR Clean Code RulePack (40 Rules)', MAINTAINABILITY_MQR_SPECS),
  specs: MAINTAINABILITY_MQR_SPECS,
};
