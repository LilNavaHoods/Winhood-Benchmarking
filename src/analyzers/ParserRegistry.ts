import path from 'node:path';
import { parse as babelParse, type ParserPlugin } from '@babel/parser';
import {
  detectPluginFormat,
  parseCssStructuralAst,
  parseExtendedBraceLanguage,
  parseHtmlStructuralAst,
  parseIacConfigStructural,
  parsePowerShellStructuralAst,
  parseRubyStructuralAst,
  parseShellStructuralAst,
} from './ExtendedLanguageParsers';
import { TreeSitterBridge } from './TreeSitterBridge';
import type {
  AstAnalyticalDepth,
  AstCallSite,
  AstFunctionNode,
  AstImportNode,
  AstIssueCandidate,
  AstParseResult,
  AstParserKind,
  PluginSupportedLanguage,
  SupportedAstLanguage,
} from './types';

function shannonEntropy(input: string): number {
  if (!input || input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const SECRET_IDENTIFIER_HINT =
  /(secret|password|passwd|masterkey|master_key|apikey|api_key|privatekey|private_key|auth_token|access_token|jwt_secret|db_pass)/i;
const PLACEHOLDER_SECRET_HINT =
  /^(example|placeholder|changeme|your[_-]|dummy|mock|test[_-]?token|xxx+|000+)$/i;

const SANITIZER_CONTEXT_MAP = new Map<
  string,
  'NUMERIC' | 'URL_ENCODE' | 'HTML_ESCAPE' | 'PATH_BASENAME' | 'CRYPTO_KDF' | 'SQL_PREPARED' | 'GENERIC_SCHEMA'
>([
  ['parseInt', 'NUMERIC'],
  ['Number', 'NUMERIC'],
  ['parseFloat', 'NUMERIC'],
  ['Boolean', 'NUMERIC'],
  ['encodeURIComponent', 'URL_ENCODE'],
  ['encodeURI', 'URL_ENCODE'],
  ['escapeHtml', 'HTML_ESCAPE'],
  ['sanitizeHtml', 'HTML_ESCAPE'],
  ['basename', 'PATH_BASENAME'],
  ['pbkdf2Sync', 'CRYPTO_KDF'],
  ['scryptSync', 'CRYPTO_KDF'],
  ['createHmac', 'CRYPTO_KDF'],
  ['zodParse', 'GENERIC_SCHEMA'],
  ['sanitize', 'GENERIC_SCHEMA'],
]);

function classifySanitizerContext(
  calleeTxt: string,
  shortCallee: string
):
  | 'NUMERIC'
  | 'URL_ENCODE'
  | 'HTML_ESCAPE'
  | 'PATH_BASENAME'
  | 'CRYPTO_KDF'
  | 'SQL_PREPARED'
  | 'GENERIC_SCHEMA'
  | undefined {
  const direct = SANITIZER_CONTEXT_MAP.get(shortCallee) || SANITIZER_CONTEXT_MAP.get(calleeTxt);
  if (direct) return direct;
  if (/escapeHtml|sanitizeHtml/i.test(calleeTxt)) return 'HTML_ESCAPE';
  if (/prepared|parameterized|prepareStatement/i.test(calleeTxt)) return 'SQL_PREPARED';
  if (/sanitize|allowlist|validateSchema|zod/i.test(calleeTxt)) return 'GENERIC_SCHEMA';
  return undefined;
}

const SQL_KEYWORD_PATTERN = /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|MERGE|EXEC)\b/i;

function isBabelAstNodeObject(v: unknown): boolean {
  return Boolean(
    v && typeof v === 'object' && !Array.isArray(v) && typeof (v as { type?: unknown }).type === 'string'
  );
}

function extractTodoCommentLines(
  comments: Array<{ value?: string; loc?: { start?: { line?: number } } }> | undefined
): number[] {
  const todoCommentLines: number[] = [];
  if (!Array.isArray(comments)) return todoCommentLines;
  for (const c of comments) {
    const val = String(c?.value || '');
    if (/\b(TODO|FIXME|HACK)\b/i.test(val) && !/\bNOSONAR\b/i.test(val)) {
      const lno = c?.loc?.start?.line;
      if (typeof lno === 'number') todoCommentLines.push(lno);
    }
  }
  return todoCommentLines;
}

interface SimpleToken {
  type: 'IDENT' | 'KEYWORD' | 'STRING' | 'NUMBER' | 'PUNCT' | 'COMMENT';
  value: string;
  line: number;
}

function tokenizeGenericSource(
  content: string,
  keywords: Set<string>,
  hashComments: boolean
): SimpleToken[] {
  const tokens: SimpleToken[] = [];
  let i = 0;
  let line = 1;
  const n = content.length;

  while (i < n) {
    const ch = content[i]!;
    const next = content[i + 1] || '';

    if (ch === '\n') {
      line += 1;
      i += 1;
      continue;
    }
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    // Line comments
    if ((ch === '/' && next === '/') || (hashComments && ch === '#') || (ch === '-' && next === '-')) {
      const startLine = line;
      let buf = '';
      while (i < n && content[i] !== '\n') {
        buf += content[i];
        i += 1;
      }
      tokens.push({ type: 'COMMENT', value: buf, line: startLine });
      continue;
    }

    // Block comments
    if (ch === '/' && next === '*') {
      const startLine = line;
      let buf = '/*';
      i += 2;
      while (i < n && !(content[i] === '*' && content[i + 1] === '/')) {
        if (content[i] === '\n') line += 1;
        buf += content[i];
        i += 1;
      }
      if (i < n) {
        buf += '*/';
        i += 2;
      }
      tokens.push({ type: 'COMMENT', value: buf, line: startLine });
      continue;
    }

    // Strings (' " `)
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      const startLine = line;
      let buf = quote;
      i += 1;
      while (i < n) {
        const c = content[i]!;
        if (c === '\n') line += 1;
        if (c === '\\' && i + 1 < n) {
          buf += c + content[i + 1];
          i += 2;
          continue;
        }
        buf += c;
        i += 1;
        if (c === quote) break;
      }
      tokens.push({ type: 'STRING', value: buf, line: startLine });
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      let buf = '';
      const startLine = line;
      while (i < n && /[0-9a-fA-Fx._]/.test(content[i]!)) {
        buf += content[i];
        i += 1;
      }
      tokens.push({ type: 'NUMBER', value: buf, line: startLine });
      continue;
    }

    // Identifiers / keywords
    if (/[a-zA-Z_$]/.test(ch)) {
      let buf = '';
      const startLine = line;
      while (i < n && /[a-zA-Z0-9_$]/.test(content[i]!)) {
        buf += content[i];
        i += 1;
      }
      tokens.push({
        type: keywords.has(buf) || keywords.has(buf.toUpperCase()) ? 'KEYWORD' : 'IDENT',
        value: buf,
        line: startLine,
      });
      continue;
    }

    tokens.push({ type: 'PUNCT', value: ch, line });
    i += 1;
  }

  return tokens;
}

const EXTENSION_TO_LANGUAGE: Record<string, SupportedAstLanguage> = {
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.mts': 'TypeScript',
  '.cts': 'TypeScript',
  '.js': 'JavaScript',
  '.jsx': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.py': 'Python',
  '.pyi': 'Python',
  '.java': 'Java',
  '.cs': 'C#',
  '.go': 'Go',
  '.rs': 'Rust',
  '.php': 'PHP',
  '.phtml': 'PHP',
  '.c': 'C',
  '.h': 'C',
  '.cpp': 'C++',
  '.cc': 'C++',
  '.cxx': 'C++',
  '.hpp': 'C++',
  '.hh': 'C++',
  '.hxx': 'C++',
  '.kt': 'Kotlin',
  '.kts': 'Kotlin',
  '.rb': 'Ruby',
  '.rake': 'Ruby',
  '.swift': 'Swift',
  '.dart': 'Dart',
  '.sql': 'SQL',
  '.psql': 'SQL',
  '.plsql': 'SQL',
  '.sh': 'Shell',
  '.bash': 'Shell',
  '.zsh': 'Shell',
  '.ps1': 'PowerShell',
  '.psm1': 'PowerShell',
  '.psd1': 'PowerShell',
  '.html': 'HTML',
  '.htm': 'HTML',
  '.css': 'CSS',
  '.scss': 'CSS',
  '.sass': 'CSS',
  '.less': 'CSS',
};

const IAC_CONFIG_FORMATS = new Set<PluginSupportedLanguage>([
  'Terraform',
  'Kubernetes',
  'Helm',
  'Dockerfile',
  'GitHubActions',
  'GitLabCI',
  'Ansible',
  'CloudFormation',
  'YAML',
  'JSON',
]);

export type AnalyticalCapabilityTier = 'A' | 'B' | 'C';

export interface LanguageAnalyticalCapability {
  language: PluginSupportedLanguage;
  tier: AnalyticalCapabilityTier;
  parserKind: AstParserKind;
  analyticalDepth: AstAnalyticalDepth;
  analysisModeKinds: Array<
    | 'FULL_AST'
    | 'TREE_SITTER_AST'
    | 'STRUCTURAL_AST'
    | 'IAC_STRUCTURAL'
    | 'LEXICAL'
    | 'RULE_BASED'
    | 'INTERPROCEDURAL'
    | 'INTRAPROCEDURAL'
    | 'NOT_EXECUTED'
  >;
  taintScope: 'INTERPROCEDURAL' | 'INTRAPROCEDURAL' | 'NONE';
  parserEngine: string;
  supportsCrossFileTaint: boolean;
  supportsFullSyntaxTree: boolean;
  treeSitterWasmAvailable?: boolean;
  limitations: string[];
}

function buildTierBCapability(
  language: SupportedAstLanguage,
  tier: AnalyticalCapabilityTier,
  fallbackEngine: string,
  taintScope: 'INTERPROCEDURAL' | 'INTRAPROCEDURAL' | 'NONE',
  supportsCrossFileTaint: boolean,
  baseLimitations: string[]
): LanguageAnalyticalCapability {
  const hasWasm = TreeSitterBridge.isGrammarAvailable(language);
  const wasmFile = TreeSitterBridge.getGrammarFileName(language);
  const slug = language.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  const limitations = hasWasm
    ? baseLimitations
    : [
        ...baseLimitations,
        ...(wasmFile
          ? [
              `Gramática Tree-sitter WASM offline (${wasmFile}) não instalada neste host; operando em fallback estrutural honesto (STRUCTURAL_AST).`,
            ]
          : []),
      ];

  return {
    language,
    tier,
    parserKind: hasWasm ? 'TREE_SITTER_WASM' : 'STRUCTURAL_PARSER',
    analyticalDepth: hasWasm ? 'TREE_SITTER_AST' : 'STRUCTURAL_AST',
    analysisModeKinds: hasWasm
      ? ['TREE_SITTER_AST', taintScope === 'NONE' ? 'RULE_BASED' : taintScope, 'RULE_BASED']
      : ['STRUCTURAL_AST', 'LEXICAL', taintScope === 'NONE' ? 'RULE_BASED' : taintScope, 'RULE_BASED'],
    taintScope,
    parserEngine: hasWasm ? `web-tree-sitter-wasm-${slug}` : fallbackEngine,
    supportsCrossFileTaint,
    supportsFullSyntaxTree: hasWasm,
    treeSitterWasmAvailable: hasWasm,
    limitations,
  };
}

function buildTierCIacCapability(
  language: PluginSupportedLanguage,
  parserEngine: string,
  limitation: string
): LanguageAnalyticalCapability {
  return {
    language,
    tier: 'C',
    parserKind: 'IAC_PARSER',
    analyticalDepth: 'IAC_STRUCTURAL',
    analysisModeKinds: ['IAC_STRUCTURAL', 'RULE_BASED'],
    taintScope: 'NONE',
    parserEngine,
    supportsCrossFileTaint: false,
    supportsFullSyntaxTree: false,
    treeSitterWasmAvailable: false,
    limitations: [limitation],
  };
}

function resolveAnalyticalDepth(rawResult: AstParseResult): AstAnalyticalDepth {
  if (rawResult.parserKind === 'UNSUPPORTED' || !rawResult.astParsed) {
    return 'UNSUPPORTED';
  }
  if ((rawResult.errorCount ?? 0) > 0) {
    return 'PARTIAL_RECOVERY';
  }
  if (rawResult.parserKind === 'BABEL_AST') return 'FULL_AST';
  if (rawResult.parserKind === 'TREE_SITTER_WASM') return 'TREE_SITTER_AST';
  if (rawResult.parserKind === 'IAC_PARSER') return 'IAC_STRUCTURAL';
  return 'STRUCTURAL_AST';
}

function attachLineMetrics(result: AstParseResult, content: string): AstParseResult {
  if (result.codeLines !== undefined && result.commentLines !== undefined) {
    return result;
  }
  const lines = content.split(/\r?\n/);
  const nonEmpty = lines.filter((l) => l.trim().length > 0).length;
  const codeLines = result.loc;
  const commentLines = Math.max(0, nonEmpty - codeLines);
  return {
    ...result,
    codeLines,
    commentLines,
  };
}

/**
 * ParserRegistry (M2 — 24+ Languages & Formats, 3 Analytical Tiers)
 * - Tier A: @babel/parser real AST + Interprocedural Taint (TypeScript, JavaScript) & Python.
 * - Tier B: Offline Tree-sitter WASM (when .wasm is present locally) with transparent fallback to dedicated structural parsers.
 * - Tier C: Structural IaC/Config/Web/Script parsers + dedicated security plugins.
 */
export class ParserRegistry {
  public static detectLanguage(filePath: string): SupportedAstLanguage {
    const ext = path.extname(filePath).toLowerCase();
    return EXTENSION_TO_LANGUAGE[ext] || 'Other';
  }

  public static detectFormat(filePath: string, content = ''): PluginSupportedLanguage {
    return detectPluginFormat(filePath, content);
  }

  public static getLanguageAnalyticalCapabilities(): LanguageAnalyticalCapability[] {
    return [
      // Tier A: FULL_AST + Interprocedural Taint
      {
        language: 'TypeScript',
        tier: 'A',
        parserKind: 'BABEL_AST',
        analyticalDepth: 'FULL_AST',
        analysisModeKinds: ['FULL_AST', 'INTERPROCEDURAL', 'INTRAPROCEDURAL', 'RULE_BASED'],
        taintScope: 'INTERPROCEDURAL',
        parserEngine: '@babel/parser',
        supportsCrossFileTaint: true,
        supportsFullSyntaxTree: true,
        treeSitterWasmAvailable: false,
        limitations: [
          'Resolução de chamadas dinâmicas (bracket dispatch, Reflection, eval) é sinalizada como caminho incompleto / confiança reduzida.',
          'Sem compilação de projeto completo (tsc type-checker cross-package); tipos inferidos de dependências externas em node_modules não são resolvidos.',
        ],
      },
      {
        language: 'JavaScript',
        tier: 'A',
        parserKind: 'BABEL_AST',
        analyticalDepth: 'FULL_AST',
        analysisModeKinds: ['FULL_AST', 'INTERPROCEDURAL', 'INTRAPROCEDURAL', 'RULE_BASED'],
        taintScope: 'INTERPROCEDURAL',
        parserEngine: '@babel/parser',
        supportsCrossFileTaint: true,
        supportsFullSyntaxTree: true,
        treeSitterWasmAvailable: false,
        limitations: [
          'Despacho dinâmico em protótipos ou objetos mutados em runtime é sinalizado como caminho incompleto / confiança reduzida.',
          'Análise sensível a caminho completo (path-sensitive symbolic execution) não é executada nativamente.',
        ],
      },
      buildTierBCapability(
        'Python',
        'A',
        'winhood-python-structural-ast-v2',
        'INTERPROCEDURAL',
        true,
        [
          'Parser estrutural baseado em tokens/indentação ou Tree-sitter WASM local (não utiliza AST interno do interpretador CPython).',
          'Metaprogramação, decorators complexos e atribuições dinâmicas requerem analisador externo isolado (Ruff/Bandit/Semgrep) no scanner worker.',
        ]
      ),
      // Tier B: TREE_SITTER_AST / STRUCTURAL_AST + Semgrep Worker
      buildTierBCapability('Java', 'B', 'winhood-java-structural-ast-v2', 'INTERPROCEDURAL', true, [
        'Sem resolução de bytecode javac ou hierarquia completa de herança/DI Spring; complemente com SpotBugs/Semgrep no worker isolado.',
      ]),
      buildTierBCapability('C#', 'B', 'winhood-c#-structural-ast-v2', 'INTERPROCEDURAL', true, [
        'Sem compilação Roslyn/MSBuild nativa no motor embarcado; LINQ/EF Core e DI ASP.NET exigem Roslyn/Semgrep no worker.',
      ]),
      buildTierBCapability('Go', 'B', 'winhood-go-structural-ast-v2', 'INTERPROCEDURAL', true, [
        'Sem go/types ou análise SSA completa de canais e goroutines.',
      ]),
      buildTierBCapability('Rust', 'B', 'winhood-rust-structural-ast-v2', 'INTRAPROCEDURAL', false, [
        'Sem rustc/MIR/borrow-checker ou expansão de macros procedurais; foco em blocos unsafe, FFI e padrões estruturais.',
      ]),
      buildTierBCapability('PHP', 'B', 'winhood-php-structural-ast-v1', 'INTRAPROCEDURAL', false, [
        'Sem resolução dinâmica de autoloader Composer, variáveis variáveis ($$var) ou eval em runtime.',
      ]),
      buildTierBCapability('C', 'B', 'winhood-c-structural-ast-v1', 'INTRAPROCEDURAL', false, [
        'Análise estrutural sem Compilation Database (compile_commands.json) — macros complexas de pré-processador e regras MISRA completas exigem compilação nativa.',
      ]),
      buildTierBCapability('C++', 'B', 'winhood-cpp-structural-ast-v1', 'INTRAPROCEDURAL', false, [
        'Análise estrutural sem Compilation Database (compile_commands.json) — templates avançados e regras MISRA C++ completas exigem clang/compile_commands.json.',
      ]),
      buildTierBCapability('Kotlin', 'B', 'winhood-kotlin-structural-ast-v1', 'INTRAPROCEDURAL', false, [
        'Sem compilador kotlinc ou resolução completa de coroutines/extensões multi-arquivo.',
      ]),
      buildTierBCapability('Ruby', 'B', 'winhood-ruby-structural-ast-v1', 'INTRAPROCEDURAL', false, [
        'Metaprogramação dinâmica (method_missing, define_method) não é resolvida estaticamente sem execução.',
      ]),
      buildTierBCapability('Swift', 'B', 'winhood-swift-structural-ast-v1', 'INTRAPROCEDURAL', false, [
        'Sem SwiftSyntax/SDK Apple completo; análise focada em funções, imports, complexidade e chamadas.',
      ]),
      buildTierBCapability('Dart', 'B', 'winhood-dart-structural-ast-v1', 'INTRAPROCEDURAL', false, [
        'Sem Dart Analyzer SDK completo; foco em funções, imports, complexidade e fluxos estruturais.',
      ]),
      buildTierBCapability('SQL', 'B', 'winhood-sql-token-ast-v1', 'NONE', false, [
        'Análise léxica/estrutural para DDL/DML e esquema (sem plano de execução ou dialeto completo de stored procedures).',
      ]),
      // Tier C: IAC_STRUCTURAL + Secrets/Config & Scripts/Web
      buildTierCIacCapability('Terraform', 'winhood-iac-terraform-structural-v1', 'Análise estrutural HCL/Terraform sem avaliação de providers/state remoto.'),
      buildTierCIacCapability('Dockerfile', 'winhood-iac-dockerfile-structural-v1', 'Análise estrutural de instruções Dockerfile sem inspeção de camadas da imagem base.'),
      buildTierCIacCapability('Kubernetes', 'winhood-iac-kubernetes-structural-v1', 'Análise estrutural de manifestos YAML Kubernetes sem resolução de admission controllers.'),
      buildTierCIacCapability('Helm', 'winhood-iac-helm-structural-v1', 'Análise estrutural de charts e templates Helm sem renderização helm template completa.'),
      buildTierCIacCapability('GitHubActions', 'winhood-iac-githubactions-structural-v1', 'Análise estrutural de workflows GitHub Actions (permissões, pinagem e expressões).'),
      buildTierCIacCapability('GitLabCI', 'winhood-iac-gitlabci-structural-v1', 'Análise estrutural de pipelines .gitlab-ci.yml (imagens, privilégios, jobs de segurança e variáveis).'),
      buildTierCIacCapability('Ansible', 'winhood-iac-ansible-structural-v1', 'Análise estrutural de playbooks e tasks Ansible (escalação become e validação TLS).'),
      buildTierCIacCapability('CloudFormation', 'winhood-iac-cloudformation-structural-v1', 'Análise estrutural de templates AWS CloudFormation (Security Groups, S3 e IAM).'),
      buildTierCIacCapability('YAML', 'winhood-iac-yaml-structural-v1', 'Análise estrutural de configuração YAML e detecção de segredos.'),
      buildTierCIacCapability('JSON', 'winhood-iac-json-structural-v1', 'Validação sintática JSON, análise de manifestos e detecção de segredos.'),
      buildTierCIacCapability('Shell', 'winhood-shell-structural-ast-v1', 'Análise estrutural de scripts Shell/Bash/Zsh (funções, complexidade e comandos de risco).'),
      buildTierCIacCapability('PowerShell', 'winhood-powershell-structural-ast-v1', 'Análise estrutural de scripts PowerShell (funções, cmdlets, IEX e validação TLS).'),
      buildTierCIacCapability('HTML', 'winhood-html-structural-v1', 'Análise estrutural HTML/DOM (SRI em CDN, nonce CSP e target=_blank).'),
      buildTierCIacCapability('CSS', 'winhood-css-structural-v1', 'Análise estrutural CSS/SCSS/LESS (@import inseguro e referências externas).'),
    ];
  }

  private static parseDedicatedLanguage(
    filePath: string,
    content: string,
    language: SupportedAstLanguage,
    extraLimitations: string[]
  ): AstParseResult | null {
    const withLims = (res: AstParseResult, format: PluginSupportedLanguage): AstParseResult => ({
      ...res,
      detectedFormat: format,
      limitations: [...(res.limitations || []), ...extraLimitations],
    });

    const handlers: Partial<Record<SupportedAstLanguage, () => AstParseResult>> = {
      Python: () => withLims(ParserRegistry.parsePythonStructuralAst(filePath, content), 'Python'),
      Java: () => withLims(ParserRegistry.parseBraceLanguageStructuralAst(filePath, content, 'Java'), 'Java'),
      'C#': () => withLims(ParserRegistry.parseBraceLanguageStructuralAst(filePath, content, 'C#'), 'C#'),
      Go: () => withLims(ParserRegistry.parseBraceLanguageStructuralAst(filePath, content, 'Go'), 'Go'),
      Rust: () => withLims(ParserRegistry.parseBraceLanguageStructuralAst(filePath, content, 'Rust'), 'Rust'),
      SQL: () => withLims(ParserRegistry.parseSqlAst(filePath, content), 'SQL'),
      PHP: () => parseExtendedBraceLanguage(filePath, content, 'PHP', extraLimitations),
      C: () => parseExtendedBraceLanguage(filePath, content, 'C', extraLimitations),
      'C++': () => parseExtendedBraceLanguage(filePath, content, 'C++', extraLimitations),
      Kotlin: () => parseExtendedBraceLanguage(filePath, content, 'Kotlin', extraLimitations),
      Swift: () => parseExtendedBraceLanguage(filePath, content, 'Swift', extraLimitations),
      Dart: () => parseExtendedBraceLanguage(filePath, content, 'Dart', extraLimitations),
      Ruby: () => parseRubyStructuralAst(filePath, content, extraLimitations),
      Shell: () => parseShellStructuralAst(filePath, content, extraLimitations),
      PowerShell: () => parsePowerShellStructuralAst(filePath, content, extraLimitations),
      HTML: () => parseHtmlStructuralAst(filePath, content),
      CSS: () => parseCssStructuralAst(filePath, content),
    };

    const handler = handlers[language];
    return handler ? handler() : null;
  }

  private static finalizeParseResult(rawResult: AstParseResult, content: string): AstParseResult {
    const withLines = attachLineMetrics(rawResult, content);
    const analyticalDepth = resolveAnalyticalDepth(withLines);
    const calibratedIssues =
      analyticalDepth === 'PARTIAL_RECOVERY'
        ? withLines.issues.map((iss) => ({
            ...iss,
            confidence: iss.confidence === 'HIGH' ? ('MEDIUM' as const) : iss.confidence,
          }))
        : withLines.issues;

    return {
      ...withLines,
      analyticalDepth,
      issues: calibratedIssues,
    };
  }

  public static parseFile(filePath: string, content: string): AstParseResult {
    const language = ParserRegistry.detectLanguage(filePath);

    if (language === 'TypeScript' || language === 'JavaScript') {
      const raw = ParserRegistry.parseTypeScriptOrJsAst(filePath, content, language);
      return ParserRegistry.finalizeParseResult({ ...raw, detectedFormat: language }, content);
    }

    if (language !== 'Other') {
      const tsOutcome = TreeSitterBridge.tryParseCachedSync(filePath, content, language);
      if (tsOutcome.available && tsOutcome.result) {
        const structural = ParserRegistry.parseDedicatedLanguage(filePath, content, language, []);
        const merged: AstParseResult = {
          ...tsOutcome.result,
          issues: structural?.issues || tsOutcome.result.issues,
          hasPreparedStatementSignals:
            tsOutcome.result.hasPreparedStatementSignals || Boolean(structural?.hasPreparedStatementSignals),
          hasCryptoSignals: tsOutcome.result.hasCryptoSignals || Boolean(structural?.hasCryptoSignals),
          hasWeakCryptoSignals: tsOutcome.result.hasWeakCryptoSignals || Boolean(structural?.hasWeakCryptoSignals),
        };
        return ParserRegistry.finalizeParseResult(merged, content);
      }

      const extraLims =
        tsOutcome.limitationMessage && language !== 'HTML' && language !== 'CSS'
          ? [tsOutcome.limitationMessage]
          : [];
      const dedicated = ParserRegistry.parseDedicatedLanguage(filePath, content, language, extraLims);
      if (dedicated) {
        return ParserRegistry.finalizeParseResult(dedicated, content);
      }
    }

    const detectedFormat = ParserRegistry.detectFormat(filePath, content);
    if (IAC_CONFIG_FORMATS.has(detectedFormat)) {
      const iacRes = parseIacConfigStructural(filePath, content, detectedFormat);
      return ParserRegistry.finalizeParseResult(iacRes, content);
    }

    const lines = content.split(/\r?\n/);
    const nonEmpty = lines.filter((l) => l.trim().length > 0).length;
    return {
      filePath,
      language: 'Other',
      detectedFormat: 'Other',
      astParsed: false,
      parserKind: 'UNSUPPORTED',
      analyticalDepth: 'UNSUPPORTED',
      errorCount: 0,
      parserEngine: 'UNSUPPORTED_EXTENSION',
      loc: nonEmpty,
      codeLines: nonEmpty,
      commentLines: 0,
      cyclomaticComplexity: 1,
      cognitiveComplexity: 0,
      imports: [],
      functions: [],
      callSites: [],
      issues: [],
      hasAuditSignals: false,
      hasCryptoSignals: false,
      hasWeakCryptoSignals: false,
      hasPreparedStatementSignals: false,
      limitations: [`Extensão não suportada para análise sintática (${path.extname(filePath) || 'sem extensão'}).`],
    };
  }

  public static async parseFileAsync(
    filePath: string,
    content: string,
    wasmDir?: string
  ): Promise<AstParseResult> {
    const language = ParserRegistry.detectLanguage(filePath);
    if (language !== 'TypeScript' && language !== 'JavaScript' && language !== 'Other') {
      const tsOutcome = await TreeSitterBridge.parseFileAsync(filePath, content, language, wasmDir);
      if (tsOutcome.available && tsOutcome.result) {
        const structural = ParserRegistry.parseDedicatedLanguage(filePath, content, language, []);
        return ParserRegistry.finalizeParseResult(
          {
            ...tsOutcome.result,
            issues: structural?.issues || tsOutcome.result.issues,
          },
          content
        );
      }
    }
    return ParserRegistry.parseFile(filePath, content);
  }

  private static parseTypeScriptOrJsAst(
    filePath: string,
    content: string,
    language: 'TypeScript' | 'JavaScript'
  ): AstParseResult {
    const lines = content.split(/\r?\n/);
    const getSnippet = (lineNo: number): string => (lines[lineNo - 1] || '').trim();
    const isNoSonarLine = (lineNo: number): boolean =>
      /\/\/\s*NOSONAR\b|\/\*\s*NOSONAR\b/i.test(lines[lineNo - 1] || '');
    interface BabelAstNode {
      type?: string;
      name?: string;
      value?: unknown;
      raw?: string;
      cooked?: string;
      operator?: string;
      computed?: boolean;
      pattern?: string;
      importKind?: string;
      start?: number;
      end?: number;
      loc?: { start?: { line?: number }; end?: { line?: number } };
      program?: BabelAstNode;
      object?: BabelAstNode;
      property?: BabelAstNode;
      left?: BabelAstNode;
      right?: BabelAstNode;
      argument?: BabelAstNode;
      parameter?: BabelAstNode;
      callee?: BabelAstNode;
      test?: BabelAstNode | null;
      consequent?: BabelAstNode;
      alternate?: BabelAstNode;
      init?: BabelAstNode;
      body?: BabelAstNode | BabelAstNode[];
      source?: BabelAstNode;
      local?: BabelAstNode;
      key?: BabelAstNode;
      id?: BabelAstNode;
      params?: BabelAstNode[];
      arguments?: BabelAstNode[];
      expressions?: BabelAstNode[];
      quasis?: Array<{ value?: { raw?: string; cooked?: string } }>;
      properties?: BabelAstNode[];
      declarations?: BabelAstNode[];
      specifiers?: BabelAstNode[];
      innerComments?: unknown[];
      comments?: Array<{ value?: string; loc?: { start?: { line?: number } } }>;
      [key: string]: unknown;
    }

    const isAstNode = (v: unknown): v is BabelAstNode => isBabelAstNodeObject(v);

    const getLine = (node: BabelAstNode | null | undefined): number => node?.loc?.start?.line ?? 1;
    const getEndLine = (node: BabelAstNode | null | undefined): number =>
      node?.loc?.end?.line ?? getLine(node);
    const getSourceText = (node: BabelAstNode | null | undefined): string =>
      typeof node?.start === 'number' && typeof node?.end === 'number'
        ? content.slice(node.start, node.end)
        : '';

    const isTs = language === 'TypeScript';
    const isJsx =
      filePath.toLowerCase().endsWith('.tsx') ||
      filePath.toLowerCase().endsWith('.jsx') ||
      (language === 'JavaScript' && /<[A-Z][A-Za-z0-9]*[\s/>]/.test(content));

    let ast: BabelAstNode;
    const parserPlugins: ParserPlugin[] = ['decorators-legacy'];
    if (isTs) parserPlugins.push('typescript');
    if (isJsx) parserPlugins.push('jsx');
    try {
      ast = babelParse(content, {
        sourceType: 'unambiguous',
        errorRecovery: true,
        plugins: parserPlugins,
      }) as unknown as BabelAstNode;
    } catch {
      return {
        filePath,
        language,
        astParsed: false,
        parserKind: 'UNSUPPORTED',
        errorCount: 1,
        parserEngine: 'babel-parser-parse-error',
        loc: lines.filter((l) => l.trim().length > 0 && !l.trim().startsWith('//')).length,
        cyclomaticComplexity: 1,
        cognitiveComplexity: 0,
        imports: [],
        functions: [],
        callSites: [],
        issues: [],
        hasAuditSignals: false,
        hasCryptoSignals: false,
        hasWeakCryptoSignals: false,
        hasPreparedStatementSignals: false,
      };
    }

    const walkAny = (
      node: BabelAstNode | null | undefined,
      cb: (n: BabelAstNode) => boolean | void
    ): void => {
      if (!node || typeof node !== 'object') return;
      if (typeof node.type === 'string') {
        const res = cb(node);
        if (res === false) return;
      }
      for (const key of Object.keys(node)) {
        if (
          key === 'loc' ||
          key === 'start' ||
          key === 'end' ||
          key === 'extra' ||
          key === 'leadingComments' ||
          key === 'trailingComments' ||
          key === 'innerComments'
        ) {
          continue;
        }
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            walkAny(item as BabelAstNode, cb);
          }
        } else if (
          val &&
          typeof val === 'object' &&
          typeof (val as BabelAstNode).type === 'string'
        ) {
          walkAny(val as BabelAstNode, cb);
        }
      }
    };

    const imports: AstImportNode[] = [];
    const functions: AstFunctionNode[] = [];
    const callSites: AstCallSite[] = [];
    const issues: AstIssueCandidate[] = [];

    let totalCyclomatic = 1;
    let totalCognitive = 0;
    let hasAuditSignals = false;
    let hasCryptoSignals = false;
    let hasWeakCryptoSignals = false;
    let hasPreparedStatementSignals = false;

    const usedIdentifiers = new Set<string>();
    const importedIdentMap = new Map<string, { lineNumber: number; sourcePath: string }>();

    // Collect identifiers used outside import declarations for unused-import AST check
    walkAny(ast.program, (node) => {
      if (node.type === 'ImportDeclaration') return false;
      if (node.type === 'Identifier' && typeof node.name === 'string') {
        usedIdentifiers.add(node.name);
      } else if (node.type === 'JSXIdentifier' && typeof node.name === 'string') {
        usedIdentifiers.add(node.name);
      }
    });

    const extractIdentifiersFromExpr = (expr: BabelAstNode | null | undefined): string[] => {
      const ids: string[] = [];
      walkAny(expr, (n) => {
        if (n.type === 'Identifier' && typeof n.name === 'string') {
          ids.push(n.name);
        }
      });
      return Array.from(new Set(ids));
    };

    const getCalleeText = (expr: BabelAstNode | null | undefined): string => {
      if (!expr || typeof expr !== 'object') return '';
      if (expr.type === 'Identifier') return expr.name || '';
      if (expr.type === 'ThisExpression') return 'this';
      if (expr.type === 'Super') return 'super';
      if (expr.type === 'MemberExpression' || expr.type === 'OptionalMemberExpression') {
        const obj = getCalleeText(expr.object);
        const prop =
          expr.property?.name ||
          (typeof expr.property?.value === 'string' ? expr.property.value : '') ||
          getSourceText(expr.property);
        if (expr.computed) {
          return obj ? `${obj}[${prop}]` : `[${prop}]`;
        }
        return obj ? `${obj}.${prop}` : String(prop || '');
      }
      return getSourceText(expr);
    };

    const extractParamName = (p: BabelAstNode | null | undefined): string => {
      if (!p || typeof p !== 'object') return '';
      if (p.type === 'Identifier') return p.name || '';
      if (p.type === 'AssignmentPattern') return extractParamName(p.left);
      if (p.type === 'RestElement') return extractParamName(p.argument);
      if (p.type === 'TSParameterProperty') return extractParamName(p.parameter);
      return getSourceText(p);
    };

    const containsSqlConcat = (node: BabelAstNode | null | undefined): boolean => {
      if (!node || typeof node !== 'object') return false;
      if (node.type === 'BinaryExpression' && node.operator === '+') {
        const text = getSourceText(node);
        let hasSqlLiteral = false;
        walkAny(node, (n) => {
          if (n.type === 'StringLiteral' && SQL_KEYWORD_PATTERN.test(String(n.value || ''))) {
            hasSqlLiteral = true;
          } else if (
            n.type === 'TemplateLiteral' &&
            Array.isArray(n.expressions) &&
            n.expressions.length === 0
          ) {
            const raw = n.quasis?.map((q) => q.value?.raw || '').join('') || '';
            if (SQL_KEYWORD_PATTERN.test(raw)) hasSqlLiteral = true;
          }
        });
        return hasSqlLiteral && extractIdentifiersFromExpr(node).length > 0 && !text.includes('?');
      }
      if (node.type === 'TemplateLiteral' && Array.isArray(node.expressions) && node.expressions.length > 0) {
        const hasSqlQuasi = (node.quasis || []).some((q) =>
          SQL_KEYWORD_PATTERN.test(q.value?.cooked || q.value?.raw || '')
        );
        return hasSqlQuasi;
      }
      return false;
    };

    const FN_NODE_TYPES = new Set([
      'FunctionDeclaration',
      'FunctionExpression',
      'ArrowFunctionExpression',
      'ClassMethod',
      'ObjectMethod',
    ]);

    const COMPLEXITY_NODE_TYPES = new Set([
      'IfStatement',
      'ConditionalExpression',
      'ForStatement',
      'ForOfStatement',
      'ForInStatement',
      'WhileStatement',
      'DoWhileStatement',
      'CatchClause',
    ]);

    const walkFunctionBody = (
      fnNode: BabelAstNode,
      fnName: string,
      isExported: boolean
    ): AstFunctionNode => {
      const startLine = getLine(fnNode);
      const endLine = getEndLine(fnNode);
      const params = (fnNode.params || [])
        .map(extractParamName)
        .filter((p) => p.length > 0);
      let fnCyclomatic = 1;
      let fnCognitive = 0;
      const callsMade: AstCallSite[] = [];
      const variableBindings: AstFunctionNode['variableBindings'] = [];
      const returnValues: string[] = [];

      const visit = (node: BabelAstNode, nesting: number, inTry: boolean): void => {
        if (!node || typeof node !== 'object' || typeof node.type !== 'string') return;

        // Complexity calculation strictly from AST control-flow nodes
        if (
          COMPLEXITY_NODE_TYPES.has(node.type) ||
          (node.type === 'SwitchCase' && node.test !== null)
        ) {
          fnCyclomatic += 1;
          fnCognitive += 1 + nesting;
        } else if (
          node.type === 'LogicalExpression' &&
          (node.operator === '&&' || node.operator === '||' || node.operator === '??')
        ) {
          fnCyclomatic += 1;
          fnCognitive += 1;
        }

        // Dead / Unreachable code after return/throw/break/continue inside BlockStatement
        if (node.type === 'BlockStatement' && Array.isArray(node.body)) {
          let terminated = false;
          for (const stmt of node.body) {
            if (terminated) {
              if (stmt.type === 'FunctionDeclaration' || stmt.type === 'EmptyStatement') continue;
              const lineNo = getLine(stmt);
              issues.push({
                ruleId: 'ts:S1763',
                title: 'Código inalcançável (Dead Code) detectado via AST',
                description:
                  'Instrução declarada após comando de término incondicional (return/throw/break/continue).',
                category: 'CODE_QUALITY',
                severity: 'MEDIUM',
                cwe: 'CWE-561',
                filePath,
                lineNumber: lineNo,
                endLineNumber: getEndLine(stmt),
                snippet: getSnippet(lineNo),
                remediation:
                  'Remover código morto após retorno ou lançar exceção apenas no fluxo condicional correto.',
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 5,
              });
              break;
            }
            if (
              stmt.type === 'ReturnStatement' ||
              stmt.type === 'ThrowStatement' ||
              stmt.type === 'BreakStatement' ||
              stmt.type === 'ContinueStatement'
            ) {
              terminated = true;
            }
          }
        }

        // Empty Catch Clause (respects explanatory comments and NOSONAR)
        if (
          node.type === 'CatchClause' &&
          node.body &&
          !Array.isArray(node.body) &&
          Array.isArray(node.body.body) &&
          node.body.body.length === 0 &&
          !(Array.isArray(node.body.innerComments) && node.body.innerComments.length > 0) &&
          !isNoSonarLine(getLine(node))
        ) {
          const lineNo = getLine(node);
          issues.push({
            ruleId: 'ts:S2486',
            title: 'Bloco catch vazio silencia exceções críticas',
            description:
              'Exceções capturadas sem registro, tratamento ou relançamento ocultam falhas de segurança e confiabilidade.',
            category: 'CODE_QUALITY',
            severity: 'HIGH',
            cwe: 'CWE-390',
            filePath,
            lineNumber: lineNo,
            endLineNumber: getEndLine(node),
            snippet: getSnippet(lineNo),
            remediation: 'Registrar erro de forma estruturada ou propagar exceção controlada.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 10,
          });
        }

        // Explicit `any` keyword
        if (node.type === 'TSAnyKeyword' && !filePath.toLowerCase().includes('test') && !isNoSonarLine(getLine(node))) {
          const lineNo = getLine(node);
          issues.push({
            ruleId: 'ts:S4204',
            title: 'Uso de tipo explícito "any" enfraquece segurança de tipos',
            description:
              'Uso de any desabilita verificação estática do compilador TypeScript na fronteira de dados.',
            category: 'CODE_QUALITY',
            severity: 'LOW',
            cwe: 'CWE-710',
            filePath,
            lineNumber: lineNo,
            endLineNumber: lineNo,
            snippet: getSnippet(lineNo),
            remediation: 'Substituir any por interface tipada ou unknown com type guard.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 5,
          });
        }

        // Variable declarations: SQL concat, Secrets, Taint bindings
        if (node.type === 'VariableDeclarator' && node.init && node.id?.type === 'Identifier') {
          const varName: string = node.id.name || '';
          const lineNo = getLine(node);
          const exprText = getSourceText(node.init);
          const deps = extractIdentifiersFromExpr(node.init);

          let isSanitized = false;
          let sanitizerName: string | undefined;
          let sanitizerContext:
            | 'NUMERIC'
            | 'URL_ENCODE'
            | 'HTML_ESCAPE'
            | 'PATH_BASENAME'
            | 'CRYPTO_KDF'
            | 'SQL_PREPARED'
            | 'GENERIC_SCHEMA'
            | undefined;
          if (node.init.type === 'CallExpression' || node.init.type === 'OptionalCallExpression') {
            const calleeTxt = getCalleeText(node.init.callee);
            const shortCallee = calleeTxt.split('.').pop() || calleeTxt;
            const ctx = classifySanitizerContext(calleeTxt, shortCallee);
            if (ctx) {
              isSanitized = true;
              sanitizerName = calleeTxt;
              sanitizerContext = ctx;
            }
          }

          variableBindings.push({
            varName,
            lineNumber: lineNo,
            expressionText: exprText,
            dependencies: deps,
            isSanitized,
            sanitizerName,
            sanitizerContext,
          });

          // Hardcoded high-entropy secret literal in AST
          if (
            node.init.type === 'StringLiteral' &&
            SECRET_IDENTIFIER_HINT.test(varName) &&
            typeof node.init.value === 'string' &&
            node.init.value.length >= 12 &&
            !PLACEHOLDER_SECRET_HINT.test(node.init.value)
          ) {
            const ent = shannonEntropy(node.init.value);
            if (ent >= 2.8) {
              issues.push({
                ruleId: 'ts:S6418',
                title: `Credencial/Chave hardcoded detectada na variável "${varName}"`,
                description: `Literal string de alta entropia (${ent.toFixed(2)} bits/char) atribuído diretamente em código-fonte.`,
                category: 'SECRETS',
                severity: 'BLOCKER',
                cwe: 'CWE-798',
                filePath,
                lineNumber: lineNo,
                endLineNumber: lineNo,
                snippet: getSnippet(lineNo),
                remediation:
                  'Remover segredo do código-fonte e injetar via vault/KMS ou variável de ambiente.',
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 25,
              });
            }
          }

          // Prepared statement signal
          const initStringVal: string =
            node.init.type === 'StringLiteral' && typeof node.init.value === 'string'
              ? node.init.value
              : node.init.type === 'TemplateLiteral' && node.init.expressions?.length === 0
                ? node.init.quasis?.[0]?.value?.cooked || node.init.quasis?.[0]?.value?.raw || ''
                : '';
          if (
            initStringVal &&
            SQL_KEYWORD_PATTERN.test(initStringVal) &&
            (initStringVal.includes('?') || /\$\d+/.test(initStringVal))
          ) {
            hasPreparedStatementSignals = true;
          }

          // Dynamic SQL construction via binary + or template interpolation
          if (containsSqlConcat(node.init) && !isNoSonarLine(lineNo)) {
            issues.push({
              ruleId: 'ts:S3649',
              title: 'Consulta SQL dinâmica construída por concatenação/interpolação',
              description:
                'String SQL construída dinamicamente com identificadores sem uso de placeholders parametrizados.',
              category: 'SAST',
              severity: 'CRITICAL',
              cwe: 'CWE-89',
              filePath,
              lineNumber: lineNo,
              endLineNumber: lineNo,
              snippet: getSnippet(lineNo),
              remediation: 'Utilizar Prepared Statements com marcadores parametrizados (? ou $1).',
              detectionMethod: 'AST_ANALYSIS',
              confidence: 'HIGH',
              effortMinutes: 30,
            });
          }
        }

        if (node.type === 'AssignmentExpression' && node.right && containsSqlConcat(node.right)) {
          const lineNo = getLine(node);
          if (!isNoSonarLine(lineNo)) {
            issues.push({
              ruleId: 'ts:S3649',
              title: 'Consulta SQL dinâmica construída por concatenação/interpolação',
              description:
                'String SQL atribuída dinamicamente com identificadores sem uso de placeholders parametrizados.',
              category: 'SAST',
              severity: 'CRITICAL',
              cwe: 'CWE-89',
              filePath,
              lineNumber: lineNo,
              endLineNumber: lineNo,
              snippet: getSnippet(lineNo),
              remediation: 'Utilizar Prepared Statements com marcadores parametrizados (? ou $1).',
              detectionMethod: 'AST_ANALYSIS',
              confidence: 'HIGH',
              effortMinutes: 30,
            });
          }
        }

        // Return statements
        if (node.type === 'ReturnStatement' && node.argument) {
          returnValues.push(...extractIdentifiersFromExpr(node.argument));
          if (containsSqlConcat(node.argument)) {
            const lineNo = getLine(node);
            if (!isNoSonarLine(lineNo)) {
              issues.push({
                ruleId: 'ts:S3649',
                title: 'Consulta SQL dinâmica retornada com concatenação/interpolação',
                description:
                  'String SQL construída dinamicamente sem uso de placeholders parametrizados.',
                category: 'SAST',
                severity: 'CRITICAL',
                cwe: 'CWE-89',
                filePath,
                lineNumber: lineNo,
                endLineNumber: lineNo,
                snippet: getSnippet(lineNo),
                remediation: 'Utilizar Prepared Statements com marcadores parametrizados (? ou $1).',
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 30,
              });
            }
          }
        }

        // Call expressions: sinks, crypto, audit signals, call-graph
        if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
          const lineNo = getLine(node);
          const callee = getCalleeText(node.callee);
          const calleeBase = callee.split('.').pop() || callee;
          const args = Array.isArray(node.arguments) ? node.arguments : [];
          const argsText: string[] = args.map((a) => getSourceText(a));
          const argIdentifiers: string[] = Array.from(
            new Set<string>(args.flatMap((a) => extractIdentifiersFromExpr(a)))
          );

          const callSite: AstCallSite = {
            callee,
            calleeBase,
            filePath,
            lineNumber: lineNo,
            argsText,
            argIdentifiers,
            snippet: getSnippet(lineNo),
            enclosingFunction: fnName,
            inTryBlock: inTry,
          };
          callsMade.push(callSite);
          callSites.push(callSite);

          const firstArgStr = args[0]?.type === 'StringLiteral' ? String(args[0].value || '') : '';

          // Crypto detection via AST
          if (/aes-256-gcm|pbkdf2Sync|argon2|scryptSync/i.test(`${callee} ${firstArgStr}`)) {
            hasCryptoSignals = true;
          }
          if (/append.*audit|auditLog|sha256/i.test(`${callee} ${firstArgStr}`)) {
            hasAuditSignals = true;
          }

          // Weak hash / cipher
          if (
            ((/createHash/i.test(callee) && /^(md5|sha1)$/i.test(firstArgStr)) ||
              (/createCipheriv/i.test(callee) && /^(des|rc4)/i.test(firstArgStr)) ||
              /CryptoJS\.(MD5|SHA1)/i.test(callee)) &&
            !isNoSonarLine(lineNo)
          ) {
            hasWeakCryptoSignals = true;
            issues.push({
              ruleId: 'ts:S4790',
              title: `Algoritmo criptográfico fraco (${firstArgStr || calleeBase}) detectado via AST`,
              description:
                'MD5/SHA-1/DES/RC4 possuem colisões ou fraquezas conhecidas e são inadequados para senhas ou integridade crítica.',
              category: 'SAST',
              severity: 'CRITICAL',
              cwe: 'CWE-328',
              filePath,
              lineNumber: lineNo,
              endLineNumber: lineNo,
              snippet: getSnippet(lineNo),
              remediation:
                'Migrar para PBKDF2-HMAC-SHA512 (>= 600.000 iterações), Argon2id ou SHA-256/512.',
              detectionMethod: 'AST_ANALYSIS',
              confidence: 'HIGH',
              effortMinutes: 20,
            });
          }

          // Insecure Math.random() in non-test code (respects NOSONAR)
          if (callee === 'Math.random' && !filePath.toLowerCase().includes('test') && !isNoSonarLine(lineNo)) {
            issues.push({
              ruleId: 'ts:S2245',
              title: 'Gerador pseudoaleatório previsível Math.random() em lógica de aplicação',
              description:
                'Math.random() não é criptograficamente seguro (CSPRNG) e não deve gerar tokens, nonces ou sais.',
              category: 'SAST',
              severity: 'HIGH',
              cwe: 'CWE-338',
              filePath,
              lineNumber: lineNo,
              endLineNumber: lineNo,
              snippet: getSnippet(lineNo),
              remediation: 'Substituir por crypto.randomBytes() ou crypto.randomUUID().',
              detectionMethod: 'AST_ANALYSIS',
              confidence: 'HIGH',
              effortMinutes: 15,
            });
          }

          // Command execution / eval (excludes RegExp.prototype.exec; respects shell: false, static literals & sanitized paths)
          const isChildProcessExec =
            calleeBase === 'execSync' ||
            callee === 'exec' ||
            callee === 'child_process.exec' ||
            callee === 'cp.exec' ||
            callee === 'childProcess.exec';
          if ((isChildProcessExec || callee === 'eval') && !isNoSonarLine(lineNo)) {
            const hasShellFalseOption =
              callee !== 'eval' &&
              args.slice(1).some(
                (opt) =>
                  opt?.type === 'ObjectExpression' &&
                  Array.isArray(opt.properties) &&
                  opt.properties.some(
                    (p) =>
                      p?.type === 'ObjectProperty' &&
                      (p.key?.name === 'shell' || p.key?.value === 'shell') &&
                      (p.value as BabelAstNode | undefined)?.type === 'BooleanLiteral' &&
                      (p.value as BabelAstNode | undefined)?.value === false
                  )
              );

            const cmdArg = args[0];
            let isCmdDynamic =
              Boolean(cmdArg) &&
              ((cmdArg.type === 'TemplateLiteral' && (cmdArg.expressions?.length ?? 0) > 0) ||
                cmdArg.type === 'BinaryExpression' ||
                cmdArg.type === 'Identifier' ||
                cmdArg.type === 'MemberExpression' ||
                cmdArg.type === 'CallExpression');

            // If cmdArg is a local constant bound to a static literal or sanitized value, do not flag as uncontrolled RCE
            if (isCmdDynamic && cmdArg?.type === 'Identifier') {
              const binding = variableBindings.find((b) => b.varName === cmdArg.name);
              if (
                binding &&
                (binding.isSanitized ||
                  (binding.dependencies.length === 0 && /^['"`][^$`]*['"`]$/.test(binding.expressionText.trim())))
              ) {
                isCmdDynamic = false;
              }
            }

            if (isCmdDynamic && !hasShellFalseOption) {
              issues.push({
                ruleId: 'ts:S2076',
                title: `Execução de comando/código dinâmica em ${callee}`,
                description:
                  'Invocação de shell ou eval com argumento dinâmico não controlado permite injeção de comandos arbitrários.',
                category: 'SAST',
                severity: 'BLOCKER',
                cwe: 'CWE-78',
                filePath,
                lineNumber: lineNo,
                endLineNumber: lineNo,
                snippet: getSnippet(lineNo),
                remediation:
                  'Substituir por execFile/spawn com shell: false, lista fixa de argumentos e validação estrita.',
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 30,
              });
            }
          }

          // Direct SQL execution with unsafe argument or bound interpolated SQL variable
          if (/^(query|execute|raw|exec)$/i.test(calleeBase) && args[0]) {
            const sqlVarBinding =
              args[0].type === 'Identifier'
                ? variableBindings.find((b) => b.varName === args[0].name)
                : undefined;
            const hasUnsafeSqlBinding = Boolean(
              sqlVarBinding &&
                !sqlVarBinding.isSanitized &&
                sqlVarBinding.dependencies.length > 0 &&
                /\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b/i.test(sqlVarBinding.expressionText) &&
                (sqlVarBinding.expressionText.includes('+') || sqlVarBinding.expressionText.includes('${'))
            );
            if ((containsSqlConcat(args[0]) || hasUnsafeSqlBinding) && !isNoSonarLine(lineNo)) {
              issues.push({
                ruleId: 'ts:S3649',
                title: 'Execução SQL com string concatenada/interpolada',
                description: 'Consulta passada diretamente a executor SQL com interpolação de expressão.',
                category: 'SAST',
                severity: 'BLOCKER',
                cwe: 'CWE-89',
                filePath,
                lineNumber: lineNo,
                endLineNumber: lineNo,
                snippet: getSnippet(lineNo),
                remediation: 'Usar placeholders parametrizados e binding seguro.',
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 30,
              });
            }
          }
        }

        // new Function(...)
        if (node.type === 'NewExpression' && getCalleeText(node.callee) === 'Function') {
          const lineNo = getLine(node);
          if (!isNoSonarLine(lineNo)) {
            issues.push({
              ruleId: 'ts:S1523',
              title: 'Construção dinâmica via new Function() detectada',
              description:
                'Avaliação dinâmica de código equivale a eval() e expõe superfície de Code Injection.',
              category: 'SAST',
              severity: 'CRITICAL',
              cwe: 'CWE-95',
              filePath,
              lineNumber: lineNo,
              endLineNumber: lineNo,
              snippet: getSnippet(lineNo),
              remediation: 'Substituir por funções estáticas tipadas ou tabela de despacho segura.',
              detectionMethod: 'AST_ANALYSIS',
              confidence: 'HIGH',
              effortMinutes: 25,
            });
          }
        }

        // typescript:S2871 - Array.prototype.sort() invoked without compareFn
        if (
          (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') &&
          node.callee?.type === 'MemberExpression' &&
          getCalleeText(node.callee.property) === 'sort' &&
          Array.isArray(node.arguments) &&
          node.arguments.length === 0 &&
          !isNoSonarLine(getLine(node))
        ) {
          const lineNo = getLine(node);
          issues.push({
            ruleId: 'typescript:S2871',
            title: 'Chamada a Array.prototype.sort() sem função de comparação explícita',
            description:
              'Array.prototype.sort() sem compareFn converte elementos em UTF-16 e ordena lexicograficamente.',
            category: 'CODE_QUALITY',
            severity: 'MEDIUM',
            cwe: 'CWE-682',
            filePath,
            lineNumber: lineNo,
            endLineNumber: lineNo,
            snippet: getSnippet(lineNo),
            remediation: 'Fornecer função de comparação explícita, ex.: .sort((a, b) => a - b) ou localeCompare.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 10,
          });
        }

        // typescript:S3923 & typescript:S2583 - Identical branches & Constant condition
        if ((node.type === 'IfStatement' || node.type === 'ConditionalExpression') && !isNoSonarLine(getLine(node))) {
          const lineNo = getLine(node);
          if (node.test?.type === 'BooleanLiteral') {
            issues.push({
              ruleId: 'typescript:S2583',
              title: 'Condição constante sempre avaliada como verdadeira ou falsa (Dead Store / CFG)',
              description:
                'Expressão condicional literal booleana torna uma ramificação de controle inalcançável.',
              category: 'CODE_QUALITY',
              severity: 'HIGH',
              cwe: 'CWE-570',
              filePath,
              lineNumber: lineNo,
              endLineNumber: lineNo,
              snippet: getSnippet(lineNo),
              remediation: 'Revisar expressão booleana ou remover ramificação morta.',
              detectionMethod: 'AST_ANALYSIS',
              confidence: 'HIGH',
              effortMinutes: 15,
            });
          }
          if (node.consequent && node.alternate) {
            const consTxt = getSourceText(node.consequent).trim();
            const altTxt = getSourceText(node.alternate).trim();
            if (consTxt.length > 0 && consTxt === altTxt) {
              issues.push({
                ruleId: 'typescript:S3923',
                title: 'Ramificações condicionais retornam ou executam blocos idênticos',
                description:
                  'Todas as ramificações de if/else ou operador ternário possuem exatamente a mesma implementação.',
                category: 'CODE_QUALITY',
                severity: 'HIGH',
                cwe: 'CWE-561',
                filePath,
                lineNumber: lineNo,
                endLineNumber: lineNo,
                snippet: getSnippet(lineNo),
                remediation: 'Diferenciar a lógica das ramificações ou remover a estrutura condicional redundante.',
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 15,
              });
            }
          }
        }

        // typescript:S8786 - RegExp literal with super-linear backtracking (nested quantifiers)
        if (node.type === 'RegExpLiteral' && typeof node.pattern === 'string' && !isNoSonarLine(getLine(node))) {
          const pat = node.pattern;
          let hasNestedQuantifier = false;
          let inGroup = false;
          let groupHasQuantifier = false;
          let patIdx = 0;
          while (patIdx < pat.length) {
            const ch = pat[patIdx];
            if (ch === '\\') {
              patIdx += 2;
              continue;
            }
            if (ch === '(') {
              inGroup = true;
              groupHasQuantifier = false;
            } else if (ch === ')') {
              const next = pat[patIdx + 1];
              if (inGroup && groupHasQuantifier && (next === '+' || next === '*')) {
                hasNestedQuantifier = true;
                break;
              }
              inGroup = false;
              groupHasQuantifier = false;
            } else if (inGroup && (ch === '+' || ch === '*')) {
              groupHasQuantifier = true;
            }
            patIdx += 1;
          }
          if (hasNestedQuantifier) {
            const lineNo = getLine(node);
            issues.push({
              ruleId: 'typescript:S8786',
              title: 'Expressão regular vulnerável a ReDoS ou com quantificador redundante',
              description:
                'Padrão RegExp contém repetição aninhada com backtracking exponencial (ReDoS).',
              category: 'SAST',
              severity: 'HIGH',
              cwe: 'CWE-1333',
              filePath,
              lineNumber: lineNo,
              endLineNumber: lineNo,
              snippet: getSnippet(lineNo),
              remediation: 'Reescrever RegExp eliminando quantificadores aninhados ambíguos.',
              detectionMethod: 'AST_ANALYSIS',
              confidence: 'HIGH',
              effortMinutes: 20,
            });
          }
        }

        // typescript:S2310 - Loop counter modified inside ForStatement body
        if (node.type === 'ForStatement' && node.init?.type === 'VariableDeclaration' && node.body && !isNoSonarLine(getLine(node))) {
          const decl = node.init.declarations?.[0];
          const counterName = decl?.id?.type === 'Identifier' ? decl.id.name : null;
          if (counterName && !Array.isArray(node.body)) {
            const bodyText = getSourceText(node.body);
            const mutRegex = new RegExp(`\\b${counterName}\\s*(?:\\+\\+|--|[+\\-*]=|=(?!=))`);
            if (mutRegex.test(bodyText)) {
              const lineNo = getLine(node);
              issues.push({
                ruleId: 'typescript:S2310',
                title: `Contador de laço (${counterName}) modificado diretamente no corpo da iteração`,
                description:
                  'Alterar a variável de controle do for fora da cláusula de atualização dificulta a análise de terminação.',
                category: 'CODE_QUALITY',
                severity: 'MEDIUM',
                cwe: 'CWE-834',
                filePath,
                lineNumber: lineNo,
                endLineNumber: lineNo,
                snippet: getSnippet(lineNo),
                remediation: 'Atualizar o contador apenas na cláusula de incremento do for ou usar while.',
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 15,
              });
            }
          }
        }

        const nextNesting =
          node.type === 'IfStatement' ||
          node.type === 'ForStatement' ||
          node.type === 'ForOfStatement' ||
          node.type === 'ForInStatement' ||
          node.type === 'WhileStatement' ||
          node.type === 'DoWhileStatement' ||
          node.type === 'TryStatement'
            ? nesting + 1
            : nesting;
        const nextInTry = inTry || node.type === 'TryStatement';

        if (node !== fnNode && FN_NODE_TYPES.has(node.type)) {
          return; // Handled separately by outer AST traversal
        }

        for (const key of Object.keys(node)) {
          if (
            key === 'loc' ||
            key === 'start' ||
            key === 'end' ||
            key === 'extra' ||
            key === 'leadingComments' ||
            key === 'trailingComments' ||
            key === 'innerComments'
          ) {
            continue;
          }
          const val = node[key];
          if (Array.isArray(val)) {
            for (const item of val) {
              if (isAstNode(item)) {
                visit(item, nextNesting, nextInTry);
              }
            }
          } else if (isAstNode(val)) {
            visit(val, nextNesting, nextInTry);
          }
        }
      };

      if (fnNode.body && !Array.isArray(fnNode.body)) {
        visit(fnNode.body, 0, false);
      }

      return {
        name: fnName,
        filePath,
        startLine,
        endLine,
        params,
        cyclomaticComplexity: fnCyclomatic,
        cognitiveComplexity: fnCognitive,
        isExported,
        callsMade,
        returnValues: Array.from(new Set<string>(returnValues)),
        variableBindings,
      };
    };

    const traverseTop = (node: BabelAstNode, parentIsExport: boolean): void => {
      if (!node || typeof node !== 'object' || typeof node.type !== 'string') return;

      if (node.type === 'ImportDeclaration' && node.source?.type === 'StringLiteral') {
        const lineNumber = getLine(node);
        const sourcePath = String(node.source.value || '');
        const importedSymbols: AstImportNode['importedSymbols'] = [];
        const isTypeOnlyDecl = node.importKind === 'type' || node.importKind === 'typeof';

        for (const spec of node.specifiers || []) {
          const sym = spec.local?.name;
          if (!sym) continue;
          const isTypeOnlySpec = isTypeOnlyDecl || spec.importKind === 'type' || spec.importKind === 'typeof';
          const usedInBody = isTypeOnlySpec || usedIdentifiers.has(sym);
          importedSymbols.push({ name: sym, lineNumber, usedInBody });
          importedIdentMap.set(sym, { lineNumber, sourcePath });
        }

        imports.push({ sourcePath, importedSymbols, lineNumber });

        if (!isTypeOnlyDecl) {
          for (const sym of importedSymbols) {
            if (!sym.usedInBody) {
              issues.push({
                ruleId: 'ts:S1128',
                title: `Import não utilizado: "${sym.name}"`,
                description: `Símbolo "${sym.name}" importado de "${sourcePath}" não é referenciado no escopo do módulo.`,
                category: 'CODE_QUALITY',
                severity: 'LOW',
                cwe: 'CWE-561',
                filePath,
                lineNumber: sym.lineNumber,
                endLineNumber: sym.lineNumber,
                snippet: getSnippet(sym.lineNumber),
                remediation: `Remover importação não utilizada "${sym.name}".`,
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 2,
              });
            }
          }
        }
      }

      if (node.type === 'FunctionDeclaration') {
        const name = node.id?.name || '<anonymous>';
        const fnInfo = walkFunctionBody(node, name, parentIsExport);
        functions.push(fnInfo);
        totalCyclomatic += Math.max(0, fnInfo.cyclomaticComplexity - 1);
        totalCognitive += fnInfo.cognitiveComplexity;
      } else if (node.type === 'ClassMethod' || node.type === 'ObjectMethod') {
        const name = node.key?.name || node.key?.value || '<method>';
        const isExported = node.accessibility !== 'private';
        const fnInfo = walkFunctionBody(node, String(name), isExported);
        functions.push(fnInfo);
        totalCyclomatic += Math.max(0, fnInfo.cyclomaticComplexity - 1);
        totalCognitive += fnInfo.cognitiveComplexity;
      } else if (node.type === 'VariableDeclaration') {
        for (const decl of node.declarations || []) {
          if (
            decl.init &&
            (decl.init.type === 'ArrowFunctionExpression' || decl.init.type === 'FunctionExpression')
          ) {
            const name =
              (decl.id?.type === 'Identifier' ? decl.id.name : getSourceText(decl.id)) || '<anonymous>';
            const fnInfo = walkFunctionBody(decl.init, name, parentIsExport);
            functions.push(fnInfo);
            totalCyclomatic += Math.max(0, fnInfo.cyclomaticComplexity - 1);
            totalCognitive += fnInfo.cognitiveComplexity;
          } else if (decl.init && decl.id?.type === 'Identifier') {
            const lineNo = getLine(decl);
            const varName: string = decl.id.name || '';
            if (
              decl.init.type === 'StringLiteral' &&
              SECRET_IDENTIFIER_HINT.test(varName) &&
              typeof decl.init.value === 'string' &&
              decl.init.value.length >= 12 &&
              !PLACEHOLDER_SECRET_HINT.test(decl.init.value)
            ) {
              const ent = shannonEntropy(decl.init.value);
              if (ent >= 2.8) {
                issues.push({
                  ruleId: 'ts:S6418',
                  title: `Credencial/Chave hardcoded detectada em "${varName}"`,
                  description: `Literal string de alta entropia (${ent.toFixed(2)} bits/char) declarado no escopo de módulo.`,
                  category: 'SECRETS',
                  severity: 'BLOCKER',
                  cwe: 'CWE-798',
                  filePath,
                  lineNumber: lineNo,
                  endLineNumber: lineNo,
                  snippet: getSnippet(lineNo),
                  remediation: 'Substituir por variável de ambiente protegida ou cofre KMS.',
                  detectionMethod: 'AST_ANALYSIS',
                  confidence: 'HIGH',
                  effortMinutes: 25,
                });
              }
            }
          }
        }
      }

      const childExported =
        node.type === 'ExportNamedDeclaration' || node.type === 'ExportDefaultDeclaration';

      for (const key of Object.keys(node)) {
        if (
          key === 'loc' ||
          key === 'start' ||
          key === 'end' ||
          key === 'extra' ||
          key === 'leadingComments' ||
          key === 'trailingComments' ||
          key === 'innerComments'
        ) {
          continue;
        }
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (isAstNode(item)) {
              traverseTop(item, childExported);
            }
          }
        } else if (isAstNode(val)) {
          traverseTop(val, childExported);
        }
      }
    };

    if (ast.program) {
      traverseTop(ast.program, false);
    }

    const todoCommentLines = extractTodoCommentLines(ast?.comments);

    return {
      filePath,
      language,
      astParsed: true,
      parserKind: 'BABEL_AST',
      errorCount: Array.isArray(ast?.errors) ? ast.errors.length : 0,
      parserEngine: '@babel/parser-ts-js-ast',
      loc: lines.filter((l) => l.trim().length > 0 && !l.trim().startsWith('//')).length,
      cyclomaticComplexity: Math.max(1, totalCyclomatic),
      cognitiveComplexity: totalCognitive,
      imports,
      functions,
      callSites,
      issues,
      hasAuditSignals,
      hasCryptoSignals,
      hasWeakCryptoSignals,
      hasPreparedStatementSignals,
      todoCommentLines,
    };
  }

  private static parsePythonStructuralAst(filePath: string, content: string): AstParseResult {
    const pyKeywords = new Set([
      'def', 'class', 'if', 'elif', 'else', 'for', 'while', 'try', 'except', 'finally',
      'import', 'from', 'as', 'return', 'raise', 'pass', 'and', 'or', 'with', 'lambda',
    ]);
    const tokens = tokenizeGenericSource(content, pyKeywords, true);
    const lines = content.split(/\r?\n/);
    const imports: AstImportNode[] = [];
    const functions: AstFunctionNode[] = [];
    const callSites: AstCallSite[] = [];
    const issues: AstIssueCandidate[] = [];

    let cyclomatic = 1;
    let cognitive = 0;
    let hasWeakCrypto = false;
    let hasCrypto = false;
    let hasPrepared = false;
    let hasAudit = false;
    let currentFn = '<module>';
    let currentFnIndent = -1;

    const getLineIndent = (lineNo: number): number => {
      const raw = lines[lineNo - 1] || '';
      const m = raw.match(/^(\s*)/);
      return m ? m[1]!.length : 0;
    };

    const detectSanitizerContextPy = (expr: string): { isSanitized: boolean; sanitizerName?: string; sanitizerContext?: AstFunctionNode['variableBindings'][number]['sanitizerContext'] } => {
      if (/\b(?:int|float)\s*\(/.test(expr)) return { isSanitized: true, sanitizerName: 'int', sanitizerContext: 'NUMERIC' };
      if (/\b(?:escape|html\.escape|bleach\.clean)\s*\(/.test(expr)) return { isSanitized: true, sanitizerName: 'html.escape', sanitizerContext: 'HTML_ESCAPE' };
      if (/\b(?:os\.path\.basename|Path\([^)]+\)\.name)\b/.test(expr)) return { isSanitized: true, sanitizerName: 'basename', sanitizerContext: 'PATH_BASENAME' };
      if (/\b(?:urllib\.parse\.quote|quote_plus)\s*\(/.test(expr)) return { isSanitized: true, sanitizerName: 'urllib.parse.quote', sanitizerContext: 'URL_ENCODE' };
      return { isSanitized: false };
    };

    for (let idx = 0; idx < tokens.length; idx++) {
      const tok = tokens[idx]!;
      const next = tokens[idx + 1];
      const next2 = tokens[idx + 2];

      if (tok.type === 'COMMENT') continue;

      if (currentFn !== '<module>') {
        const lineIndent = getLineIndent(tok.line);
        const lineText = (lines[tok.line - 1] || '').trim();
        const prevFn = functions.find((f) => f.name === currentFn);
        if (
          prevFn &&
          tok.line > prevFn.startLine &&
          lineText.length > 0 &&
          lineIndent <= currentFnIndent &&
          tok.value !== 'def'
        ) {
          if (prevFn.endLine < tok.line) prevFn.endLine = tok.line - 1;
          currentFn = '<module>';
          currentFnIndent = -1;
        } else if (prevFn) {
          prevFn.endLine = Math.max(prevFn.endLine, tok.line);
        }
      }

      if (tok.type === 'KEYWORD' && (tok.value === 'import' || tok.value === 'from')) {
        if (next && next.type === 'IDENT') {
          imports.push({
            sourcePath: next.value,
            importedSymbols: [{ name: next.value, lineNumber: tok.line, usedInBody: true }],
            lineNumber: tok.line,
          });
        }
      }

      if (tok.type === 'KEYWORD' && tok.value === 'def' && next?.type === 'IDENT') {
        currentFn = next.value;
        currentFnIndent = getLineIndent(tok.line);
        const params: string[] = [];
        let j = idx + 2;
        if (tokens[j]?.value === '(') {
          j += 1;
          let expectParamName = true;
          while (j < tokens.length && tokens[j]!.value !== ')') {
            const pTok = tokens[j]!;
            if (pTok.value === ',') {
              expectParamName = true;
            } else if (pTok.value === ':' || pTok.value === '=') {
              expectParamName = false;
            } else if (expectParamName && pTok.type === 'IDENT' && pTok.value !== 'self' && pTok.value !== 'cls') {
              params.push(pTok.value);
              expectParamName = false;
            }
            j += 1;
          }
        }
        functions.push({
          name: currentFn,
          filePath,
          startLine: tok.line,
          endLine: tok.line,
          params,
          cyclomaticComplexity: 1,
          cognitiveComplexity: 0,
          isExported: !currentFn.startsWith('_'),
          callsMade: [],
          returnValues: [],
          variableBindings: [],
        });
      }

      if (tok.type === 'KEYWORD' && ['if', 'elif', 'for', 'while', 'except', 'and', 'or'].includes(tok.value)) {
        cyclomatic += 1;
        cognitive += 1;
      }

      // return statement in Python
      if (tok.type === 'KEYWORD' && tok.value === 'return' && currentFn !== '<module>') {
        const fnObj = functions.find((f) => f.name === currentFn);
        if (fnObj) {
          let k = idx + 1;
          while (k < tokens.length && tokens[k]!.line === tok.line) {
            if (tokens[k]!.type === 'IDENT') fnObj.returnValues.push(tokens[k]!.value);
            k += 1;
          }
        }
      }

      // except ... : pass
      if (tok.type === 'KEYWORD' && tok.value === 'except') {
        let k = idx + 1;
        while (k < tokens.length && tokens[k]!.value !== ':' && tokens[k]!.line === tok.line) k++;
        if (tokens[k]?.value === ':' && tokens[k + 1]?.value === 'pass') {
          issues.push({
            ruleId: 'py:S108',
            title: 'Bloco except com pass silencia exceções em Python',
            description: 'Captura genérica com pass oculta erros operacionais e de segurança.',
            category: 'CODE_QUALITY',
            severity: 'HIGH',
            cwe: 'CWE-390',
            filePath,
            lineNumber: tok.line,
            endLineNumber: tok.line + 1,
            snippet: (lines[tok.line - 1] || '').trim(),
            remediation: 'Registrar exceção via logging.exception ou relançar erro específico.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 10,
          });
        }
      }

      // Variable bindings & Secrets in Python assignments: ident = expr
      if (tok.type === 'IDENT' && next?.value === '=' && tokens[idx - 1]?.value !== '=') {
        if (currentFn !== '<module>') {
          const fnObj = functions.find((f) => f.name === currentFn);
          if (fnObj) {
            const deps: string[] = [];
            let k = idx + 2;
            while (k < tokens.length && tokens[k]!.line === tok.line) {
              if (tokens[k]!.type === 'IDENT') deps.push(tokens[k]!.value);
              k += 1;
            }
            const exprLine = (lines[tok.line - 1] || '').split('=').slice(1).join('=').trim() || '';
            const san = detectSanitizerContextPy(exprLine);
            fnObj.variableBindings.push({
              varName: tok.value,
              lineNumber: tok.line,
              expressionText: exprLine,
              dependencies: Array.from(new Set(deps)),
              isSanitized: san.isSanitized,
              sanitizerName: san.sanitizerName,
              sanitizerContext: san.sanitizerContext,
            });
          }
        }
        if (next2?.type === 'STRING') {
          const raw = next2.value.slice(1, -1);
          if (SECRET_IDENTIFIER_HINT.test(tok.value) && raw.length >= 12 && !PLACEHOLDER_SECRET_HINT.test(raw)) {
            if (shannonEntropy(raw) >= 2.8) {
              issues.push({
                ruleId: 'py:S6418',
                title: `Segredo hardcoded em Python (${tok.value})`,
                description: 'Chave ou senha atribuída como string literal em módulo Python.',
                category: 'SECRETS',
                severity: 'BLOCKER',
                cwe: 'CWE-798',
                filePath,
                lineNumber: tok.line,
                endLineNumber: tok.line,
                snippet: (lines[tok.line - 1] || '').trim(),
                remediation: 'Ler segredo via os.environ ou gerenciador de segredos.',
                detectionMethod: 'AST_ANALYSIS',
                confidence: 'HIGH',
                effortMinutes: 25,
              });
            }
          }
        }
      }

      // Call expressions: name(...) or obj.name(...)
      if (tok.type === 'IDENT' && next?.value === '(' && tokens[idx - 1]?.value !== 'def') {
        const prevIdent = tokens[idx - 1]?.value === '.' ? `${tokens[idx - 2]?.value || ''}.${tok.value}` : tok.value;
        const callArgs: string[] = [];
        let k = idx + 2;
        let depth = 1;
        while (k < tokens.length && depth > 0) {
          if (tokens[k]!.value === '(') depth += 1;
          else if (tokens[k]!.value === ')') depth -= 1;
          else if (tokens[k]!.type === 'IDENT' || tokens[k]!.type === 'STRING') {
            callArgs.push(tokens[k]!.value);
          }
          k += 1;
        }

        const site: AstCallSite = {
          callee: prevIdent,
          calleeBase: tok.value,
          filePath,
          lineNumber: tok.line,
          argsText: callArgs,
          argIdentifiers: callArgs.filter((a) => !a.startsWith('"') && !a.startsWith("'")),
          snippet: (lines[tok.line - 1] || '').trim(),
          enclosingFunction: currentFn,
          inTryBlock: false,
        };
        callSites.push(site);

        if (prevIdent === 'hashlib.md5' || prevIdent === 'hashlib.sha1') {
          hasWeakCrypto = true;
          issues.push({
            ruleId: 'py:B324',
            title: `Hash fraco ${prevIdent}() detectado em Python`,
            description: 'MD5/SHA-1 são vulneráveis a colisões e quebra rápida.',
            category: 'SAST',
            severity: 'CRITICAL',
            cwe: 'CWE-328',
            filePath,
            lineNumber: tok.line,
            endLineNumber: tok.line,
            snippet: site.snippet,
            remediation: 'Usar hashlib.sha256(), hashlib.pbkdf2_hmac() ou argon2.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 15,
          });
        }
        if (tok.value === 'eval' || tok.value === 'exec' || prevIdent === 'os.system' || prevIdent === 'pickle.loads') {
          const pyCwe =
            prevIdent === 'pickle.loads'
              ? 'CWE-502'
              : tok.value === 'eval' || tok.value === 'exec'
                ? 'CWE-95'
                : 'CWE-78';
          issues.push({
            ruleId: 'py:B307',
            title: `Chamada de alto risco ${prevIdent}() em Python`,
            description: 'Uso de eval/exec/os.system/pickle.loads permite execução arbitrária de código/comandos.',
            category: 'SAST',
            severity: 'BLOCKER',
            cwe: pyCwe,
            filePath,
            lineNumber: tok.line,
            endLineNumber: tok.line,
            snippet: site.snippet,
            remediation: 'Usar subprocess.run(..., shell=False) ou json.loads/ast.literal_eval.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 25,
          });
        }
        if (/^subprocess\.(run|Popen|call|check_output)$/i.test(prevIdent) && /shell\s*=\s*True/i.test(site.snippet)) {
          issues.push({
            ruleId: 'py:B602',
            title: `Invocação ${prevIdent}() com shell=True expõe Command Injection`,
            description: 'Execução via shell=True com string formatada/dinâmica permite injeção de comandos no SO.',
            category: 'SAST',
            severity: 'BLOCKER',
            cwe: 'CWE-78',
            filePath,
            lineNumber: tok.line,
            endLineNumber: tok.line,
            snippet: site.snippet,
            remediation: 'Passar lista explícita de argumentos com shell=False.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 25,
          });
        }
        const fnObj = functions.find((f) => f.name === currentFn);
        const pyHasUnsafeSqlBinding = Boolean(
          fnObj &&
            site.argIdentifiers.some((argId) => {
              const b = fnObj.variableBindings.find((vb) => vb.varName === argId);
              return (
                b &&
                !b.isSanitized &&
                b.dependencies.length > 0 &&
                /\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b/i.test(b.expressionText) &&
                (b.expressionText.includes('+') || b.expressionText.includes('f"') || b.expressionText.includes("f'"))
              );
            })
        );
        if (
          tok.value === 'execute' &&
          (site.snippet.includes('f"') ||
            site.snippet.includes("f'") ||
            site.snippet.includes('+') ||
            pyHasUnsafeSqlBinding)
        ) {
          issues.push({
            ruleId: 'py:B608',
            title: 'SQL construído com f-string ou concatenação em cursor.execute()',
            description: 'Interpolação direta em query SQL expõe o sistema a SQL Injection.',
            category: 'SAST',
            severity: 'BLOCKER',
            cwe: 'CWE-89',
            filePath,
            lineNumber: tok.line,
            endLineNumber: tok.line,
            snippet: site.snippet,
            remediation: 'Usar parâmetros vinculados cursor.execute(sql, (param,)).',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 25,
          });
        }
        if (/pbkdf2_hmac|AES|Fernet/i.test(prevIdent)) hasCrypto = true;
        if (tok.value === 'execute' && (site.snippet.includes('?') || site.snippet.includes('%s'))) hasPrepared = true;
        if (/audit/i.test(prevIdent)) hasAudit = true;

        if (fnObj) fnObj.callsMade.push(site);
      }
    }

    return {
      filePath,
      language: 'Python',
      astParsed: true,
      parserKind: 'STRUCTURAL_PARSER',
      errorCount: 0,
      parserEngine: 'winhood-python-structural-ast-v2',
      loc: lines.filter((l) => l.trim().length > 0 && !l.trim().startsWith('#')).length,
      cyclomaticComplexity: cyclomatic,
      cognitiveComplexity: cognitive,
      imports,
      functions,
      callSites,
      issues,
      hasAuditSignals: hasAudit,
      hasCryptoSignals: hasCrypto,
      hasWeakCryptoSignals: hasWeakCrypto,
      hasPreparedStatementSignals: hasPrepared,
    };
  }

  private static parseBraceLanguageStructuralAst(
    filePath: string,
    content: string,
    language: 'Java' | 'C#' | 'Go' | 'Rust'
  ): AstParseResult {
    const keywords = new Set([
      'import', 'using', 'use', 'package', 'namespace', 'class', 'struct', 'interface',
      'public', 'private', 'protected', 'static', 'func', 'fn', 'void', 'if', 'else', 'for',
      'while', 'switch', 'case', 'try', 'catch', 'match', 'return', 'new', 'unsafe',
    ]);
    const tokens = tokenizeGenericSource(content, keywords, false);
    const lines = content.split(/\r?\n/);
    const imports: AstImportNode[] = [];
    const functions: AstFunctionNode[] = [];
    const callSites: AstCallSite[] = [];
    const issues: AstIssueCandidate[] = [];

    let cyclomatic = 1;
    let cognitive = 0;
    let nesting = 0;
    let hasWeakCrypto = false;
    let hasCrypto = false;
    let hasPrepared = false;
    let currentFn: AstFunctionNode | null = null;
    let currentFnBraceDepth = -1;

    const extractParamsFromParen = (openParenIdx: number): { params: string[]; closeIdx: number } => {
      const params: string[] = [];
      let j = openParenIdx + 1;
      let depth = 1;
      const chunkIdents: string[] = [];
      while (j < tokens.length && depth > 0) {
        const t = tokens[j]!;
        if (t.value === '(') depth += 1;
        else if (t.value === ')') {
          depth -= 1;
          if (depth === 0) break;
        } else if (t.value === ',' && depth === 1) {
          if (chunkIdents.length > 0) {
            // In Go: (param Type) -> first ident; in Java/C#: (Type param) -> last ident
            params.push(language === 'Go' ? chunkIdents[0]! : chunkIdents[chunkIdents.length - 1]!);
            chunkIdents.length = 0;
          }
        } else if (t.type === 'IDENT' && depth === 1) {
          chunkIdents.push(t.value);
        }
        j += 1;
      }
      if (chunkIdents.length > 0) {
        params.push(language === 'Go' ? chunkIdents[0]! : chunkIdents[chunkIdents.length - 1]!);
      }
      return { params: params.filter((p) => p && !['string', 'int', 'void', 'error', 'bool'].includes(p)), closeIdx: j };
    };

    const detectBraceSanitizer = (expr: string): { isSanitized: boolean; sanitizerName?: string; sanitizerContext?: AstFunctionNode['variableBindings'][number]['sanitizerContext'] } => {
      if (/\b(?:strconv\.Atoi|Integer\.parseInt|int\.Parse|Long\.parseLong)\s*\(/.test(expr)) {
        return { isSanitized: true, sanitizerName: 'parseInt', sanitizerContext: 'NUMERIC' };
      }
      if (/\b(?:html\.EscapeString|HtmlUtils\.htmlEscape|ESAPI\.encoder)\b/.test(expr)) {
        return { isSanitized: true, sanitizerName: 'htmlEscape', sanitizerContext: 'HTML_ESCAPE' };
      }
      if (/\b(?:filepath\.Base|Paths\.get\([^)]+\)\.getFileName)\b/.test(expr)) {
        return { isSanitized: true, sanitizerName: 'filepath.Base', sanitizerContext: 'PATH_BASENAME' };
      }
      return { isSanitized: false };
    };

    let skipUntilIdx = -1;
    for (let idx = 0; idx < tokens.length; idx++) {
      if (idx <= skipUntilIdx) continue;
      const tok = tokens[idx]!;
      if (tok.type === 'COMMENT') continue;

      if (tok.value === '{') nesting += 1;
      else if (tok.value === '}') {
        nesting = Math.max(0, nesting - 1);
        if (currentFn && nesting < currentFnBraceDepth) {
          currentFn.endLine = tok.line;
          currentFn = null;
          currentFnBraceDepth = -1;
        }
      }
      if (currentFn) {
        currentFn.endLine = Math.max(currentFn.endLine, tok.line);
      }

      if (tok.type === 'KEYWORD' && ['if', 'for', 'while', 'case', 'catch', 'match'].includes(tok.value)) {
        cyclomatic += 1;
        cognitive += 1 + Math.max(0, nesting - 1);
      }

      if (tok.type === 'KEYWORD' && (tok.value === 'import' || tok.value === 'using' || tok.value === 'use')) {
        const next = tokens[idx + 1];
        if (next && (next.type === 'IDENT' || next.type === 'STRING')) {
          imports.push({
            sourcePath: next.value.replace(/^"|"$/g, ''),
            importedSymbols: [{ name: next.value, lineNumber: tok.line, usedInBody: true }],
            lineNumber: tok.line,
          });
        }
      }

      // Empty catch block in Java / C#
      if (tok.type === 'KEYWORD' && tok.value === 'catch') {
        let k = idx + 1;
        while (k < tokens.length && tokens[k]!.value !== '{') k++;
        if (tokens[k]?.value === '{' && tokens[k + 1]?.value === '}') {
          issues.push({
            ruleId: `${language.toLowerCase()}:S2486`,
            title: `Bloco catch vazio em ${language}`,
            description: 'Captura de exceção sem tratamento nem log mascara falhas em tempo de execução.',
            category: 'CODE_QUALITY',
            severity: 'HIGH',
            cwe: 'CWE-390',
            filePath,
            lineNumber: tok.line,
            endLineNumber: tokens[k + 1]!.line,
            snippet: (lines[tok.line - 1] || '').trim(),
            remediation: 'Registrar erro ou encapsular em exceção de domínio.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 10,
          });
        }
      }

      // Unsafe block in Rust / C#
      if (tok.type === 'KEYWORD' && tok.value === 'unsafe' && (language === 'Rust' || language === 'C#')) {
        issues.push({
          ruleId: `${language.toLowerCase()}:UNSAFE`,
          title: `Bloco unsafe em ${language}`,
          description: 'Uso de bloco unsafe contorna garantias de segurança de memória do compilador.',
          category: 'SAST',
          severity: 'MEDIUM',
          cwe: 'CWE-119',
          filePath,
          lineNumber: tok.line,
          endLineNumber: tok.line,
          snippet: (lines[tok.line - 1] || '').trim(),
          remediation: 'Isolar FFI/unsafe e justificar invariantes de memória.',
          detectionMethod: 'AST_ANALYSIS',
          confidence: 'HIGH',
          effortMinutes: 20,
        });
      }

      // Function declarations in Go / Rust (supports Go receiver methods: func (r *Repo) Name(params))
      if ((tok.value === 'func' || tok.value === 'fn') && tokens[idx + 1]) {
        let nameIdx = idx + 1;
        if (tokens[nameIdx]?.value === '(') {
          while (nameIdx < tokens.length && tokens[nameIdx]!.value !== ')') nameIdx++;
          nameIdx += 1;
        }
        const nameTok = tokens[nameIdx];
        if (nameTok?.type === 'IDENT') {
          let openParenIdx = nameIdx + 1;
          while (openParenIdx < tokens.length && tokens[openParenIdx]!.value !== '(' && tokens[openParenIdx]!.line === nameTok.line) {
            openParenIdx++;
          }
          const { params, closeIdx } =
            tokens[openParenIdx]?.value === '('
              ? extractParamsFromParen(openParenIdx)
              : { params: [], closeIdx: nameIdx };
          const fnNode: AstFunctionNode = {
            name: nameTok.value,
            filePath,
            startLine: tok.line,
            endLine: tok.line,
            params,
            cyclomaticComplexity: 1,
            cognitiveComplexity: 0,
            isExported: language === 'Go' ? /^[A-Z]/.test(nameTok.value) : true,
            callsMade: [],
            returnValues: [],
            variableBindings: [],
          };
          functions.push(fnNode);
          currentFn = fnNode;
          currentFnBraceDepth = nesting + 1;
          skipUntilIdx = Math.max(idx, closeIdx);
          continue;
        }
      }

      // Method declarations in Java / C#: (public|private|protected|static) ReturnType methodName(Type p1, ...) {
      if (
        (language === 'Java' || language === 'C#') &&
        tok.type === 'IDENT' &&
        tokens[idx + 1]?.value === '(' &&
        tokens[idx - 1]?.type === 'IDENT' &&
        tokens[idx - 1]?.value !== 'new' &&
        tokens[idx - 1]?.value !== 'return'
      ) {
        const { params, closeIdx } = extractParamsFromParen(idx + 1);
        let probe = closeIdx + 1;
        while (probe < tokens.length && tokens[probe]!.value === 'throws') {
          probe += 2;
        }
        if (tokens[probe]?.value === '{') {
          const fnNode: AstFunctionNode = {
            name: tok.value,
            filePath,
            startLine: tok.line,
            endLine: tok.line,
            params,
            cyclomaticComplexity: 1,
            cognitiveComplexity: 0,
            isExported: true,
            callsMade: [],
            returnValues: [],
            variableBindings: [],
          };
          functions.push(fnNode);
          currentFn = fnNode;
          currentFnBraceDepth = nesting + 1;
          skipUntilIdx = closeIdx;
          continue;
        }
      }

      // Return statements inside brace functions
      if (tok.type === 'KEYWORD' && tok.value === 'return' && currentFn) {
        let k = idx + 1;
        while (k < tokens.length && tokens[k]!.line === tok.line && tokens[k]!.value !== ';') {
          if (tokens[k]!.type === 'IDENT') currentFn.returnValues.push(tokens[k]!.value);
          k += 1;
        }
      }

      // Variable bindings inside functions (= or :=)
      if (
        currentFn &&
        tok.type === 'IDENT' &&
        (tokens[idx + 1]?.value === '=' || (tokens[idx + 1]?.value === ':' && tokens[idx + 2]?.value === '='))
      ) {
        const deps: string[] = [];
        let k = idx + (tokens[idx + 1]?.value === ':' ? 3 : 2);
        while (k < tokens.length && tokens[k]!.line === tok.line && tokens[k]!.value !== ';') {
          if (tokens[k]!.type === 'IDENT') deps.push(tokens[k]!.value);
          k += 1;
        }
        const exprLine = (lines[tok.line - 1] || '').split(/=|:= /)[1]?.trim() || '';
        const san = detectBraceSanitizer(exprLine);
        currentFn.variableBindings.push({
          varName: tok.value,
          lineNumber: tok.line,
          expressionText: exprLine,
          dependencies: Array.from(new Set(deps)),
          isSanitized: san.isSanitized,
          sanitizerName: san.sanitizerName,
          sanitizerContext: san.sanitizerContext,
        });
      }

      // Call expression detection
      if (tok.type === 'IDENT' && tokens[idx + 1]?.value === '(') {
        const snippet = (lines[tok.line - 1] || '').trim();
        const callee = tokens[idx - 1]?.value === '.' ? `${tokens[idx - 2]?.value || ''}.${tok.value}` : tok.value;
        const argsText: string[] = [];
        let k = idx + 2;
        let depth = 1;
        while (k < tokens.length && depth > 0) {
          if (tokens[k]!.value === '(') depth += 1;
          else if (tokens[k]!.value === ')') depth -= 1;
          else if (tokens[k]!.type === 'IDENT' || tokens[k]!.type === 'STRING') {
            argsText.push(tokens[k]!.value);
          }
          k += 1;
        }
        const site: AstCallSite = {
          callee,
          calleeBase: tok.value,
          filePath,
          lineNumber: tok.line,
          argsText,
          argIdentifiers: argsText.filter((a) => !a.startsWith('"') && !a.startsWith("'")),
          snippet,
          enclosingFunction: currentFn?.name || '<block>',
          inTryBlock: false,
        };
        callSites.push(site);
        if (currentFn) {
          currentFn.callsMade.push(site);
        }

        if (/^(executeQuery|ExecuteReader|Exec|Query|QueryRow|Raw)$/i.test(tok.value) && (snippet.includes('+') || snippet.includes('fmt.Sprintf'))) {
          issues.push({
            ruleId: `${language.toLowerCase()}:S2077`,
            title: `SQL concatenado em ${callee}() (${language})`,
            description: 'Consulta SQL construída por concatenação com operador "+" ou Sprintf em chamada de banco.',
            category: 'SAST',
            severity: 'BLOCKER',
            cwe: 'CWE-89',
            filePath,
            lineNumber: tok.line,
            endLineNumber: tok.line,
            snippet,
            remediation: 'Utilizar PreparedStatement / SqlParameter / query parametrizada ($1 ou ?).',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 30,
          });
        }
        if (/PreparedStatement|SqlParameter/i.test(snippet)) hasPrepared = true;
        if (/MD5|SHA1/i.test(callee)) {
          hasWeakCrypto = true;
          issues.push({
            ruleId: `${language.toLowerCase()}:S4790`,
            title: `Algoritmo criptográfico fraco em ${callee} (${language})`,
            description: 'MD5/SHA-1 possuem colisões conhecidas.',
            category: 'SAST',
            severity: 'CRITICAL',
            cwe: 'CWE-328',
            filePath,
            lineNumber: tok.line,
            endLineNumber: tok.line,
            snippet,
            remediation: 'Utilizar SHA-256/512, AES-256-GCM ou Argon2id.',
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 20,
          });
        }
        if (/AES|GCM|PBKDF2|Argon2/i.test(snippet)) hasCrypto = true;
      }

      // Hardcoded secret assignment
      if (tok.type === 'IDENT' && (tokens[idx + 1]?.value === '=' || (tokens[idx + 1]?.value === ':' && tokens[idx + 2]?.value === '='))) {
        const strTok = tokens[idx + 1]?.value === ':' ? tokens[idx + 3] : tokens[idx + 2];
        if (strTok?.type === 'STRING') {
          const raw = strTok.value.slice(1, -1);
          if (SECRET_IDENTIFIER_HINT.test(tok.value) && raw.length >= 12 && !PLACEHOLDER_SECRET_HINT.test(raw) && shannonEntropy(raw) >= 2.8) {
            issues.push({
              ruleId: `${language.toLowerCase()}:S6418`,
              title: `Credencial hardcoded detectada em ${tok.value} (${language})`,
              description: 'Literal string de alta entropia atribuído diretamente no código.',
              category: 'SECRETS',
              severity: 'BLOCKER',
              cwe: 'CWE-798',
              filePath,
              lineNumber: tok.line,
              endLineNumber: tok.line,
              snippet: (lines[tok.line - 1] || '').trim(),
              remediation: 'Mover segredo para cofre/variável de ambiente.',
              detectionMethod: 'AST_ANALYSIS',
              confidence: 'HIGH',
              effortMinutes: 25,
            });
          }
        }
      }
    }

    return {
      filePath,
      language,
      astParsed: true,
      parserKind: 'STRUCTURAL_PARSER',
      errorCount: 0,
      parserEngine: `winhood-${language.toLowerCase()}-structural-ast-v2`,
      loc: lines.filter((l) => l.trim().length > 0 && !l.trim().startsWith('//')).length,
      cyclomaticComplexity: cyclomatic,
      cognitiveComplexity: cognitive,
      imports,
      functions,
      callSites,
      issues,
      hasAuditSignals: false,
      hasCryptoSignals: hasCrypto,
      hasWeakCryptoSignals: hasWeakCrypto,
      hasPreparedStatementSignals: hasPrepared,
    };
  }

  private static parseSqlAst(filePath: string, content: string): AstParseResult {
    const sqlKeywords = new Set([
      'SELECT', 'FROM', 'WHERE', 'CREATE', 'TABLE', 'INDEX', 'INSERT', 'UPDATE', 'DELETE',
      'DROP', 'ALTER', 'JOIN', 'ON', 'VALUES', 'INTO', 'PRIMARY', 'KEY', 'NOT', 'NULL',
    ]);
    const tokens = tokenizeGenericSource(content, sqlKeywords, false).filter((t) => t.type !== 'COMMENT');
    const lines = content.split(/\r?\n/);
    const issues: AstIssueCandidate[] = [];
    let hasEncryptedColumns = false;

    for (let idx = 0; idx < tokens.length; idx++) {
      const tok = tokens[idx]!;
      const valUpper = tok.value.toUpperCase();

      // Detect SELECT *
      if (tok.type === 'KEYWORD' && valUpper === 'SELECT' && tokens[idx + 1]?.value === '*') {
        issues.push({
          ruleId: 'sql:S1999',
          title: 'SELECT * sem lista explícita de colunas em SQL',
          description: 'Uso de SELECT * aumenta acoplamento ao schema físico e pode expor colunas sensíveis.',
          category: 'DATABASE',
          severity: 'MEDIUM',
          cwe: 'CWE-200',
          filePath,
          lineNumber: tok.line,
          endLineNumber: tok.line,
          snippet: (lines[tok.line - 1] || '').trim(),
          remediation: 'Listar explicitamente apenas as colunas necessárias na projeção SELECT.',
          detectionMethod: 'AST_ANALYSIS',
          confidence: 'HIGH',
          effortMinutes: 10,
        });
      }

      // Plaintext password column in DDL
      if (tok.type === 'IDENT' && /^(password_plain|senha_texto|plain_password|raw_secret)$/i.test(tok.value)) {
        issues.push({
          ruleId: 'sql:S2068',
          title: `Coluna de segredo em texto plano no schema SQL: "${tok.value}"`,
          description: 'Armazenamento de credenciais sem cifragem autenticada ou derivação KDF viola proteção de dados.',
          category: 'DATABASE',
          severity: 'CRITICAL',
          cwe: 'CWE-256',
          filePath,
          lineNumber: tok.line,
          endLineNumber: tok.line,
          snippet: (lines[tok.line - 1] || '').trim(),
          remediation: 'Armazenar ciphertext_hex + iv_hex + auth_tag_hex + kdf_salt_hex.',
          detectionMethod: 'AST_ANALYSIS',
          confidence: 'HIGH',
          effortMinutes: 30,
        });
      }

      if (tok.type === 'IDENT' && /^(ciphertext_hex|auth_tag_hex|kdf_salt_hex)$/i.test(tok.value)) {
        hasEncryptedColumns = true;
      }

      // UPDATE or DELETE without WHERE
      if (tok.type === 'KEYWORD' && (valUpper === 'DELETE' || valUpper === 'UPDATE')) {
        let j = idx + 1;
        let sawWhere = false;
        while (j < tokens.length && tokens[j]!.value !== ';') {
          if (tokens[j]!.type === 'KEYWORD' && tokens[j]!.value.toUpperCase() === 'WHERE') {
            sawWhere = true;
            break;
          }
          j += 1;
        }
        if (!sawWhere) {
          issues.push({
            ruleId: 'sql:S2257',
            title: `Instrução SQL ${valUpper} sem cláusula WHERE`,
            description: 'Mutação em massa sem predicado WHERE pode corromper ou apagar toda a tabela.',
            category: 'DATABASE',
            severity: 'HIGH',
            cwe: 'CWE-404',
            filePath,
            lineNumber: tok.line,
            endLineNumber: tok.line,
            snippet: (lines[tok.line - 1] || '').trim(),
            remediation: `Adicionar cláusula WHERE restritiva na instrução ${valUpper}.`,
            detectionMethod: 'AST_ANALYSIS',
            confidence: 'HIGH',
            effortMinutes: 15,
          });
        }
      }
    }

    return {
      filePath,
      language: 'SQL',
      astParsed: true,
      parserKind: 'STRUCTURAL_PARSER',
      errorCount: 0,
      parserEngine: 'winhood-sql-token-ast-v1',
      loc: lines.filter((l) => l.trim().length > 0 && !l.trim().startsWith('--')).length,
      cyclomaticComplexity: 1,
      cognitiveComplexity: 0,
      imports: [],
      functions: [],
      callSites: [],
      issues,
      hasAuditSignals: false,
      hasCryptoSignals: hasEncryptedColumns,
      hasWeakCryptoSignals: false,
      hasPreparedStatementSignals: false,
    };
  }
}
