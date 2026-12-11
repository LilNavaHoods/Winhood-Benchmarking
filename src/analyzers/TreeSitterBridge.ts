import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Parser, Language, type Node as TreeSitterNode } from 'web-tree-sitter';
import type {
  AstCallSite,
  AstFunctionNode,
  AstImportNode,
  AstParseResult,
  SupportedAstLanguage,
} from './types';

export interface TreeSitterGrammarStatus {
  language: SupportedAstLanguage;
  wasmFile: string;
  fullPath: string;
  available: boolean;
  pinnedAbiVersion: string;
  sha256: string | null;
  checksumVerified: 'VERIFIED' | 'UNPINNED_NO_MANIFEST' | 'CHECKSUM_MISMATCH' | 'MISSING';
}

export interface TreeSitterParseOutcome {
  available: boolean;
  reason?:
    | 'UNMAPPED_LANGUAGE'
    | 'WASM_GRAMMAR_NOT_FOUND'
    | 'CHECKSUM_MISMATCH'
    | 'RUNTIME_NOT_PRELOADED'
    | 'PARSE_FAILED';
  limitationMessage?: string;
  wasmPath?: string;
  result?: AstParseResult;
}

export interface TreeSitterSyntaxNodeLike {
  type: string;
  text: string;
  startPosition: { row: number; column: number };
  endPosition: { row: number; column: number };
  namedChildren: TreeSitterSyntaxNodeLike[];
  childForFieldName?: (fieldName: string) => TreeSitterSyntaxNodeLike | null;
}

const GRAMMAR_FILE_BY_LANGUAGE: Partial<Record<SupportedAstLanguage, string>> = {
  Python: 'tree-sitter-python.wasm',
  Java: 'tree-sitter-java.wasm',
  'C#': 'tree-sitter-c_sharp.wasm',
  Go: 'tree-sitter-go.wasm',
  Rust: 'tree-sitter-rust.wasm',
  PHP: 'tree-sitter-php.wasm',
  C: 'tree-sitter-c.wasm',
  'C++': 'tree-sitter-cpp.wasm',
  Kotlin: 'tree-sitter-kotlin.wasm',
  Ruby: 'tree-sitter-ruby.wasm',
  Swift: 'tree-sitter-swift.wasm',
  Dart: 'tree-sitter-dart.wasm',
  SQL: 'tree-sitter-sql.wasm',
  Shell: 'tree-sitter-bash.wasm',
  PowerShell: 'tree-sitter-powershell.wasm',
  HTML: 'tree-sitter-html.wasm',
  CSS: 'tree-sitter-css.wasm',
};

const FUNCTION_NODE_TYPES = new Set([
  'function_definition',
  'function_declaration',
  'method_declaration',
  'method_definition',
  'function_item',
  'constructor_declaration',
  'function_signature',
  'method',
  'singleton_method',
  'function_statement',
]);

const IMPORT_NODE_TYPES = new Set([
  'import_statement',
  'import_from_statement',
  'import_declaration',
  'using_directive',
  'use_declaration',
  'namespace_use_declaration',
  'preproc_include',
  'import_header',
  'import_or_export',
]);

const CALL_NODE_TYPES = new Set([
  'call',
  'call_expression',
  'method_invocation',
  'invocation_expression',
  'function_call_expression',
  'member_call_expression',
  'scoped_call_expression',
  'command',
  'command_expression',
]);

const BRANCH_NODE_TYPES = new Set([
  'if_statement',
  'if_expression',
  'elif_clause',
  'else_if_clause',
  'for_statement',
  'for_in_statement',
  'enhanced_for_statement',
  'foreach_statement',
  'while_statement',
  'do_statement',
  'switch_case',
  'case_clause',
  'match_arm',
  'catch_clause',
  'except_clause',
  'conditional_expression',
  'ternary_expression',
]);

const TRY_NODE_TYPES = new Set([
  'try_statement',
  'try_with_resources_statement',
  'begin',
]);

const COMMENT_NODE_TYPES = new Set([
  'comment',
  'line_comment',
  'block_comment',
  'doc_comment',
]);

const PARAMETER_NODE_TYPES = new Set([
  'parameter',
  'formal_parameter',
  'simple_parameter',
  'parameter_declaration',
  'typed_parameter',
  'default_parameter',
  'identifier',
]);

let runtimeInitialized = false;
let runtimeInitPromise: Promise<boolean> | null = null;
const loadedLanguageCache = new Map<string, Language>();

function isSafeFilename(fileName: string): boolean {
  return /^[a-z0-9_.-]+\.wasm$/i.test(fileName) && !fileName.includes('..');
}

function resolveSafeWasmPath(wasmDir: string, grammarFile: string): string | null {
  if (!isSafeFilename(grammarFile)) return null;
  const resolvedBase = path.resolve(wasmDir);
  const resolvedFile = path.resolve(resolvedBase, grammarFile);
  const prefix = resolvedBase.endsWith(path.sep) ? resolvedBase : `${resolvedBase}${path.sep}`;
  if (!resolvedFile.startsWith(prefix)) return null;
  return resolvedFile;
}

function getChildByField(
  node: TreeSitterSyntaxNodeLike,
  fieldName: string
): TreeSitterSyntaxNodeLike | null {
  if (typeof node.childForFieldName === 'function') {
    return node.childForFieldName(fieldName);
  }
  return null;
}

function extractNodeIdentifier(node: TreeSitterSyntaxNodeLike): string {
  const byField = getChildByField(node, 'name') || getChildByField(node, 'declarator');
  if (byField) {
    const innerName = getChildByField(byField, 'declarator') || byField;
    const cleaned = innerName.text.split(/[(\s]/)[0]?.trim();
    if (cleaned) return cleaned;
  }
  for (const child of node.namedChildren) {
    if (
      child.type === 'identifier' ||
      child.type === 'simple_identifier' ||
      child.type === 'name' ||
      child.type === 'word'
    ) {
      return child.text.trim();
    }
  }
  return '<anonymous>';
}

function extractFunctionParams(fnNode: TreeSitterSyntaxNodeLike): string[] {
  const paramsNode =
    getChildByField(fnNode, 'parameters') ||
    fnNode.namedChildren.find((c) => c.type.includes('parameter'));
  if (!paramsNode) return [];
  const params: string[] = [];
  for (const child of paramsNode.namedChildren) {
    if (!PARAMETER_NODE_TYPES.has(child.type) && !child.type.includes('param')) continue;
    const nameChild = getChildByField(child, 'name') || child;
    const raw = nameChild.text.replace(/^\$/, '').trim();
    const token = raw.split(/[\s:=,]/).filter(Boolean).pop();
    if (token && token !== 'self' && token !== 'cls' && !params.includes(token)) {
      params.push(token);
    }
  }
  return params;
}

function computeBranchMetrics(
  node: TreeSitterSyntaxNodeLike,
  nestingDepth: number
): { cyclomatic: number; cognitive: number } {
  let cyclomatic = 0;
  let cognitive = 0;
  let nextDepth = nestingDepth;

  if (BRANCH_NODE_TYPES.has(node.type)) {
    cyclomatic += 1;
    cognitive += 1 + nestingDepth;
    nextDepth += 1;
  } else if (
    (node.type === 'binary_expression' || node.type === 'boolean_operator') &&
    /(&&|\|\||\band\b|\bor\b)/.test(node.text)
  ) {
    cyclomatic += 1;
    cognitive += 1;
  }

  for (const child of node.namedChildren) {
    if (FUNCTION_NODE_TYPES.has(child.type)) continue;
    const sub = computeBranchMetrics(child, nextDepth);
    cyclomatic += sub.cyclomatic;
    cognitive += sub.cognitive;
  }

  return { cyclomatic, cognitive };
}

function inferIsExported(
  fnNode: TreeSitterSyntaxNodeLike,
  fnName: string,
  language: SupportedAstLanguage
): boolean {
  if (language === 'Go') return /^[A-Z]/.test(fnName);
  if (language === 'Python' || language === 'Ruby') return !fnName.startsWith('_');
  return !/\b(private|internal|fileprivate)\b/.test(fnNode.text.slice(0, 60));
}

function extractImportFromNode(node: TreeSitterSyntaxNodeLike): AstImportNode | null {
  const lineNumber = node.startPosition.row + 1;
  const cleaned = node.text
    .replace(/^(import|from|using|use|#include|require|require_relative|source)\s+/i, '')
    .replace(/[;'"<>]/g, '')
    .trim();
  const sourcePath = cleaned.split(/\s+/)[0] || '';
  if (!sourcePath) return null;
  const symbolName = sourcePath.split(/[./:\\]/).filter(Boolean).pop() || sourcePath;
  return {
    sourcePath,
    importedSymbols: [{ name: symbolName, lineNumber, usedInBody: true }],
    lineNumber,
  };
}

function extractCallFromNode(
  node: TreeSitterSyntaxNodeLike,
  filePath: string,
  lines: string[],
  enclosingFunction: string,
  inTryBlock: boolean
): AstCallSite | null {
  const lineNumber = node.startPosition.row + 1;
  const fnChild =
    getChildByField(node, 'function') ||
    getChildByField(node, 'name') ||
    node.namedChildren[0];
  if (!fnChild) return null;
  const callee = fnChild.text.trim().slice(0, 120);
  if (!callee) return null;
  const calleeBase = callee.split(/[.:\->]+/).filter(Boolean).pop() || callee;
  const argsNode =
    getChildByField(node, 'arguments') ||
    node.namedChildren.find((c) => c.type.includes('argument'));
  const argsText = argsNode
    ? argsNode.namedChildren.map((c) => c.text.trim()).filter(Boolean)
    : [];
  const argIdentifiers = argsText.filter((a) => /^[A-Za-z_$][\w$.]*$/.test(a));

  return {
    callee,
    calleeBase,
    filePath,
    lineNumber,
    argsText,
    argIdentifiers,
    snippet: (lines[lineNumber - 1] || '').trim(),
    enclosingFunction,
    inTryBlock,
  };
}

function markCommentLines(node: TreeSitterSyntaxNodeLike, commentLineSet: Set<number>): void {
  const startRow = node.startPosition.row + 1;
  const endRow = node.endPosition.row + 1;
  for (let row = startRow; row <= endRow; row++) {
    commentLineSet.add(row);
  }
}

function walkSyntaxTree(
  node: TreeSitterSyntaxNodeLike,
  state: {
    filePath: string;
    language: SupportedAstLanguage;
    lines: string[];
    functions: AstFunctionNode[];
    imports: AstImportNode[];
    callSites: AstCallSite[];
    commentLineSet: Set<number>;
    enclosingFunction: string;
    enclosingFnRef: AstFunctionNode | null;
    inTryBlock: boolean;
  }
): void {
  if (COMMENT_NODE_TYPES.has(node.type) || node.type.includes('comment')) {
    markCommentLines(node, state.commentLineSet);
    return;
  }

  if (IMPORT_NODE_TYPES.has(node.type)) {
    const imp = extractImportFromNode(node);
    if (imp) state.imports.push(imp);
  }

  let activeFnName = state.enclosingFunction;
  let activeFnRef = state.enclosingFnRef;
  const nextInTry = state.inTryBlock || TRY_NODE_TYPES.has(node.type);

  if (FUNCTION_NODE_TYPES.has(node.type)) {
    const name = extractNodeIdentifier(node);
    const branchMetrics = computeBranchMetrics(node, 0);
    const fnNode: AstFunctionNode = {
      name,
      filePath: state.filePath,
      startLine: node.startPosition.row + 1,
      endLine: node.endPosition.row + 1,
      params: extractFunctionParams(node),
      cyclomaticComplexity: 1 + branchMetrics.cyclomatic,
      cognitiveComplexity: branchMetrics.cognitive,
      isExported: inferIsExported(node, name, state.language),
      callsMade: [],
      returnValues: [],
      variableBindings: [],
    };
    state.functions.push(fnNode);
    activeFnName = name;
    activeFnRef = fnNode;
  }

  if (CALL_NODE_TYPES.has(node.type)) {
    const site = extractCallFromNode(node, state.filePath, state.lines, activeFnName, nextInTry);
    if (site) {
      state.callSites.push(site);
      if (activeFnRef) activeFnRef.callsMade.push(site);
    }
  }

  for (const child of node.namedChildren) {
    walkSyntaxTree(child, {
      ...state,
      enclosingFunction: activeFnName,
      enclosingFnRef: activeFnRef,
      inTryBlock: nextInTry,
    });
  }
}

export class TreeSitterBridge {
  public static getWasmDirectory(overrideDir?: string): string {
    if (overrideDir && overrideDir.trim().length > 0) {
      return path.resolve(overrideDir.trim());
    }
    const envDir = process.env.WINHOOD_TREESITTER_WASM_DIR?.trim();
    if (envDir) {
      return path.resolve(envDir);
    }
    return path.resolve(process.cwd(), 'assets', 'tree-sitter');
  }

  public static getGrammarFileName(language: SupportedAstLanguage): string | null {
    return GRAMMAR_FILE_BY_LANGUAGE[language] || null;
  }

  public static getGrammarFilePath(
    language: SupportedAstLanguage,
    wasmDir?: string
  ): string | null {
    const fileName = this.getGrammarFileName(language);
    if (!fileName) return null;
    return resolveSafeWasmPath(this.getWasmDirectory(wasmDir), fileName);
  }

  public static isGrammarAvailable(
    language: SupportedAstLanguage,
    wasmDir?: string
  ): boolean {
    const fullPath = this.getGrammarFilePath(language, wasmDir);
    if (!fullPath) return false;
    try {
      return fs.existsSync(fullPath) && fs.statSync(fullPath).isFile();
    } catch {
      return false;
    }
  }

  public static computeGrammarSha256(
    language: SupportedAstLanguage,
    wasmDir?: string
  ): string | null {
    const fullPath = this.getGrammarFilePath(language, wasmDir);
    if (!fullPath || !this.isGrammarAvailable(language, wasmDir)) return null;
    try {
      const bytes = fs.readFileSync(fullPath);
      return crypto.createHash('sha256').update(bytes).digest('hex');
    } catch {
      return null;
    }
  }

  public static loadChecksumManifest(wasmDir?: string): Record<string, string> | null {
    const baseDir = this.getWasmDirectory(wasmDir);
    const manifestPath = path.join(baseDir, 'grammars-manifest.sha256.json');
    if (!fs.existsSync(manifestPath)) return null;
    try {
      const raw = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as Record<string, unknown>;
      const normalized: Record<string, string> = {};
      for (const [k, v] of Object.entries(raw)) {
        if (typeof v === 'string' && /^[a-f0-9]{64}$/i.test(v.trim())) {
          normalized[k] = v.trim().toLowerCase();
        }
      }
      return normalized;
    } catch {
      return null;
    }
  }

  public static verifyGrammarChecksum(
    language: SupportedAstLanguage,
    wasmDir?: string,
    expectedSha256?: string
  ): {
    status: 'VERIFIED' | 'UNPINNED_NO_MANIFEST' | 'CHECKSUM_MISMATCH' | 'MISSING';
    actualSha256: string | null;
    expectedSha256: string | null;
  } {
    const wasmFile = this.getGrammarFileName(language);
    if (!wasmFile || !this.isGrammarAvailable(language, wasmDir)) {
      return { status: 'MISSING', actualSha256: null, expectedSha256: expectedSha256 ?? null };
    }
    const actualSha256 = this.computeGrammarSha256(language, wasmDir);
    if (!actualSha256) {
      return { status: 'MISSING', actualSha256: null, expectedSha256: expectedSha256 ?? null };
    }
    const manifest = expectedSha256 ? null : this.loadChecksumManifest(wasmDir);
    const pinned = (expectedSha256 || manifest?.[wasmFile] || '').trim().toLowerCase() || null;
    if (!pinned) {
      return { status: 'UNPINNED_NO_MANIFEST', actualSha256, expectedSha256: null };
    }
    return {
      status: actualSha256 === pinned ? 'VERIFIED' : 'CHECKSUM_MISMATCH',
      actualSha256,
      expectedSha256: pinned,
    };
  }

  public static listAvailableGrammars(wasmDir?: string): TreeSitterGrammarStatus[] {
    const baseDir = this.getWasmDirectory(wasmDir);
    return (Object.entries(GRAMMAR_FILE_BY_LANGUAGE) as Array<[SupportedAstLanguage, string]>).map(
      ([language, wasmFile]) => {
        const fullPath = resolveSafeWasmPath(baseDir, wasmFile) || path.join(baseDir, wasmFile);
        const available = this.isGrammarAvailable(language, baseDir);
        const check = available
          ? this.verifyGrammarChecksum(language, baseDir)
          : { status: 'MISSING' as const, actualSha256: null };
        return {
          language,
          wasmFile,
          fullPath,
          available,
          pinnedAbiVersion: 'web-tree-sitter@0.26',
          sha256: check.actualSha256,
          checksumVerified: check.status,
        };
      }
    );
  }

  public static async initRuntime(): Promise<boolean> {
    if (runtimeInitialized) return true;
    if (!runtimeInitPromise) {
      runtimeInitPromise = Parser.init()
        .then(() => {
          runtimeInitialized = true;
          return true;
        })
        .catch(() => {
          runtimeInitPromise = null;
          return false;
        });
    }
    return runtimeInitPromise;
  }

  public static async preloadGrammar(
    language: SupportedAstLanguage,
    wasmDir?: string
  ): Promise<boolean> {
    const fullPath = this.getGrammarFilePath(language, wasmDir);
    if (!fullPath || !this.isGrammarAvailable(language, wasmDir)) {
      return false;
    }
    // Fail closed if a checksum manifest exists and the .wasm digest does not match
    const integrity = this.verifyGrammarChecksum(language, wasmDir);
    if (integrity.status === 'CHECKSUM_MISMATCH') {
      return false;
    }
    const cacheKey = `${language}:${fullPath}`;
    if (loadedLanguageCache.has(cacheKey)) {
      return true;
    }
    const ready = await this.initRuntime();
    if (!ready) return false;
    try {
      // Strictly local disk read — never downloads grammars over network.
      const wasmBytes = fs.readFileSync(fullPath);
      const loaded = await Language.load(new Uint8Array(wasmBytes));
      loadedLanguageCache.set(cacheKey, loaded);
      return true;
    } catch {
      return false;
    }
  }

  public static async preloadAvailableGrammars(
    wasmDir?: string
  ): Promise<SupportedAstLanguage[]> {
    const statuses = this.listAvailableGrammars(wasmDir).filter(
      (s) => s.available && s.checksumVerified !== 'CHECKSUM_MISMATCH'
    );
    const loaded: SupportedAstLanguage[] = [];
    for (const status of statuses) {
      const ok = await this.preloadGrammar(status.language, wasmDir);
      if (ok) loaded.push(status.language);
    }
    return loaded;
  }

  public static clearCache(): void {
    loadedLanguageCache.clear();
  }

  public static extractFromSyntaxTree(
    rootNode: TreeSitterSyntaxNodeLike,
    filePath: string,
    content: string,
    language: SupportedAstLanguage,
    errorCount = 0
  ): AstParseResult {
    const lines = content.split(/\r?\n/);
    const functions: AstFunctionNode[] = [];
    const imports: AstImportNode[] = [];
    const callSites: AstCallSite[] = [];
    const commentLineSet = new Set<number>();

    walkSyntaxTree(rootNode, {
      filePath,
      language,
      lines,
      functions,
      imports,
      callSites,
      commentLineSet,
      enclosingFunction: '<module>',
      enclosingFnRef: null,
      inTryBlock: false,
    });

    const nonEmptyLines = lines
      .map((line, idx) => ({ line: line.trim(), num: idx + 1 }))
      .filter((entry) => entry.line.length > 0);
    const commentLines = commentLineSet.size;
    const codeLines = nonEmptyLines.filter((entry) => !commentLineSet.has(entry.num)).length;
    const totalCyclomatic = functions.reduce((sum, fn) => sum + fn.cyclomaticComplexity, 0);
    const totalCognitive = functions.reduce((sum, fn) => sum + fn.cognitiveComplexity, 0);
    const slug = language.toLowerCase().replace(/[^a-z0-9]+/g, '-');

    return {
      filePath,
      language,
      detectedFormat: language,
      astParsed: true,
      parserKind: 'TREE_SITTER_WASM',
      analyticalDepth: 'TREE_SITTER_AST',
      errorCount,
      parserEngine: `web-tree-sitter-wasm-${slug}`,
      loc: codeLines,
      codeLines,
      commentLines,
      cyclomaticComplexity: Math.max(1, totalCyclomatic || 1),
      cognitiveComplexity: totalCognitive,
      imports,
      functions,
      callSites,
      issues: [],
      hasAuditSignals: /\baudit/i.test(content),
      hasCryptoSignals: /\b(AES|GCM|PBKDF2|Argon2|SHA256|SHA-256|sha256)\b/i.test(content),
      hasWeakCryptoSignals: /\b(MD5|SHA1|SHA-1|DES|RC4)\b/.test(content),
      hasPreparedStatementSignals: /\b(PreparedStatement|SqlParameter|prepare\s*\()/i.test(content),
      limitations: [],
    };
  }

  public static tryParseCachedSync(
    filePath: string,
    content: string,
    language: SupportedAstLanguage,
    wasmDir?: string
  ): TreeSitterParseOutcome {
    const fullPath = this.getGrammarFilePath(language, wasmDir);
    if (!fullPath) {
      return {
        available: false,
        reason: 'UNMAPPED_LANGUAGE',
        limitationMessage: `Linguagem ${language} não possui gramática Tree-sitter mapeada; utilizando parser estrutural dedicado.`,
      };
    }

    if (!this.isGrammarAvailable(language, wasmDir)) {
      return {
        available: false,
        reason: 'WASM_GRAMMAR_NOT_FOUND',
        wasmPath: fullPath,
        limitationMessage: `Gramática Tree-sitter offline ausente (${path.basename(fullPath)} em ${path.dirname(fullPath)}); fallback transparente para parser estrutural dedicado (STRUCTURAL_AST).`,
      };
    }

    const cacheKey = `${language}:${fullPath}`;
    const langObj = loadedLanguageCache.get(cacheKey);
    if (!runtimeInitialized || !langObj) {
      return {
        available: false,
        reason: 'RUNTIME_NOT_PRELOADED',
        wasmPath: fullPath,
        limitationMessage: `Gramática Tree-sitter encontrada (${path.basename(fullPath)}), mas ainda não pré-carregada em memória; fallback transparente para parser estrutural (STRUCTURAL_AST).`,
      };
    }

    return this.executeParseWithLoadedLanguage(langObj, filePath, content, language, fullPath);
  }

  public static async parseFileAsync(
    filePath: string,
    content: string,
    language: SupportedAstLanguage,
    wasmDir?: string
  ): Promise<TreeSitterParseOutcome> {
    const fullPath = this.getGrammarFilePath(language, wasmDir);
    if (!fullPath) {
      return {
        available: false,
        reason: 'UNMAPPED_LANGUAGE',
        limitationMessage: `Linguagem ${language} não possui gramática Tree-sitter mapeada; utilizando parser estrutural dedicado.`,
      };
    }

    if (!this.isGrammarAvailable(language, wasmDir)) {
      return {
        available: false,
        reason: 'WASM_GRAMMAR_NOT_FOUND',
        wasmPath: fullPath,
        limitationMessage: `Gramática Tree-sitter offline ausente (${path.basename(fullPath)} em ${path.dirname(fullPath)}); fallback transparente para parser estrutural dedicado (STRUCTURAL_AST).`,
      };
    }

    const loaded = await this.preloadGrammar(language, wasmDir);
    if (!loaded) {
      return {
        available: false,
        reason: 'PARSE_FAILED',
        wasmPath: fullPath,
        limitationMessage: `Falha ao inicializar gramática Tree-sitter local (${path.basename(fullPath)}); fallback transparente para parser estrutural (STRUCTURAL_AST).`,
      };
    }

    const langObj = loadedLanguageCache.get(`${language}:${fullPath}`);
    if (!langObj) {
      return {
        available: false,
        reason: 'PARSE_FAILED',
        wasmPath: fullPath,
        limitationMessage: `Gramática Tree-sitter indisponível no cache local; fallback para parser estrutural (STRUCTURAL_AST).`,
      };
    }

    return this.executeParseWithLoadedLanguage(langObj, filePath, content, language, fullPath);
  }

  private static executeParseWithLoadedLanguage(
    langObj: Language,
    filePath: string,
    content: string,
    language: SupportedAstLanguage,
    wasmPath: string
  ): TreeSitterParseOutcome {
    const parser = new Parser();
    try {
      parser.setLanguage(langObj);
      const tree = parser.parse(content);
      if (!tree) {
        return {
          available: false,
          reason: 'PARSE_FAILED',
          wasmPath,
          limitationMessage: `Tree-sitter retornou árvore nula para ${filePath}; fallback para parser estrutural.`,
        };
      }
      const rootNode = tree.rootNode as unknown as TreeSitterSyntaxNodeLike;
      const errorCount = countSyntaxErrors(tree.rootNode);
      const result = this.extractFromSyntaxTree(rootNode, filePath, content, language, errorCount);
      tree.delete();
      return {
        available: true,
        wasmPath,
        result,
      };
    } catch {
      return {
        available: false,
        reason: 'PARSE_FAILED',
        wasmPath,
        limitationMessage: `Erro ao executar web-tree-sitter em ${filePath}; fallback transparente para parser estrutural (STRUCTURAL_AST).`,
      };
    } finally {
      parser.delete();
    }
  }
}

function countSyntaxErrors(node: TreeSitterNode): number {
  let errors = node.type === 'ERROR' || node.isMissing ? 1 : 0;
  for (const child of node.children) {
    if (child) {
      errors += countSyntaxErrors(child);
    }
  }
  return errors;
}
