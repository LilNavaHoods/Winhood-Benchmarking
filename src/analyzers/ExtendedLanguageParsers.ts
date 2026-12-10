import path from 'node:path';
import type {
  AstCallSite,
  AstFunctionNode,
  AstImportNode,
  AstIssueCandidate,
  AstParseResult,
  PluginSupportedLanguage,
  SupportedAstLanguage,
} from './types';

function countHashCommentAndCodeLines(lines: string[]): { codeLines: number; commentLines: number } {
  let codeLines = 0;
  let commentLines = 0;
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('#')) commentLines += 1;
    else codeLines += 1;
  }
  return { codeLines, commentLines };
}

function countCStyleCommentAndCodeLines(
  lines: string[],
  allowHashComment = false
): { codeLines: number; commentLines: number } {
  let codeLines = 0;
  let commentLines = 0;
  let inBlock = false;

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (inBlock) {
      commentLines += 1;
      if (trimmed.includes('*/')) inBlock = false;
      continue;
    }
    if (trimmed.startsWith('/*')) {
      commentLines += 1;
      if (!trimmed.includes('*/')) inBlock = true;
      continue;
    }
    if (trimmed.startsWith('//') || (allowHashComment && trimmed.startsWith('#'))) {
      commentLines += 1;
      continue;
    }
    codeLines += 1;
  }

  return { codeLines, commentLines };
}

function stripBracketSections(input: string): string {
  let out = '';
  let depth = 0;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === '[') {
      depth += 1;
    } else if (ch === ']' && depth > 0) {
      depth -= 1;
    } else if (depth === 0) {
      out += ch;
    }
  }
  return out;
}

function splitParamList(rawParams: string, mode: 'C_STYLE' | 'NAME_FIRST' | 'SIMPLE'): string[] {
  if (!rawParams.trim()) return [];
  const result: string[] = [];

  for (const part of rawParams.split(',')) {
    const withoutDefault = part.split('=')[0]?.trim() || '';
    if (!withoutDefault) continue;
    if (mode === 'NAME_FIRST') {
      const nameToken = withoutDefault.split(/[:\s]+/)[0]?.replace(/^\$/, '').trim();
      if (nameToken && /^[A-Za-z_]\w*$/.test(nameToken)) result.push(nameToken);
    } else if (mode === 'C_STYLE') {
      const cleaned = stripBracketSections(withoutDefault)
        .replace(/[&*<>?]+/g, ' ')
        .trim();
      const tokens = cleaned.split(/\s+/).filter(Boolean);
      const last = tokens[tokens.length - 1]?.replace(/^\$/, '');
      if (last && /^[A-Za-z_]\w*$/.test(last) && last !== 'void') result.push(last);
    } else {
      const cleaned = withoutDefault.replace(/^[&$*]+/, '').trim();
      if (cleaned && /^[A-Za-z_]\w*$/.test(cleaned)) result.push(cleaned);
    }
  }
  return result;
}

function extractBalancedArgs(line: string, openParenIdx: number): string {
  let depth = 0;
  for (let i = openParenIdx; i < line.length; i++) {
    const ch = line[i];
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return line.slice(openParenIdx + 1, i);
    }
  }
  return line.slice(openParenIdx + 1);
}

function splitTopLevelArgs(rawArgs: string): string[] {
  const trimmed = rawArgs.trim();
  if (!trimmed) return [];
  const args: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      const token = trimmed.slice(start, i).trim();
      if (token) args.push(token);
      start = i + 1;
    }
  }
  const tail = trimmed.slice(start).trim();
  if (tail) args.push(tail);
  return args;
}

function isCalleeIdentChar(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    (c >= 48 && c <= 57) ||
    ch === '_' ||
    ch === '$'
  );
}

function extractCalleeBeforeParen(line: string, openParenIdx: number): string {
  let end = openParenIdx - 1;
  while (end >= 0 && (line[end] === ' ' || line[end] === '\t')) {
    end -= 1;
  }
  if (end < 0 || !isCalleeIdentChar(line[end]!)) return '';

  let pos = end;
  while (pos >= 0) {
    while (pos >= 0 && isCalleeIdentChar(line[pos]!)) {
      pos -= 1;
    }
    if (pos >= 0 && line[pos] === '.') {
      pos -= 1;
      continue;
    }
    if (pos >= 1 && ((line[pos - 1] === ':' && line[pos] === ':') || (line[pos - 1] === '-' && line[pos] === '>'))) {
      pos -= 2;
      continue;
    }
    break;
  }
  const candidate = line.slice(pos + 1, end + 1);
  if (!/^[A-Za-z_$]/.test(candidate)) return '';
  return candidate;
}

function extractCallSitesFromLine(
  line: string,
  lineNumber: number,
  filePath: string,
  enclosingFunction: string,
  excludedKeywords: Set<string>
): AstCallSite[] {
  const sites: AstCallSite[] = [];
  let openParenIdx = line.indexOf('(');
  while (openParenIdx !== -1) {
    const callee = extractCalleeBeforeParen(line, openParenIdx);
    if (callee) {
      const calleeBase = callee.split(/[.:\->]+/).filter(Boolean).pop() || callee;
      if (!excludedKeywords.has(calleeBase)) {
        const rawArgs = extractBalancedArgs(line, openParenIdx);
        const argsText = splitTopLevelArgs(rawArgs);
        const argIdentifiers = argsText
          .map((a) => a.replace(/^\$/, ''))
          .filter((a) => /^[A-Za-z_][\w.]*$/.test(a));
        sites.push({
          callee,
          calleeBase,
          filePath,
          lineNumber,
          argsText,
          argIdentifiers,
          snippet: line.trim(),
          enclosingFunction,
          inTryBlock: false,
        });
      }
    }
    openParenIdx = line.indexOf('(', openParenIdx + 1);
  }
  return sites;
}

const C_LIKE_CALL_KEYWORDS = new Set([
  'if', 'else', 'for', 'foreach', 'while', 'switch', 'catch', 'return', 'sizeof', 'typeof',
  'function', 'fun', 'func', 'def', 'class', 'struct', 'when', 'guard', 'match', 'new',
]);

type ExtendedBraceLang = 'PHP' | 'C' | 'C++' | 'Kotlin' | 'Swift' | 'Dart';

interface FnHeader {
  name: string;
  params: string[];
  isExported: boolean;
}

const CPP_LEADING_MODIFIERS = new Set([
  'static', 'inline', 'virtual', 'extern', 'constexpr',
]);
const CPP_TRAILING_QUALIFIERS = new Set([
  'const', 'noexcept', 'override', 'final',
]);
const PHP_LEADING_MODIFIERS = new Set([
  'public', 'protected', 'private', 'static', 'final', 'abstract',
]);
const KOTLIN_LEADING_MODIFIERS = new Set([
  'public', 'private', 'protected', 'internal', 'override', 'suspend', 'inline', 'open',
]);
const SWIFT_LEADING_MODIFIERS = new Set([
  'public', 'open', 'internal', 'private', 'fileprivate', 'static', 'class', 'override', 'mutating',
]);

function stripLeadingModifiers(input: string, modifiers: ReadonlySet<string>): string {
  let rest = input.trimStart();
  while (rest.length > 0) {
    const spaceIdx = rest.search(/\s/);
    if (spaceIdx <= 0) break;
    const token = rest.slice(0, spaceIdx);
    if (!modifiers.has(token)) break;
    rest = rest.slice(spaceIdx).trimStart();
  }
  return rest;
}

function detectCppFunctionHeader(trimmed: string): FnHeader | null {
  if (trimmed.endsWith(';')) return null;
  if (!trimmed.includes('{') && !trimmed.endsWith(')')) return null;

  const openParen = trimmed.indexOf('(');
  const closeParen = trimmed.indexOf(')', openParen + 1);
  if (openParen <= 0 || closeParen < openParen) return null;

  const afterClose = trimmed.slice(closeParen + 1);
  const openBraceIdx = afterClose.indexOf('{');
  const suffix = (openBraceIdx >= 0 ? afterClose.slice(0, openBraceIdx) : afterClose).trim();
  if (suffix.length > 0) {
    const suffixTokens = suffix.split(/\s+/);
    if (suffixTokens.some((tok) => !CPP_TRAILING_QUALIFIERS.has(tok))) return null;
  }

  const normalizedBefore = stripLeadingModifiers(trimmed.slice(0, openParen), CPP_LEADING_MODIFIERS)
    .replace(/\s+/g, ' ')
    .trim();
  const lastSpace = normalizedBefore.lastIndexOf(' ');
  if (lastSpace <= 0) return null;

  const returnTypePart = normalizedBefore.slice(0, lastSpace).trim();
  const rawNamePart = normalizedBefore.slice(lastSpace + 1).replace(/^[*&]+/, '').trim();
  if (!/^[A-Za-z_][\w:<>*&\s]*$/.test(returnTypePart)) return null;
  if (!/^[A-Za-z_]\w*(?:::[A-Za-z_]\w*)?$/.test(rawNamePart)) return null;

  const candidate = rawNamePart.split('::').pop() || rawNamePart;
  if (C_LIKE_CALL_KEYWORDS.has(candidate)) return null;
  return {
    name: candidate,
    params: splitParamList(trimmed.slice(openParen + 1, closeParen), 'C_STYLE'),
    isExported: !/\bstatic\b/.test(trimmed),
  };
}

const FN_HEADER_MATCHERS: Record<ExtendedBraceLang, (trimmed: string) => FnHeader | null> = {
  PHP: (trimmed) => {
    const body = stripLeadingModifiers(trimmed, PHP_LEADING_MODIFIERS);
    const m = body.match(/^function\s+(?:&\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\)/);
    return m ? { name: m[1]!, params: splitParamList(m[2] || '', 'C_STYLE'), isExported: !/\bprivate\b/.test(trimmed) } : null;
  },
  Kotlin: (trimmed) => {
    const body = stripLeadingModifiers(trimmed, KOTLIN_LEADING_MODIFIERS);
    const m = body.match(/^fun\s+(?:<[^>]+>\s+)?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(([^)]*)\)/);
    return m ? { name: m[1]!, params: splitParamList(m[2] || '', 'NAME_FIRST'), isExported: !/\bprivate\b/.test(trimmed) } : null;
  },
  Swift: (trimmed) => {
    const body = stripLeadingModifiers(trimmed, SWIFT_LEADING_MODIFIERS);
    const m = body.match(/^func\s+([A-Za-z_]\w*)\s*(?:<[^>]+>\s*)?\(([^)]*)\)/);
    return m ? { name: m[1]!, params: splitParamList(m[2] || '', 'NAME_FIRST'), isExported: !/\b(private|fileprivate)\b/.test(trimmed) } : null;
  },
  Dart: (trimmed) => {
    const m = trimmed.match(/^(?:(?:static|external|Future<[^>]+>|Stream<[^>]+>|[A-Za-z_][\w<>?]*)\s+)?([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:async\s*)?(?:\{|=>)/);
    if (!m || C_LIKE_CALL_KEYWORDS.has(m[1]!)) return null;
    return { name: m[1]!, params: splitParamList(m[2] || '', 'C_STYLE'), isExported: !m[1]!.startsWith('_') };
  },
  C: detectCppFunctionHeader,
  'C++': detectCppFunctionHeader,
};

function extractCLikeImportSource(trimmed: string, language: ExtendedBraceLang): string | null {
  if (language === 'C' || language === 'C++') {
    return trimmed.match(/^#\s*include\s*[<"]([^>"]+)[>"]/)?.[1] || null;
  }
  if (language === 'PHP') {
    return (
      trimmed.match(/^use\s+([A-Za-z0-9_\\]+)/)?.[1] ||
      trimmed.match(/^(?:require|require_once|include|include_once)(?:[ \t]*\([ \t]*|[ \t]+)['"]([^'"]+)['"]/)?.[1] ||
      null
    );
  }
  if (language === 'Dart') {
    return trimmed.match(/^import\s+['"]([^'"]+)['"]/)?.[1] || null;
  }
  return trimmed.match(/^import\s+([A-Za-z0-9_.*]+)/)?.[1] || null;
}

function detectCLikeImport(
  trimmed: string,
  lineNumber: number,
  language: ExtendedBraceLang
): AstImportNode | null {
  const sourcePath = extractCLikeImportSource(trimmed, language);
  if (!sourcePath) return null;
  const symbol = sourcePath.split(/[./\\]/).filter(Boolean).pop() || sourcePath;
  return {
    sourcePath,
    importedSymbols: [{ name: symbol, lineNumber, usedInBody: true }],
    lineNumber,
  };
}

function countLineBranches(trimmed: string): number {
  const matches = trimmed.match(/\b(if|else\s+if|elsif|elif|for|foreach|while|case|catch|when|guard|unless|rescue)\b|&&|\|\|/g);
  return matches ? matches.length : 0;
}

function makeFunctionNode(
  filePath: string,
  lineNumber: number,
  header: FnHeader
): AstFunctionNode {
  return {
    name: header.name,
    filePath,
    startLine: lineNumber,
    endLine: lineNumber,
    params: header.params,
    cyclomaticComplexity: 1,
    cognitiveComplexity: 0,
    isExported: header.isExported,
    callsMade: [],
    returnValues: [],
    variableBindings: [],
  };
}

interface BraceWalkState {
  braceDepth: number;
  activeFn: AstFunctionNode | null;
  activeFnDepth: number;
  totalCyclomatic: number;
  totalCognitive: number;
  imports: AstImportNode[];
  functions: AstFunctionNode[];
  callSites: AstCallSite[];
}

function updateBraceTracking(trimmed: string, lineNumber: number, state: BraceWalkState): void {
  const openBraces = (trimmed.match(/\{/g) || []).length;
  const closeBraces = (trimmed.match(/\}/g) || []).length;
  state.braceDepth = Math.max(0, state.braceDepth + openBraces - closeBraces);
  if (state.activeFn) {
    state.activeFn.endLine = lineNumber;
    if (closeBraces > 0 && state.braceDepth < state.activeFnDepth) {
      state.activeFn = null;
      state.activeFnDepth = -1;
    }
  }
}

function recordLineComplexityAndCalls(
  trimmed: string,
  lineNumber: number,
  filePath: string,
  state: BraceWalkState
): void {
  const branches = countLineBranches(trimmed);
  if (branches > 0) {
    state.totalCyclomatic += branches;
    const depthPenalty = Math.max(0, state.braceDepth - (state.activeFn ? state.activeFnDepth : 0));
    state.totalCognitive += branches * (1 + depthPenalty);
    if (state.activeFn) {
      state.activeFn.cyclomaticComplexity += branches;
      state.activeFn.cognitiveComplexity += branches * (1 + depthPenalty);
    }
  }
  const lineCalls = extractCallSitesFromLine(
    trimmed,
    lineNumber,
    filePath,
    state.activeFn?.name || '<module>',
    C_LIKE_CALL_KEYWORDS
  );
  for (const site of lineCalls) {
    state.callSites.push(site);
    if (state.activeFn) state.activeFn.callsMade.push(site);
  }
}

function filterNonCommentCStyleLines(
  lines: string[],
  allowHashComment: boolean
): Array<{ lineNumber: number; trimmed: string }> {
  const result: Array<{ lineNumber: number; trimmed: string }> = [];
  let inBlock = false;
  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] || '').trim();
    if (!trimmed) continue;
    if (inBlock) {
      if (trimmed.includes('*/')) inBlock = false;
      continue;
    }
    if (trimmed.startsWith('/*')) {
      if (!trimmed.includes('*/')) inBlock = true;
      continue;
    }
    if (trimmed.startsWith('//') || (allowHashComment && trimmed.startsWith('#'))) continue;
    result.push({ lineNumber: i + 1, trimmed });
  }
  return result;
}

export function parseExtendedBraceLanguage(
  filePath: string,
  content: string,
  language: ExtendedBraceLang,
  extraLimitations: string[] = []
): AstParseResult {
  const lines = content.split(/\r?\n/);
  const { codeLines, commentLines } = countCStyleCommentAndCodeLines(lines, language === 'PHP');
  const issues: AstIssueCandidate[] = [];
  const state: BraceWalkState = {
    braceDepth: 0,
    activeFn: null,
    activeFnDepth: -1,
    totalCyclomatic: 1,
    totalCognitive: 0,
    imports: [],
    functions: [],
    callSites: [],
  };
  const headerMatcher = FN_HEADER_MATCHERS[language];

  for (const { lineNumber, trimmed } of filterNonCommentCStyleLines(lines, language === 'PHP')) {
    const imp = detectCLikeImport(trimmed, lineNumber, language);
    if (imp) state.imports.push(imp);

    const fnHeader = headerMatcher(trimmed);
    if (fnHeader) {
      const fnNode = makeFunctionNode(filePath, lineNumber, fnHeader);
      state.functions.push(fnNode);
      state.activeFn = fnNode;
      state.activeFnDepth = state.braceDepth + 1;
    } else {
      recordLineComplexityAndCalls(trimmed, lineNumber, filePath, state);
    }

    updateBraceTracking(trimmed, lineNumber, state);
  }

  const slug = language.toLowerCase().replace(/\+\+/g, 'pp');
  const limitations = [...extraLimitations];
  if (language === 'C' || language === 'C++') {
    limitations.push(
      'Análise estrutural sem Compilation Database (compile_commands.json) — macros complexas de pré-processador e regras MISRA completas exigem compilação nativa.'
    );
  }

  return {
    filePath,
    language,
    detectedFormat: language,
    astParsed: true,
    parserKind: 'STRUCTURAL_PARSER',
    analyticalDepth: 'STRUCTURAL_AST',
    errorCount: 0,
    parserEngine: `winhood-${slug}-structural-ast-v1`,
    loc: codeLines,
    codeLines,
    commentLines,
    cyclomaticComplexity: state.totalCyclomatic,
    cognitiveComplexity: state.totalCognitive,
    imports: state.imports,
    functions: state.functions,
    callSites: state.callSites,
    issues,
    hasAuditSignals: /\baudit/i.test(content),
    hasCryptoSignals: /\b(AES|GCM|PBKDF2|Argon2|SHA256|password_hash|EVP_aes_256_gcm)\b/i.test(content),
    hasWeakCryptoSignals: /\b(md5|sha1|MD5|SHA1|DES|RC4)\b/.test(content),
    hasPreparedStatementSignals: /\b(prepare|bindParam|bind_param|PreparedStatement)\b/i.test(content),
    limitations,
  };
}

function processRubyCodeLine(
  trimmed: string,
  lineNumber: number,
  filePath: string,
  state: BraceWalkState
): void {
  const reqMatch = trimmed.match(/^require(?:_relative)?(?:[ \t]*\([ \t]*|[ \t]+)['"]([^'"]+)['"]/);
  if (reqMatch) {
    state.imports.push({
      sourcePath: reqMatch[1]!,
      importedSymbols: [{ name: reqMatch[1]!.split('/').pop() || reqMatch[1]!, lineNumber, usedInBody: true }],
      lineNumber,
    });
  }

  const defMatch = trimmed.match(/^def\s+(?:self\.)?([A-Za-z_]\w*[!?]?)(?:\(([^)]*)\)|\s+([A-Za-z0-9_,\s=*&]+))?/);
  if (defMatch) {
    const fnNode = makeFunctionNode(filePath, lineNumber, {
      name: defMatch[1]!,
      params: splitParamList(defMatch[2] || defMatch[3] || '', 'SIMPLE'),
      isExported: !defMatch[1]!.startsWith('_'),
    });
    state.functions.push(fnNode);
    state.braceDepth += 1;
    state.activeFn = fnNode;
    state.activeFnDepth = state.braceDepth;
    return;
  }

  if (/^(class|module|if|unless|while|until|for|case|begin)\b/.test(trimmed) || /\bdo(?:[ \t]*\|[^|\n]*\|)?$/.test(trimmed)) {
    state.braceDepth += 1;
  }

  recordLineComplexityAndCalls(trimmed, lineNumber, filePath, state);

  if (/^end\b/.test(trimmed)) {
    if (state.activeFn && state.braceDepth === state.activeFnDepth) {
      state.activeFn.endLine = lineNumber;
      state.activeFn = null;
      state.activeFnDepth = -1;
    }
    state.braceDepth = Math.max(0, state.braceDepth - 1);
  } else if (state.activeFn) {
    state.activeFn.endLine = lineNumber;
  }
}

export function parseRubyStructuralAst(
  filePath: string,
  content: string,
  extraLimitations: string[] = []
): AstParseResult {
  const lines = content.split(/\r?\n/);
  const { codeLines, commentLines } = countHashCommentAndCodeLines(lines);
  const state: BraceWalkState = {
    braceDepth: 0,
    activeFn: null,
    activeFnDepth: -1,
    totalCyclomatic: 1,
    totalCognitive: 0,
    imports: [],
    functions: [],
    callSites: [],
  };

  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] || '').trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    processRubyCodeLine(trimmed, i + 1, filePath, state);
  }

  return {
    filePath,
    language: 'Ruby',
    detectedFormat: 'Ruby',
    astParsed: true,
    parserKind: 'STRUCTURAL_PARSER',
    analyticalDepth: 'STRUCTURAL_AST',
    errorCount: 0,
    parserEngine: 'winhood-ruby-structural-ast-v1',
    loc: codeLines,
    codeLines,
    commentLines,
    cyclomaticComplexity: state.totalCyclomatic,
    cognitiveComplexity: state.totalCognitive,
    imports: state.imports,
    functions: state.functions,
    callSites: state.callSites,
    issues: [],
    hasAuditSignals: /\baudit/i.test(content),
    hasCryptoSignals: /\b(OpenSSL::Cipher|PBKDF2|BCrypt|Argon2|SHA256)\b/i.test(content),
    hasWeakCryptoSignals: /\b(Digest::MD5|Digest::SHA1)\b/.test(content),
    hasPreparedStatementSignals: /\b(where\s*\([^)]*\?|sanitize_sql)\b/i.test(content),
    limitations: extraLimitations,
  };
}

const SHELL_CONTROL_WORDS = new Set([
  'if', 'then', 'else', 'elif', 'fi', 'for', 'do', 'done', 'while', 'case', 'esac', 'in', 'local', 'export', 'return',
]);

function extractShellCommandSite(
  trimmed: string,
  lineNumber: number,
  filePath: string,
  enclosingFunction: string
): AstCallSite | null {
  if (trimmed.includes('=')) return null;
  const firstSpace = trimmed.search(/[ \t]/);
  const cmd = firstSpace >= 0 ? trimmed.slice(0, firstSpace) : trimmed;
  if (!cmd || !/^[A-Za-z_./][\w./-]*$/.test(cmd) || SHELL_CONTROL_WORDS.has(cmd)) return null;
  const rawArgs = firstSpace >= 0 ? trimmed.slice(firstSpace + 1).trim() : '';
  return {
    callee: cmd,
    calleeBase: path.basename(cmd),
    filePath,
    lineNumber,
    argsText: rawArgs ? rawArgs.split(/\s+/).slice(0, 8) : [],
    argIdentifiers: [],
    snippet: trimmed,
    enclosingFunction,
    inTryBlock: false,
  };
}

function processShellLine(
  trimmed: string,
  lineNumber: number,
  filePath: string,
  state: BraceWalkState
): void {
  const srcMatch = trimmed.match(/^(?:source|\.)\s+['"]?([^\s'";]+)['"]?/);
  if (srcMatch) {
    state.imports.push({
      sourcePath: srcMatch[1]!,
      importedSymbols: [{ name: path.basename(srcMatch[1]!), lineNumber, usedInBody: true }],
      lineNumber,
    });
  }

  const fnMatch =
    trimmed.match(/^function\s+([A-Za-z_][\w-]*)\s*(?:\(\s*\))?\s*\{?/) ||
    trimmed.match(/^([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{/);
  if (fnMatch) {
    const fnNode = makeFunctionNode(filePath, lineNumber, { name: fnMatch[1]!, params: [], isExported: true });
    state.functions.push(fnNode);
    state.activeFn = fnNode;
    state.activeFnDepth = state.braceDepth + 1;
  } else {
    const branches = countLineBranches(trimmed);
    if (branches > 0) {
      state.totalCyclomatic += branches;
      state.totalCognitive += branches;
      if (state.activeFn) {
        state.activeFn.cyclomaticComplexity += branches;
        state.activeFn.cognitiveComplexity += branches;
      }
    }
    const site = extractShellCommandSite(trimmed, lineNumber, filePath, state.activeFn?.name || '<script>');
    if (site) {
      state.callSites.push(site);
      if (state.activeFn) state.activeFn.callsMade.push(site);
    }
  }

  updateBraceTracking(trimmed, lineNumber, state);
}

export function parseShellStructuralAst(
  filePath: string,
  content: string,
  extraLimitations: string[] = []
): AstParseResult {
  const lines = content.split(/\r?\n/);
  const { codeLines, commentLines } = countHashCommentAndCodeLines(lines);
  const state: BraceWalkState = {
    braceDepth: 0,
    activeFn: null,
    activeFnDepth: -1,
    totalCyclomatic: 1,
    totalCognitive: 0,
    imports: [],
    functions: [],
    callSites: [],
  };

  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] || '').trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    processShellLine(trimmed, i + 1, filePath, state);
  }

  return {
    filePath,
    language: 'Shell',
    detectedFormat: 'Shell',
    astParsed: true,
    parserKind: 'STRUCTURAL_PARSER',
    analyticalDepth: 'STRUCTURAL_AST',
    errorCount: 0,
    parserEngine: 'winhood-shell-structural-ast-v1',
    loc: codeLines,
    codeLines,
    commentLines,
    cyclomaticComplexity: state.totalCyclomatic,
    cognitiveComplexity: state.totalCognitive,
    imports: state.imports,
    functions: state.functions,
    callSites: state.callSites,
    issues: [],
    hasAuditSignals: /\blogger|audit\b/i.test(content),
    hasCryptoSignals: /\b(openssl|sha256sum|gpg)\b/i.test(content),
    hasWeakCryptoSignals: /\b(md5sum|sha1sum)\b/i.test(content),
    hasPreparedStatementSignals: false,
    limitations: extraLimitations,
  };
}

function filterPowerShellCodeLines(lines: string[]): {
  codeLines: Array<{ lineNumber: number; trimmed: string }>;
  commentLines: number;
} {
  const codeLines: Array<{ lineNumber: number; trimmed: string }> = [];
  let commentLines = 0;
  let inBlock = false;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] || '').trim();
    if (!trimmed) continue;
    if (inBlock) {
      commentLines += 1;
      if (trimmed.includes('#>')) inBlock = false;
      continue;
    }
    if (trimmed.startsWith('<#')) {
      commentLines += 1;
      if (!trimmed.includes('#>')) inBlock = true;
      continue;
    }
    if (trimmed.startsWith('#')) {
      commentLines += 1;
      continue;
    }
    codeLines.push({ lineNumber: i + 1, trimmed });
  }
  return { codeLines, commentLines };
}

function processPowerShellLine(
  trimmed: string,
  lineNumber: number,
  filePath: string,
  state: BraceWalkState
): void {
  const impMatch =
    trimmed.match(/^Import-Module\s+(?:-Name\s+)?['"]?([^\s'";]+)['"]?/i) ||
    trimmed.match(/^\.\s+['"]?([^\s'";]+\.ps1)['"]?/i);
  if (impMatch) {
    state.imports.push({
      sourcePath: impMatch[1]!,
      importedSymbols: [{ name: path.basename(impMatch[1]!), lineNumber, usedInBody: true }],
      lineNumber,
    });
  }

  const fnMatch = trimmed.match(/^(?:function|filter)\s+([A-Za-z_][\w-]*)(?:\s*\(([^)]*)\))?/i);
  if (fnMatch) {
    const fnNode = makeFunctionNode(filePath, lineNumber, {
      name: fnMatch[1]!,
      params: splitParamList(fnMatch[2] || '', 'C_STYLE'),
      isExported: true,
    });
    state.functions.push(fnNode);
    state.activeFn = fnNode;
    state.activeFnDepth = state.braceDepth + 1;
  } else {
    const paramBlock = state.activeFn && trimmed.match(/^param\s*\(([^)]*)\)/i);
    if (paramBlock && state.activeFn && state.activeFn.params.length === 0) {
      state.activeFn.params = splitParamList(paramBlock[1] || '', 'C_STYLE');
    }
    const branches = (trimmed.match(/\b(if|elseif|for|foreach|while|switch|catch)\b|-and\b|-or\b/gi) || []).length;
    if (branches > 0) {
      state.totalCyclomatic += branches;
      state.totalCognitive += branches;
      if (state.activeFn) {
        state.activeFn.cyclomaticComplexity += branches;
        state.activeFn.cognitiveComplexity += branches;
      }
    }
    const cmdletMatch = trimmed.match(/(?:^|\|\s*)([A-Z][a-z]+-[A-Z][A-Za-z0-9]+|IEX|Invoke-Expression)\b([^|]*)/i);
    if (cmdletMatch) {
      const callee = cmdletMatch[1]!;
      const rawArgs = (cmdletMatch[2] || '').trim();
      const site: AstCallSite = {
        callee,
        calleeBase: callee,
        filePath,
        lineNumber,
        argsText: rawArgs ? rawArgs.split(/\s+/).slice(0, 8) : [],
        argIdentifiers: [],
        snippet: trimmed,
        enclosingFunction: state.activeFn?.name || '<script>',
        inTryBlock: false,
      };
      state.callSites.push(site);
      if (state.activeFn) state.activeFn.callsMade.push(site);
    }
  }

  updateBraceTracking(trimmed, lineNumber, state);
}

export function parsePowerShellStructuralAst(
  filePath: string,
  content: string,
  extraLimitations: string[] = []
): AstParseResult {
  const { codeLines, commentLines } = filterPowerShellCodeLines(content.split(/\r?\n/));
  const state: BraceWalkState = {
    braceDepth: 0,
    activeFn: null,
    activeFnDepth: -1,
    totalCyclomatic: 1,
    totalCognitive: 0,
    imports: [],
    functions: [],
    callSites: [],
  };

  for (const { lineNumber, trimmed } of codeLines) {
    processPowerShellLine(trimmed, lineNumber, filePath, state);
  }

  return {
    filePath,
    language: 'PowerShell',
    detectedFormat: 'PowerShell',
    astParsed: true,
    parserKind: 'STRUCTURAL_PARSER',
    analyticalDepth: 'STRUCTURAL_AST',
    errorCount: 0,
    parserEngine: 'winhood-powershell-structural-ast-v1',
    loc: codeLines.length,
    codeLines: codeLines.length,
    commentLines,
    cyclomaticComplexity: state.totalCyclomatic,
    cognitiveComplexity: state.totalCognitive,
    imports: state.imports,
    functions: state.functions,
    callSites: state.callSites,
    issues: [],
    hasAuditSignals: /\bWrite-EventLog|Audit\b/i.test(content),
    hasCryptoSignals: /\b(SHA256|AesManaged|ProtectedData)\b/i.test(content),
    hasWeakCryptoSignals: /\b(MD5|SHA1)\b/.test(content),
    hasPreparedStatementSignals: false,
    limitations: extraLimitations,
  };
}

export function parseHtmlStructuralAst(filePath: string, content: string): AstParseResult {
  const lines = content.split(/\r?\n/);
  const imports: AstImportNode[] = [];
  let codeLines = 0;
  let commentLines = 0;
  let inComment = false;

  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const trimmed = (lines[i] || '').trim();
    if (!trimmed) continue;

    if (inComment) {
      commentLines += 1;
      if (trimmed.includes('-->')) inComment = false;
      continue;
    }
    if (trimmed.startsWith('<!--')) {
      commentLines += 1;
      if (!trimmed.includes('-->')) inComment = true;
      continue;
    }
    codeLines += 1;

    const srcMatch = trimmed.match(/<(?:script|link|iframe)\b[^>]*(?:src|href)=['"]([^'"]+)['"]/i);
    if (srcMatch) {
      imports.push({
        sourcePath: srcMatch[1]!,
        importedSymbols: [{ name: path.basename(srcMatch[1]!), lineNumber, usedInBody: true }],
        lineNumber,
      });
    }
  }

  return {
    filePath,
    language: 'HTML',
    detectedFormat: 'HTML',
    astParsed: true,
    parserKind: 'IAC_PARSER',
    analyticalDepth: 'IAC_STRUCTURAL',
    errorCount: 0,
    parserEngine: 'winhood-html-structural-v1',
    loc: codeLines,
    codeLines,
    commentLines,
    cyclomaticComplexity: 1,
    cognitiveComplexity: 0,
    imports,
    functions: [],
    callSites: [],
    issues: [],
    hasAuditSignals: false,
    hasCryptoSignals: /integrity=['"]sha(?:256|384|512)-/i.test(content),
    hasWeakCryptoSignals: false,
    hasPreparedStatementSignals: false,
    limitations: ['Análise estrutural HTML/DOM (Tier C): valida tags, atributos de segurança (SRI/CSP/rel) e referências externas.'],
  };
}

export function parseCssStructuralAst(filePath: string, content: string): AstParseResult {
  const lines = content.split(/\r?\n/);
  const { codeLines, commentLines } = countCStyleCommentAndCodeLines(lines, false);
  const imports: AstImportNode[] = [];

  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const trimmed = (lines[i] || '').trim();
    const impMatch = trimmed.match(/^@(?:import|use|forward)\s+(?:url\()?['"]?([^'"\s);]+)['"]?/i);
    if (impMatch) {
      imports.push({
        sourcePath: impMatch[1]!,
        importedSymbols: [{ name: path.basename(impMatch[1]!), lineNumber, usedInBody: true }],
        lineNumber,
      });
    }
  }

  return {
    filePath,
    language: 'CSS',
    detectedFormat: 'CSS',
    astParsed: true,
    parserKind: 'IAC_PARSER',
    analyticalDepth: 'IAC_STRUCTURAL',
    errorCount: 0,
    parserEngine: 'winhood-css-structural-v1',
    loc: codeLines,
    codeLines,
    commentLines,
    cyclomaticComplexity: 1,
    cognitiveComplexity: 0,
    imports,
    functions: [],
    callSites: [],
    issues: [],
    hasAuditSignals: false,
    hasCryptoSignals: false,
    hasWeakCryptoSignals: false,
    hasPreparedStatementSignals: false,
    limitations: ['Análise estrutural CSS/SCSS/LESS (Tier C): valida @import/@use e diretivas inseguras.'],
  };
}

export function parseIacConfigStructural(
  filePath: string,
  content: string,
  format: PluginSupportedLanguage
): AstParseResult {
  const lines = content.split(/\r?\n/);
  const isJson = format === 'JSON';
  const { codeLines, commentLines } = isJson
    ? { codeLines: lines.filter((l) => l.trim().length > 0).length, commentLines: 0 }
    : countHashCommentAndCodeLines(lines);

  let errorCount = 0;
  if (isJson) {
    try {
      JSON.parse(content);
    } catch {
      errorCount = 1;
    }
  }

  const slug = format.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  return {
    filePath,
    language: 'Other',
    detectedFormat: format,
    astParsed: true,
    parserKind: 'IAC_PARSER',
    analyticalDepth: 'IAC_STRUCTURAL',
    errorCount,
    parserEngine: `winhood-iac-${slug}-structural-v1`,
    loc: codeLines,
    codeLines,
    commentLines,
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
    limitations: [
      `Análise estrutural IaC/Config (${format}, Tier C): avaliado via plugins estruturais e scanner de segredos.`,
    ],
  };
}

const PLUGIN_EXT_MAP: Record<string, SupportedAstLanguage> = {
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

function hasHelmTemplateBraces(content: string): boolean {
  const openIdx = content.indexOf('{{');
  return openIdx >= 0 && content.indexOf('}}', openIdx + 2) >= 0;
}

function hasAnsiblePlaybookKeys(content: string): boolean {
  let hasHosts = false;
  let hasTasks = false;
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!hasHosts && trimmed.startsWith('-')) {
      const afterDash = trimmed.slice(1).trimStart();
      if (/^hosts[ \t]*:/.test(afterDash)) hasHosts = true;
    }
    if (!hasTasks && /^tasks[ \t]*:/.test(trimmed)) {
      hasTasks = true;
    }
    if (hasHosts && hasTasks) return true;
  }
  return false;
}

function detectYamlOrJsonSubformat(
  lower: string,
  base: string,
  ext: string,
  content: string
): PluginSupportedLanguage {
  if (/AWSTemplateFormatVersion\s*[:"]/i.test(content)) return 'CloudFormation';
  if (ext === '.json') return 'JSON';
  if (base === '.gitlab-ci.yml' || base === '.gitlab-ci.yaml') return 'GitLabCI';
  if (lower.includes('.github/workflows/')) return 'GitHubActions';
  if (base === 'chart.yaml' || base === 'chart.yml' || (lower.includes('/templates/') && hasHelmTemplateBraces(content))) {
    return 'Helm';
  }
  const isAnsiblePath =
    /(^|\/)playbook[^/]*\.ya?ml$/i.test(lower) ||
    /(^|\/)(tasks|handlers|roles\/[^/]+\/tasks)\/[^/]+\.ya?ml$/i.test(lower);
  if (isAnsiblePath || hasAnsiblePlaybookKeys(content)) {
    return 'Ansible';
  }
  if (/^apiVersion:/m.test(content) && /^kind:/m.test(content)) return 'Kubernetes';
  return 'YAML';
}

export function detectPluginFormat(
  filePath: string,
  content = ''
): PluginSupportedLanguage {
  const lower = filePath.replace(/\\/g, '/').toLowerCase();
  const base = path.basename(lower);
  const ext = path.extname(lower);

  if (base === 'dockerfile' || base.startsWith('dockerfile.') || ext === '.dockerfile') {
    return 'Dockerfile';
  }
  if (ext === '.tf' || ext === '.tfvars' || ext === '.hcl') {
    return 'Terraform';
  }
  if (ext === '.yml' || ext === '.yaml' || ext === '.json') {
    return detectYamlOrJsonSubformat(lower, base, ext, content);
  }
  return PLUGIN_EXT_MAP[ext] || 'Other';
}
