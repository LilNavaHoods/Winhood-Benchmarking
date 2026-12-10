import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ParserRegistry } from '../analyzers/ParserRegistry';
import { SupplyChainTakeoverAnalyzer } from '../analyzers/SupplyChainTakeoverAnalyzer';
import type { AstCallSite, AstIssueCandidate, AstParseResult } from '../analyzers/types';
import type {
  CodeExecutionFlowStep,
  NormalizedFinding,
  ParsedCoverageReportSummary,
  ScaVulnerabilityCorrelation,
  SeverityLevel,
} from '../types/benchmark';
import type {
  ForensicArchitectureSection,
  ForensicAttackEntrypoint,
  ForensicAttackSurfaceSection,
  ForensicCircularDependency,
  ForensicCombinedCoverageMetrics,
  ForensicConfirmedTaintPath,
  ForensicCriticalSink,
  ForensicCustodyDigestSection,
  ForensicDependencyEdge,
  ForensicDissectionReport,
  ForensicDissectionSummary,
  ForensicDuplicatedBlock,
  ForensicDuplicationAndDebtSection,
  ForensicEntrypointKind,
  ForensicFileDigestEntry,
  ForensicModuleNode,
  ForensicScaCallSiteEvidence,
  ForensicScaReachabilityItem,
  ForensicScaReachabilitySection,
  ForensicSinkKind,
  ForensicSupplyChainDestinationsSection,
  ScaReachabilityClassification,
  SqaleRatingLetter,
} from '../types/forensic';

export interface ForensicScaInputItem {
  cveId: string;
  packageName: string;
  installedVersion?: string;
  ecosystem?: string;
  severity?: SeverityLevel;
  cvssScore?: number | null;
  epssScore?: number | null;
  fixedVersion?: string;
  sourceTool?: string;
  cisaKev?: boolean | null;
}

export interface ForensicCoverageInput {
  ct?: number | null;
  cf?: number | null;
  lc?: number | null;
  b?: number | null;
  el?: number | null;
  summary?: ParsedCoverageReportSummary | null;
}

export interface ForensicDissectorInput {
  runId?: string;
  softwareId?: string;
  softwareName?: string;
  filesMap: Record<string, string>;
  astResults?: AstParseResult[];
  taintFindings?: AstIssueCandidate[];
  findings?: NormalizedFinding[];
  scaCorrelations?: ScaVulnerabilityCorrelation[];
  scaFindings?: ForensicScaInputItem[];
  coverage?: ForensicCoverageInput | null;
  kevCatalogPath?: string;
}

const EXEMPT_FINDING_STATES = new Set<string>([
  'FALSE_POSITIVE',
  'FALSE_POSITIVE_REVIEWED',
  'ACCEPTED_RISK',
  'ACCEPTED',
  'WONT_FIX',
  'NOT_REPRODUCIBLE',
  'VERIFIED_RESOLVED',
]);

const GENERAL_CLONE_MIN_TOKENS = 100;
const GENERAL_CLONE_MIN_LINES = 10;
const JAVA_CLONE_MIN_STATEMENTS = 10;
const SQALE_MINUTES_PER_LOC = 30;
const RABIN_MOD = (1n << 61n) - 1n;
const RABIN_BASE = 1315423911n % RABIN_MOD;

interface EntrypointPatternSpec {
  regex: RegExp;
  kind: ForensicEntrypointKind;
  framework: string;
  extractMethod: (m: RegExpMatchArray) => string;
  extractRoute: (m: RegExpMatchArray) => string;
}

const ENTRYPOINT_PATTERNS: readonly EntrypointPatternSpec[] = [
  {
    regex: /\b(?:app|router|fastify|server)\.(get|post|put|delete|patch|all|use)\s*\(\s*(['"`][^'"`]+['"`])/i,
    kind: 'HTTP_ROUTE',
    framework: 'Express/Fastify',
    extractMethod: (m) => m[1].toUpperCase(),
    extractRoute: (m) => m[2].slice(1, -1),
  },
  {
    regex: /@(?:app|router|bp)\.(route|get|post|put|delete|patch)\s*\(\s*(['"][^'"]+['"])/i,
    kind: 'HTTP_ROUTE',
    framework: 'FastAPI/Flask',
    extractMethod: (m) => (m[1].toLowerCase() === 'route' ? 'ROUTE' : m[1].toUpperCase()),
    extractRoute: (m) => m[2].slice(1, -1),
  },
  {
    regex: /@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*\(\s*(?:value\s*=\s*)?("[^"]*")?/i,
    kind: 'HTTP_ROUTE',
    framework: 'Spring',
    extractMethod: (m) => m[1].replace(/Mapping/i, '').toUpperCase(),
    extractRoute: (m) => (m[2] ? m[2].slice(1, -1) : '/'),
  },
  {
    regex: /\[(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)(?:\s*\(\s*"([^"]*)"\s*\))?\]/i,
    kind: 'HTTP_ROUTE',
    framework: 'ASP.NET',
    extractMethod: (m) => m[1].replace(/^Http/i, '').toUpperCase(),
    extractRoute: (m) => m[2] || '/',
  },
  {
    regex: /\b(?:\w+\.(GET|POST|PUT|DELETE|PATCH)|http\.HandleFunc)\s*\(\s*"([^"]+)"/,
    kind: 'HTTP_ROUTE',
    framework: 'Go HTTP/Gin',
    extractMethod: (m) => m[1] || 'HTTP',
    extractRoute: (m) => m[2],
  },
  {
    regex: /\b(?:graphqlHTTP|ApolloServer|@Resolver|@Query|@Mutation|buildSchema)\b/,
    kind: 'GRAPHQL_HANDLER',
    framework: 'GraphQL',
    extractMethod: () => 'GRAPHQL',
    extractRoute: (m) => m[0],
  },
  {
    regex: /\b(?:\.command\s*\(\s*['"]([^'"]+)['"]|@click\.command|argparse\.ArgumentParser|cobra\.Command)\b/,
    kind: 'CLI_COMMAND',
    framework: 'CLI',
    extractMethod: () => 'CLI',
    extractRoute: (m) => m[1] || m[0],
  },
  {
    regex: /\b(?:wss|io|socket|ws)\.on\s*\(\s*['"](connection|message|[^'"]+)['"]|@app\.websocket\s*\(\s*['"]([^'"]+)['"]/,
    kind: 'WEBSOCKET_LISTENER',
    framework: 'WebSocket',
    extractMethod: () => 'WS',
    extractRoute: (m) => m[1] || m[2] || 'socket',
  },
  {
    regex: /\b(?:multer|formidable|busboy|UploadFile|AdmZip|yauzl|tarfile\.open|zipfile\.ZipFile)\b/,
    kind: 'FILE_UPLOAD_PARSER',
    framework: 'Upload/Archive',
    extractMethod: () => 'UPLOAD/PARSE',
    extractRoute: (m) => m[0],
  },
];

interface SinkPatternSpec {
  kind: ForensicSinkKind;
  regex: RegExp;
}

const SINK_CALLEE_PATTERNS: readonly SinkPatternSpec[] = [
  {
    kind: 'SQL_NOSQL',
    regex: /(?:^|\.)(?:query|queryRow|execute|executeQuery|executeUpdate|raw|fromSqlRaw|prepare|find|findOne|aggregate|\$where)$/i,
  },
  {
    kind: 'SHELL_PROCESS',
    regex: /(?:^|\.)(?:exec|execSync|spawn|spawnSync|execFile|system|popen|shell_exec|passthru|Command|Start|ProcessBuilder)$/i,
  },
  {
    kind: 'FILESYSTEM',
    regex: /(?:^|\.)(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync|rmSync|open|ReadFile|WriteFile)$/i,
  },
  {
    kind: 'OUTBOUND_HTTP_SSRF',
    regex: /(?:^|\.)(?:fetch|get|post|request|urlopen|Get|Do)$/i,
  },
  {
    kind: 'DESERIALIZATION',
    regex: /(?:^|\.)(?:loads|load|readObject|Deserialize|unserialize|restore)$/i,
  },
  {
    kind: 'CRYPTO',
    regex: /(?:^|\.)(?:createCipheriv|createDecipheriv|createHash|createHmac|pbkdf2|pbkdf2Sync|scrypt|scryptSync|getInstance|md5|sha1|sha256)$/i,
  },
  {
    kind: 'LLM_SDK',
    regex: /(?:completions\.create|messages\.create|generateContent|generateContentStream|models\.generate|chat\.invoke)$/i,
  },
];

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function roundTo(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function normalizePosixPath(filePath: string): string {
  return filePath.replaceAll('\\', '/').replace(/^\.\//, '').trim();
}

function ensureAstResults(
  filesMap: Record<string, string>,
  provided?: AstParseResult[]
): AstParseResult[] {
  if (Array.isArray(provided) && provided.length > 0) {
    return [...provided].sort((a, b) => a.filePath.localeCompare(b.filePath));
  }
  const results: AstParseResult[] = [];
  const sortedPaths = Object.keys(filesMap).sort((a, b) => a.localeCompare(b));
  for (const fp of sortedPaths) {
    results.push(ParserRegistry.parseFile(fp, filesMap[fp] ?? ''));
  }
  return results;
}

// ============================================================================
// SECTION 1: ATTACK SURFACE MAP (Entrypoints -> Sinks -> Confirmed Taint Paths)
// ============================================================================

function detectEntrypointsInFile(
  filePath: string,
  content: string
): ForensicAttackEntrypoint[] {
  const found: ForensicAttackEntrypoint[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
      continue;
    }
    for (const spec of ENTRYPOINT_PATTERNS) {
      const m = trimmed.match(spec.regex);
      if (!m) continue;
      const lineNumber = i + 1;
      const methodOrChannel = spec.extractMethod(m);
      const routeOrSymbol = spec.extractRoute(m);
      found.push({
        id: `ep-${sha256Hex(`${filePath}:${lineNumber}:${spec.kind}:${routeOrSymbol}`).slice(0, 10)}`,
        filePath,
        lineNumber,
        kind: spec.kind,
        framework: spec.framework,
        methodOrChannel,
        routeOrSymbol,
        snippet: trimmed.slice(0, 180),
      });
      break;
    }
  }
  return found;
}

function classifySinkKindFromCallee(callee: string, snippet: string): ForensicSinkKind | null {
  for (const spec of SINK_CALLEE_PATTERNS) {
    if (!spec.regex.test(callee)) continue;
    if (spec.kind === 'OUTBOUND_HTTP_SSRF' && /^(?:get|post|request)$/i.test(callee)) {
      if (!/\b(?:axios|http|https|requests|got|superagent|urllib|client)\./i.test(snippet)) {
        continue;
      }
    }
    if (spec.kind === 'DESERIALIZATION' && /^(?:load|loads)$/i.test(callee)) {
      if (!/\b(?:pickle|yaml|marshal|dill|shelve|jsonpickle)\./i.test(snippet)) {
        continue;
      }
    }
    return spec.kind;
  }
  return null;
}

const SOURCE_SINK_PATTERNS: Array<{ kind: ForensicSinkKind; regex: RegExp }> = [
  { kind: 'SHELL_PROCESS', regex: /\b(execSync|execFileSync|execFile|spawnSync|spawn|exec|shell_exec|passthru|proc_open|system|popen|Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\(/ },
  { kind: 'SQL_NOSQL', regex: /\b(db\.query|db\.execute|cursor\.execute|prepareStatement|createStatement|FromSqlRaw|ExecuteSqlRaw|mysqli_query|\$where)\s*\(/ },
  { kind: 'FILESYSTEM', regex: /\b(readFileSync|readFile|writeFileSync|writeFile|unlinkSync|unlink|rmSync|createReadStream|createWriteStream)\s*\(/ },
  { kind: 'OUTBOUND_HTTP_SSRF', regex: /\b(fetch|axios\.(?:get|post|put|delete|request)|http\.get|https\.get|requests\.(?:get|post|request)|urllib\.request\.urlopen)\s*\(/ },
  { kind: 'DESERIALIZATION', regex: /\b(pickle\.loads|yaml\.load|unserialize|ObjectInputStream|BinaryFormatter)\s*\(/ },
  { kind: 'CRYPTO', regex: /\b(createHash|createCipheriv|createDecipheriv|pbkdf2Sync|scryptSync|sign|verify)\s*\(/ },
  { kind: 'LLM_SDK', regex: /\b(chat\.completions\.create|responses\.create|generateContent|messages\.create|invokeModel)\s*\(/ },
];

function appendSourceFallbackSinks(
  filePath: string,
  content: string,
  seen: Set<string>,
  sinks: ForensicCriticalSink[]
): void {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
      continue;
    }
    if (/^import\s+|^from\s+|^export\s+type\s+/.test(trimmed)) continue;
    for (const spec of SOURCE_SINK_PATTERNS) {
      const m = trimmed.match(spec.regex);
      if (!m) continue;
      const callee = m[1];
      const lineNumber = i + 1;
      const key = `${filePath}:${lineNumber}:${spec.kind}:${callee}`;
      if (seen.has(key)) continue;
      seen.add(key);
      sinks.push({
        id: `sink-${sha256Hex(key).slice(0, 10)}`,
        filePath,
        lineNumber,
        kind: spec.kind,
        callee,
        enclosingFunction: '<module>',
        snippet: trimmed.slice(0, 180),
      });
    }
  }
}

function collectCriticalSinks(
  astResults: AstParseResult[],
  filesMap: Record<string, string>
): ForensicCriticalSink[] {
  const sinks: ForensicCriticalSink[] = [];
  const seen = new Set<string>();

  for (const ast of astResults) {
    for (const cs of ast.callSites || []) {
      const kind = classifySinkKindFromCallee(cs.callee, cs.snippet);
      if (!kind) continue;
      const key = `${ast.filePath}:${cs.lineNumber}:${kind}:${cs.callee}`;
      if (seen.has(key)) continue;
      seen.add(key);
      sinks.push({
        id: `sink-${sha256Hex(key).slice(0, 10)}`,
        filePath: ast.filePath,
        lineNumber: cs.lineNumber,
        kind,
        callee: cs.callee,
        enclosingFunction: cs.enclosingFunction || '<module>',
        snippet: (cs.snippet || '').trim().slice(0, 180),
      });
    }
  }

  for (const filePath of Object.keys(filesMap).sort((a, b) => a.localeCompare(b))) {
    appendSourceFallbackSinks(filePath, filesMap[filePath] || '', seen, sinks);
  }

  return sinks.sort(
    (a, b) =>
      a.filePath.localeCompare(b.filePath) ||
      a.lineNumber - b.lineNumber ||
      a.callee.localeCompare(b.callee)
  );
}

function resolveEntrypointMatch(
  sourceFile: string,
  sourceLine: number,
  firstSymbol: string | undefined,
  entryByFile: Map<string, ForensicAttackEntrypoint[]>
): { file: string; line: number; label: string } {
  const matched = (entryByFile.get(sourceFile) || []).find(
    (ep) => Math.abs(ep.lineNumber - sourceLine) <= 25
  );
  if (matched) {
    return {
      file: matched.filePath,
      line: matched.lineNumber,
      label: `${matched.methodOrChannel} ${matched.routeOrSymbol}`,
    };
  }
  return {
    file: sourceFile,
    line: sourceLine,
    label: firstSymbol || `${sourceFile}:${sourceLine}`,
  };
}

function buildConfirmedTaintPathEntry(
  item: {
    ruleId: string;
    title: string;
    cwe: string | null;
    severity: SeverityLevel;
    filePath: string;
    lineNumber: number;
    snippet: string;
    steps: CodeExecutionFlowStep[];
  },
  entryByFile: Map<string, ForensicAttackEntrypoint[]>
): { dedupKey: string; entry: ForensicConfirmedTaintPath } {
  const sortedSteps = [...item.steps].sort((a, b) => a.stepOrder - b.stepOrder);
  const firstStep = sortedSteps[0];
  const lastStep = sortedSteps[sortedSteps.length - 1];
  const sourceFile = firstStep?.filePath || item.filePath;
  const sourceLine = firstStep?.lineNumber || item.lineNumber;
  const sinkFile = lastStep?.filePath || item.filePath;
  const sinkLine = lastStep?.lineNumber || item.lineNumber;
  const ep = resolveEntrypointMatch(sourceFile, sourceLine, firstStep?.symbolName, entryByFile);
  const dedupKey = `${item.ruleId}|${sourceFile}:${sourceLine}|${sinkFile}:${sinkLine}`;
  const snippet = (item.snippet || lastStep?.codeSnippet || '').trim().slice(0, 180);

  return {
    dedupKey,
    entry: {
      id: `path-${sha256Hex(dedupKey).slice(0, 10)}`,
      ruleId: item.ruleId,
      title: item.title,
      cwe: item.cwe,
      severity: item.severity,
      entrypointFile: ep.file,
      entrypointLine: ep.line,
      entrypointLabel: ep.label,
      sinkFile,
      sinkLine,
      sinkLabel: lastStep?.symbolName || item.ruleId,
      snippet,
      steps: sortedSteps,
    },
  };
}

function linkConfirmedTaintPaths(
  entrypoints: ForensicAttackEntrypoint[],
  taintFindings: AstIssueCandidate[],
  findings: NormalizedFinding[]
): ForensicConfirmedTaintPath[] {
  const paths: ForensicConfirmedTaintPath[] = [];
  const seen = new Set<string>();
  const entryByFile = new Map<string, ForensicAttackEntrypoint[]>();
  for (const ep of entrypoints) {
    const list = entryByFile.get(ep.filePath) || [];
    list.push(ep);
    entryByFile.set(ep.filePath, list);
  }

  const pushPath = (item: Parameters<typeof buildConfirmedTaintPathEntry>[0]) => {
    const { dedupKey, entry } = buildConfirmedTaintPathEntry(item, entryByFile);
    if (seen.has(dedupKey)) return;
    seen.add(dedupKey);
    paths.push(entry);
  };

  for (const t of taintFindings) {
    if (!t.executionFlows || t.executionFlows.length < 2) continue;
    pushPath({
      ruleId: t.ruleId,
      title: t.title,
      cwe: t.cwe || null,
      severity: t.severity,
      filePath: t.filePath,
      lineNumber: t.lineNumber,
      snippet: t.snippet,
      steps: t.executionFlows,
    });
  }

  for (const f of findings) {
    if (!f.executionFlows || f.executionFlows.length < 2) continue;
    pushPath({
      ruleId: f.originalRuleId,
      title: f.title,
      cwe: f.cwe || null,
      severity: f.severity,
      filePath: f.filePath,
      lineNumber: f.lineNumber,
      snippet: f.snippet,
      steps: f.executionFlows,
    });
  }

  return paths.sort(
    (a, b) =>
      a.sinkFile.localeCompare(b.sinkFile) ||
      a.sinkLine - b.sinkLine ||
      a.ruleId.localeCompare(b.ruleId)
  );
}

function buildAttackSurfaceSection(
  filesMap: Record<string, string>,
  astResults: AstParseResult[],
  taintFindings: AstIssueCandidate[],
  findings: NormalizedFinding[]
): ForensicAttackSurfaceSection {
  const entrypoints: ForensicAttackEntrypoint[] = [];
  const sortedPaths = Object.keys(filesMap).sort((a, b) => a.localeCompare(b));
  for (const fp of sortedPaths) {
    entrypoints.push(...detectEntrypointsInFile(fp, filesMap[fp] ?? ''));
  }
  const criticalSinks = collectCriticalSinks(astResults, filesMap);
  const confirmedPaths = linkConfirmedTaintPaths(entrypoints, taintFindings, findings);

  return {
    entrypoints,
    criticalSinks,
    confirmedPaths,
    summary: {
      entrypointsCount: entrypoints.length,
      criticalSinksCount: criticalSinks.length,
      confirmedPathsCount: confirmedPaths.length,
    },
  };
}

// ============================================================================
// SECTION 2: ARCHITECTURE GRAPH, TARJAN CYCLES & GOD FILES
// ============================================================================

const RESOLVABLE_EXTS = [
  '',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.java',
  '.go',
  '.cs',
  '.php',
  '.rb',
  '.rs',
  '.c',
  '.cpp',
  '.h',
  '.hpp',
];

function resolveInternalImportTarget(
  fromFile: string,
  importSpecifier: string,
  normalizedFileIndex: Map<string, string>
): string | null {
  const spec = importSpecifier.trim();
  if (!spec) return null;

  const fromNorm = normalizePosixPath(fromFile);
  const fromDir = path.posix.dirname(fromNorm);

  const candidates: string[] = [];
  if (spec.startsWith('.')) {
    const joined = normalizePosixPath(path.posix.join(fromDir, spec));
    for (const ext of RESOLVABLE_EXTS) {
      candidates.push(`${joined}${ext}`);
    }
    candidates.push(`${joined}/index.ts`, `${joined}/index.tsx`, `${joined}/index.js`, `${joined}/__init__.py`);
  } else {
    // Support Python dotted local module imports (e.g., `pkg.mod` -> `pkg/mod.py`) or src-relative imports
    const slashSpec = normalizePosixPath(spec.replace(/\./g, '/'));
    const rawSlash = normalizePosixPath(spec);
    for (const base of [rawSlash, slashSpec]) {
      for (const ext of RESOLVABLE_EXTS) {
        candidates.push(`${base}${ext}`);
      }
      candidates.push(`${base}/index.ts`, `${base}/index.js`, `${base}/__init__.py`);
    }
  }

  for (const cand of candidates) {
    const resolved = normalizedFileIndex.get(cand);
    if (resolved) return resolved;
  }
  return null;
}

function detectStronglyConnectedCyclesTarjan(
  nodes: string[],
  adjacency: Map<string, string[]>
): ForensicCircularDependency[] {
  let indexCounter = 0;
  const indices = new Map<string, number>();
  const lowlink = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const rawCycles: string[][] = [];

  const strongConnect = (v: string): void => {
    indices.set(v, indexCounter);
    lowlink.set(v, indexCounter);
    indexCounter += 1;
    stack.push(v);
    onStack.add(v);

    const neighbors = adjacency.get(v) || [];
    for (const w of neighbors) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!));
      }
    }

    if (lowlink.get(v) === indices.get(v)) {
      const scc: string[] = [];
      let popped: string | undefined;
      while ((popped = stack.pop()) !== undefined) {
        onStack.delete(popped);
        scc.push(popped);
        if (popped === v) break;
      }

      const isSelfLoop = scc.length === 1 && (adjacency.get(v) || []).includes(v);
      if (scc.length > 1 || isSelfLoop) {
        rawCycles.push(scc.sort((a, b) => a.localeCompare(b)));
      }
    }
  };

  for (const n of nodes) {
    if (!indices.has(n)) {
      strongConnect(n);
    }
  }

  return rawCycles
    .sort((a, b) => a.join('|').localeCompare(b.join('|')))
    .map((members) => {
      const closedChain = [...members, members[0]];
      return {
        cycleId: `cyc-${sha256Hex(closedChain.join('->')).slice(0, 10)}`,
        nodes: closedChain,
        length: members.length,
      };
    });
}

function evaluateGodFileHotspot(node: {
  loc: number;
  cognitiveComplexity: number;
  fanIn: number;
  fanOut: number;
}): { isGodFile: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const totalCoupling = node.fanIn + node.fanOut;
  if (node.cognitiveComplexity >= 25) {
    reasons.push(`Alta complexidade cognitiva (${node.cognitiveComplexity} >= 25)`);
  }
  if (totalCoupling >= 8) {
    reasons.push(`Alto acoplamento estrutural (fanIn=${node.fanIn}, fanOut=${node.fanOut})`);
  }
  if (node.loc >= 400 && node.cognitiveComplexity >= 15) {
    reasons.push(`Arquivo monolítico (${node.loc} LOC com complexidade cognitiva ${node.cognitiveComplexity})`);
  }
  return { isGodFile: reasons.length > 0, reasons };
}

function buildArchitectureSection(astResults: AstParseResult[]): ForensicArchitectureSection {
  const normalizedFileIndex = new Map<string, string>();
  for (const ast of astResults) {
    normalizedFileIndex.set(normalizePosixPath(ast.filePath), ast.filePath);
  }

  const edges: ForensicDependencyEdge[] = [];
  const edgeDedup = new Set<string>();
  const adjacency = new Map<string, Set<string>>();
  const fanInMap = new Map<string, number>();
  const fanOutMap = new Map<string, number>();

  for (const ast of astResults) {
    adjacency.set(ast.filePath, new Set());
    fanInMap.set(ast.filePath, 0);
    fanOutMap.set(ast.filePath, 0);
  }

  for (const ast of astResults) {
    for (const imp of ast.imports || []) {
      const target = resolveInternalImportTarget(ast.filePath, imp.sourcePath, normalizedFileIndex);
      if (!target) continue;
      const edgeKey = `${ast.filePath}->${target}`;
      if (edgeDedup.has(edgeKey)) continue;
      edgeDedup.add(edgeKey);
      adjacency.get(ast.filePath)!.add(target);
      fanOutMap.set(ast.filePath, (fanOutMap.get(ast.filePath) || 0) + 1);
      fanInMap.set(target, (fanInMap.get(target) || 0) + 1);
      edges.push({
        from: ast.filePath,
        to: target,
        importedSymbols: (imp.importedSymbols || []).map((s) => s.name).sort((a, b) => a.localeCompare(b)),
        lineNumber: imp.lineNumber,
      });
    }
  }

  edges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));

  const sortedNodePaths = astResults.map((a) => a.filePath).sort((a, b) => a.localeCompare(b));
  const sortedAdj = new Map<string, string[]>();
  for (const fp of sortedNodePaths) {
    sortedAdj.set(fp, Array.from(adjacency.get(fp) || []).sort((a, b) => a.localeCompare(b)));
  }

  const circularDependencies = detectStronglyConnectedCyclesTarjan(sortedNodePaths, sortedAdj);

  const nodes: ForensicModuleNode[] = astResults
    .map((ast) => {
      const fanIn = fanInMap.get(ast.filePath) || 0;
      const fanOut = fanOutMap.get(ast.filePath) || 0;
      const totalCoupling = fanIn + fanOut;
      const instability = totalCoupling > 0 ? roundTo(fanOut / totalCoupling, 4) : 0;
      const hotspot = evaluateGodFileHotspot({
        loc: ast.loc,
        cognitiveComplexity: ast.cognitiveComplexity,
        fanIn,
        fanOut,
      });
      return {
        filePath: ast.filePath,
        language: ast.language,
        loc: ast.loc,
        cyclomaticComplexity: ast.cyclomaticComplexity,
        cognitiveComplexity: ast.cognitiveComplexity,
        fanIn,
        fanOut,
        instability,
        isGodFile: hotspot.isGodFile,
        hotspotReasons: hotspot.reasons,
      };
    })
    .sort((a, b) => a.filePath.localeCompare(b.filePath));

  const godFiles = nodes
    .filter((n) => n.isGodFile)
    .sort(
      (a, b) =>
        b.cognitiveComplexity - a.cognitiveComplexity ||
        b.fanIn + b.fanOut - (a.fanIn + a.fanOut) ||
        a.filePath.localeCompare(b.filePath)
    );

  const avgInstability =
    nodes.length > 0
      ? roundTo(nodes.reduce((sum, n) => sum + n.instability, 0) / nodes.length, 4)
      : 0;

  return {
    nodes,
    edges,
    circularDependencies,
    godFiles,
    summary: {
      totalModules: nodes.length,
      totalEdges: edges.length,
      circularDependenciesCount: circularDependencies.length,
      godFilesCount: godFiles.length,
      avgInstability,
    },
  };
}

// ============================================================================
// SECTION 3: CALIBRATED CLONE DETECTOR (RABIN-KARP) & SQALE DEBT METRICS
// ============================================================================

interface SourceToken {
  text: string;
  line: number;
}

function stripCommentsAndCountLines(
  content: string,
  language: string
): { cleanedLines: string[]; codeLines: number; commentLines: number } {
  const rawLines = content.split(/\r?\n/);
  const isHashCommentLang =
    language === 'Python' || language === 'Ruby' || language === 'Shell' || language === 'PowerShell';
  let inBlockComment = false;
  let codeLines = 0;
  let commentLines = 0;
  const cleanedLines: string[] = [];

  for (const rawLine of rawLines) {
    let line = rawLine;
    let hadComment = false;

    if (inBlockComment) {
      hadComment = true;
      const closeIdx = line.indexOf('*/');
      if (closeIdx >= 0) {
        line = line.slice(closeIdx + 2);
        inBlockComment = false;
      } else {
        cleanedLines.push('');
        commentLines += 1;
        continue;
      }
    }

    // Remove inline /* ... */ blocks
    while (line.includes('/*')) {
      const startIdx = line.indexOf('/*');
      const endIdx = line.indexOf('*/', startIdx + 2);
      hadComment = true;
      if (endIdx >= 0) {
        line = `${line.slice(0, startIdx)} ${line.slice(endIdx + 2)}`;
      } else {
        line = line.slice(0, startIdx);
        inBlockComment = true;
        break;
      }
    }

    if (isHashCommentLang) {
      const hashIdx = line.indexOf('#');
      if (hashIdx >= 0) {
        hadComment = true;
        line = line.slice(0, hashIdx);
      }
    } else {
      const slashIdx = line.indexOf('//');
      if (slashIdx >= 0 && !line.slice(0, slashIdx).endsWith(':')) {
        hadComment = true;
        line = line.slice(0, slashIdx);
      }
    }

    const trimmed = line.trim();
    cleanedLines.push(trimmed);
    if (trimmed.length > 0) {
      codeLines += 1;
    } else if (hadComment) {
      commentLines += 1;
    }
  }

  return { cleanedLines, codeLines, commentLines };
}

function tokenizeCleanedLines(cleanedLines: string[]): SourceToken[] {
  const tokens: SourceToken[] = [];
  const tokenRegex = /[A-Za-z_$][A-Za-z0-9_$]*|\d+(?:\.\d+)?|===|!==|==|!=|<=|>=|=>|&&|\|\||[^\s]/g;

  for (let i = 0; i < cleanedLines.length; i += 1) {
    const lineText = cleanedLines[i];
    if (!lineText) continue;
    const matches = lineText.match(tokenRegex);
    if (!matches) continue;
    for (const tok of matches) {
      tokens.push({ text: tok, line: i + 1 });
    }
  }
  return tokens;
}

function hashTokenString(token: string): bigint {
  let h = 2166136261n;
  for (let i = 0; i < token.length; i += 1) {
    h ^= BigInt(token.charCodeAt(i));
    h = (h * 16777619n) % RABIN_MOD;
  }
  return h === 0n ? 1n : h;
}

function computeRollingWindowHashes(values: string[], windowSize: number): string[] {
  if (values.length < windowSize) return [];
  const hashed = values.map(hashTokenString);
  let highPow = 1n;
  for (let i = 0; i < windowSize - 1; i += 1) {
    highPow = (highPow * RABIN_BASE) % RABIN_MOD;
  }

  let currentHash = 0n;
  for (let i = 0; i < windowSize; i += 1) {
    currentHash = (currentHash * RABIN_BASE + hashed[i]) % RABIN_MOD;
  }

  const out: string[] = [currentHash.toString(16)];
  for (let i = windowSize; i < hashed.length; i += 1) {
    const outgoing = (hashed[i - windowSize] * highPow) % RABIN_MOD;
    currentHash = (currentHash - outgoing + RABIN_MOD) % RABIN_MOD;
    currentHash = (currentHash * RABIN_BASE + hashed[i]) % RABIN_MOD;
    out.push(currentHash.toString(16));
  }
  return out;
}

interface TokenizedFileEntry {
  filePath: string;
  language: string;
  tokens: SourceToken[];
  cleanedLines: string[];
}

function tokensWindowExactlyEqual(
  a: SourceToken[],
  startA: number,
  b: SourceToken[],
  startB: number,
  length: number
): boolean {
  for (let k = 0; k < length; k += 1) {
    if (a[startA + k].text !== b[startB + k].text) return false;
  }
  return true;
}

function extendCloneMatchLength(
  a: SourceToken[],
  startA: number,
  b: SourceToken[],
  startB: number,
  initialLen: number
): number {
  let len = initialLen;
  while (
    startA + len < a.length &&
    startB + len < b.length &&
    a[startA + len].text === b[startB + len].text
  ) {
    if (a === b && startA + len >= startB) break;
    len += 1;
  }
  return len;
}

function detectGeneralLanguageClones(
  files: TokenizedFileEntry[]
): ForensicDuplicatedBlock[] {
  interface Occurrence {
    fileIdx: number;
    tokenIdx: number;
  }
  const buckets = new Map<string, Occurrence[]>();

  for (let fIdx = 0; fIdx < files.length; fIdx += 1) {
    const file = files[fIdx];
    if (file.tokens.length < GENERAL_CLONE_MIN_TOKENS) continue;
    const rawTokens = file.tokens.map((t) => t.text);
    const hashes = computeRollingWindowHashes(rawTokens, GENERAL_CLONE_MIN_TOKENS);
    for (let tIdx = 0; tIdx < hashes.length; tIdx += 1) {
      const h = hashes[tIdx];
      const list = buckets.get(h);
      if (list) {
        if (list.length < 32) list.push({ fileIdx: fIdx, tokenIdx: tIdx });
      } else {
        buckets.set(h, [{ fileIdx: fIdx, tokenIdx: tIdx }]);
      }
    }
  }

  const blocks: ForensicDuplicatedBlock[] = [];
  const coveredPairs = new Set<string>();

  for (const occs of buckets.values()) {
    if (occs.length < 2) continue;
    for (let i = 0; i < occs.length; i += 1) {
      for (let j = i + 1; j < occs.length; j += 1) {
        const occA = occs[i];
        const occB = occs[j];
        const fileA = files[occA.fileIdx];
        const fileB = files[occB.fileIdx];
        if (occA.fileIdx === occB.fileIdx && occB.tokenIdx < occA.tokenIdx + GENERAL_CLONE_MIN_TOKENS) {
          continue;
        }
        // Only start maximal match at boundary where previous token differs
        if (
          occA.tokenIdx > 0 &&
          occB.tokenIdx > 0 &&
          fileA.tokens[occA.tokenIdx - 1].text === fileB.tokens[occB.tokenIdx - 1].text
        ) {
          continue;
        }
        if (
          !tokensWindowExactlyEqual(
            fileA.tokens,
            occA.tokenIdx,
            fileB.tokens,
            occB.tokenIdx,
            GENERAL_CLONE_MIN_TOKENS
          )
        ) {
          continue;
        }

        const matchedTokens = extendCloneMatchLength(
          fileA.tokens,
          occA.tokenIdx,
          fileB.tokens,
          occB.tokenIdx,
          GENERAL_CLONE_MIN_TOKENS
        );
        const startLineA = fileA.tokens[occA.tokenIdx].line;
        const endLineA = fileA.tokens[occA.tokenIdx + matchedTokens - 1].line;
        const startLineB = fileB.tokens[occB.tokenIdx].line;
        const endLineB = fileB.tokens[occB.tokenIdx + matchedTokens - 1].line;
        const lineSpanA = endLineA - startLineA + 1;
        const lineSpanB = endLineB - startLineB + 1;
        if (lineSpanA < GENERAL_CLONE_MIN_LINES || lineSpanB < GENERAL_CLONE_MIN_LINES) {
          continue;
        }

        const pairKey = `${fileA.filePath}:${startLineA}-${endLineA}|${fileB.filePath}:${startLineB}-${endLineB}`;
        if (coveredPairs.has(pairKey)) continue;
        coveredPairs.add(pairKey);

        const fingerprintSha256 = sha256Hex(
          fileA.tokens
            .slice(occA.tokenIdx, occA.tokenIdx + matchedTokens)
            .map((t) => t.text)
            .join(' ')
        );
        const preview = fileA.cleanedLines
          .slice(startLineA - 1, Math.min(endLineA, startLineA + 2))
          .filter(Boolean)
          .join(' | ')
          .slice(0, 180);

        blocks.push({
          blockId: `dup-${sha256Hex(pairKey).slice(0, 10)}`,
          language: fileA.language,
          calibrationMode: 'TOKENS_100_LINES_10',
          fileA: fileA.filePath,
          startLineA,
          endLineA,
          fileB: fileB.filePath,
          startLineB,
          endLineB,
          tokenCount: matchedTokens,
          lineCount: Math.min(lineSpanA, lineSpanB),
          fingerprintSha256,
          preview,
        });
      }
    }
  }

  return blocks;
}

interface JavaStatementEntry {
  normalized: string;
  startLine: number;
  endLine: number;
  tokenCount: number;
}

function extractJavaStatements(cleanedLines: string[]): JavaStatementEntry[] {
  const statements: JavaStatementEntry[] = [];
  let buf = '';
  let startLine = 0;

  for (let i = 0; i < cleanedLines.length; i += 1) {
    const line = cleanedLines[i];
    if (!line || /^package\s+|^import\s+/.test(line)) continue;
    if (!buf) startLine = i + 1;
    buf = buf ? `${buf} ${line}` : line;
    if (line.endsWith(';') || line.endsWith('{') || line.endsWith('}')) {
      const normalized = buf.replace(/\s+/g, ' ').trim();
      if (normalized.length > 1 && normalized !== '{' && normalized !== '}') {
        const tokenCount = (normalized.match(/[A-Za-z_$][A-Za-z0-9_$]*|\d+|[^\s]/g) || []).length;
        statements.push({ normalized, startLine, endLine: i + 1, tokenCount });
      }
      buf = '';
    }
  }
  return statements;
}

function matchJavaStatementClonePair(
  javaFiles: Array<{ file: TokenizedFileEntry; stmts: JavaStatementEntry[] }>,
  a: { fileIdx: number; stmtIdx: number },
  b: { fileIdx: number; stmtIdx: number },
  seenPairs: Set<string>
): ForensicDuplicatedBlock | null {
  if (a.fileIdx === b.fileIdx && b.stmtIdx < a.stmtIdx + JAVA_CLONE_MIN_STATEMENTS) {
    return null;
  }
  const stmtsA = javaFiles[a.fileIdx].stmts;
  const stmtsB = javaFiles[b.fileIdx].stmts;
  if (
    a.stmtIdx > 0 &&
    b.stmtIdx > 0 &&
    stmtsA[a.stmtIdx - 1].normalized === stmtsB[b.stmtIdx - 1].normalized
  ) {
    return null;
  }

  let matchLen = 0;
  while (
    a.stmtIdx + matchLen < stmtsA.length &&
    b.stmtIdx + matchLen < stmtsB.length &&
    stmtsA[a.stmtIdx + matchLen].normalized === stmtsB[b.stmtIdx + matchLen].normalized
  ) {
    if (a.fileIdx === b.fileIdx && a.stmtIdx + matchLen >= b.stmtIdx) break;
    matchLen += 1;
  }
  if (matchLen < JAVA_CLONE_MIN_STATEMENTS) return null;

  const fileA = javaFiles[a.fileIdx].file.filePath;
  const fileB = javaFiles[b.fileIdx].file.filePath;
  const startLineA = stmtsA[a.stmtIdx].startLine;
  const endLineA = stmtsA[a.stmtIdx + matchLen - 1].endLine;
  const startLineB = stmtsB[b.stmtIdx].startLine;
  const endLineB = stmtsB[b.stmtIdx + matchLen - 1].endLine;
  const pairKey = `${fileA}:${startLineA}-${endLineA}|${fileB}:${startLineB}-${endLineB}`;
  if (seenPairs.has(pairKey)) return null;
  seenPairs.add(pairKey);

  const sliceA = stmtsA.slice(a.stmtIdx, a.stmtIdx + matchLen);
  const tokenCount = sliceA.reduce((acc, s) => acc + s.tokenCount, 0);
  return {
    blockId: `dup-${sha256Hex(pairKey).slice(0, 10)}`,
    language: 'Java',
    calibrationMode: 'JAVA_STATEMENTS_10',
    fileA,
    startLineA,
    endLineA,
    fileB,
    startLineB,
    endLineB,
    tokenCount,
    lineCount: Math.min(endLineA - startLineA + 1, endLineB - startLineB + 1),
    fingerprintSha256: sha256Hex(sliceA.map((s) => s.normalized).join('\n')),
    preview: sliceA
      .slice(0, 3)
      .map((s) => s.normalized)
      .join(' ')
      .slice(0, 180),
  };
}

function detectJavaStatementClones(files: TokenizedFileEntry[]): ForensicDuplicatedBlock[] {
  const javaFiles = files.map((f) => ({
    file: f,
    stmts: extractJavaStatements(f.cleanedLines),
  }));

  const buckets = new Map<string, Array<{ fileIdx: number; stmtIdx: number }>>();
  for (let fIdx = 0; fIdx < javaFiles.length; fIdx += 1) {
    const stmts = javaFiles[fIdx].stmts;
    if (stmts.length < JAVA_CLONE_MIN_STATEMENTS) continue;
    const hashes = computeRollingWindowHashes(
      stmts.map((s) => s.normalized),
      JAVA_CLONE_MIN_STATEMENTS
    );
    for (let sIdx = 0; sIdx < hashes.length; sIdx += 1) {
      const list = buckets.get(hashes[sIdx]) || [];
      if (list.length < 32) list.push({ fileIdx: fIdx, stmtIdx: sIdx });
      buckets.set(hashes[sIdx], list);
    }
  }

  const blocks: ForensicDuplicatedBlock[] = [];
  const seenPairs = new Set<string>();
  for (const occs of buckets.values()) {
    if (occs.length < 2) continue;
    for (let i = 0; i < occs.length; i += 1) {
      for (let j = i + 1; j < occs.length; j += 1) {
        const matched = matchJavaStatementClonePair(javaFiles, occs[i], occs[j], seenPairs);
        if (matched) blocks.push(matched);
      }
    }
  }
  return blocks;
}

export function computeSqaleRating(debtRatioPercent: number): SqaleRatingLetter {
  if (debtRatioPercent <= 5) return 'A';
  if (debtRatioPercent < 10) return 'B';
  if (debtRatioPercent < 20) return 'C';
  if (debtRatioPercent < 50) return 'D';
  return 'E';
}

function pickNum(val: number | null | undefined): number | null {
  return typeof val === 'number' ? val : null;
}

function resolveCoverageCounters(coverage: ForensicCoverageInput): {
  ct: number | null;
  cf: number | null;
  lc: number | null;
  b: number | null;
  el: number | null;
} {
  let ct = pickNum(coverage.ct);
  let cf = pickNum(coverage.cf);
  let lc = pickNum(coverage.lc);
  let b = pickNum(coverage.b);
  let el = pickNum(coverage.el);

  const summary = coverage.summary;
  if (summary && typeof summary.linesFound === 'number' && summary.linesFound > 0) {
    lc = lc ?? (summary.linesHit ?? 0);
    el = el ?? summary.linesFound;
    const hasBranches = typeof summary.branchesFound === 'number' && summary.branchesFound > 0;
    b = b ?? (hasBranches ? summary.branchesFound! : 0);
    ct = ct ?? (hasBranches ? (summary.branchesHit ?? 0) : 0);
    cf = cf ?? 0;
  }

  return { ct, cf, lc, b, el };
}

function computeCombinedCoverage(
  coverage?: ForensicCoverageInput | null
): ForensicCombinedCoverageMetrics {
  const base: ForensicCombinedCoverageMetrics = {
    status: 'NOT_MEASURED',
    combinedCoveragePercent: null,
    formula: '(CT + CF + LC) / (2 * B + EL)',
    ct: null,
    cf: null,
    lc: null,
    b: null,
    el: null,
  };
  if (!coverage) return base;

  const { ct, cf, lc, b, el } = resolveCoverageCounters(coverage);
  if (ct === null || cf === null || lc === null || b === null || el === null) {
    return base;
  }
  const denom = 2 * b + el;
  if (denom <= 0) return base;

  const pct = roundTo(((ct + cf + lc) / denom) * 100, 2);
  return {
    status: 'MEASURED',
    combinedCoveragePercent: Math.max(0, Math.min(100, pct)),
    formula: '(CT + CF + LC) / (2 * B + EL)',
    ct,
    cf,
    lc,
    b,
    el,
  };
}

function buildDuplicationAndDebtSection(
  filesMap: Record<string, string>,
  astResults: AstParseResult[],
  findings: NormalizedFinding[],
  coverage?: ForensicCoverageInput | null
): ForensicDuplicationAndDebtSection {
  const astByPath = new Map<string, AstParseResult>(astResults.map((a) => [a.filePath, a]));
  const generalFiles: TokenizedFileEntry[] = [];
  const javaFiles: TokenizedFileEntry[] = [];
  let totalLoc = 0;
  let totalCommentLines = 0;

  const sortedPaths = Object.keys(filesMap).sort((a, b) => a.localeCompare(b));
  for (const fp of sortedPaths) {
    const ast = astByPath.get(fp);
    const lang = ast?.language || 'Other';
    const { cleanedLines, codeLines, commentLines } = stripCommentsAndCountLines(
      filesMap[fp] ?? '',
      lang
    );
    totalLoc += codeLines;
    totalCommentLines += commentLines;

    if (lang === 'Other' || lang === 'HTML' || lang === 'CSS') continue;
    const entry: TokenizedFileEntry = {
      filePath: fp,
      language: lang,
      tokens: tokenizeCleanedLines(cleanedLines),
      cleanedLines,
    };
    if (lang === 'Java') {
      javaFiles.push(entry);
    } else {
      generalFiles.push(entry);
    }
  }

  const duplicatedBlocks = [
    ...detectGeneralLanguageClones(generalFiles),
    ...detectJavaStatementClones(javaFiles),
  ].sort(
    (a, b) =>
      a.fileA.localeCompare(b.fileA) ||
      a.startLineA - b.startLineA ||
      a.fileB.localeCompare(b.fileB) ||
      a.startLineB - b.startLineB
  );

  // Count unique duplicated lines across all matched intervals
  const duplicatedLineKeys = new Set<string>();
  for (const block of duplicatedBlocks) {
    for (let ln = block.startLineA; ln <= block.endLineA; ln += 1) {
      duplicatedLineKeys.add(`${block.fileA}:${ln}`);
    }
    for (let ln = block.startLineB; ln <= block.endLineB; ln += 1) {
      duplicatedLineKeys.add(`${block.fileB}:${ln}`);
    }
  }

  const duplicatedLines = duplicatedLineKeys.size;
  const duplicatedLinesDensity =
    totalLoc > 0 ? roundTo(Math.min(100, (duplicatedLines / totalLoc) * 100), 2) : 0;

  // SQALE Debt: sum effortMinutes of open (non-exempt, non-hotspot) issues
  const sqaleDebtMinutes = findings.reduce((sum, f) => {
    const state = f.lifecycleState || f.validationStatus || 'VALIDATED';
    if (EXEMPT_FINDING_STATES.has(state)) return sum;
    if (f.issueKind === 'SECURITY_HOTSPOT') return sum;
    const effort =
      typeof f.remediationEffortMinutes === 'number' && Number.isFinite(f.remediationEffortMinutes)
        ? Math.max(0, f.remediationEffortMinutes)
        : 0;
    return sum + effort;
  }, 0);

  const sqaleDebtRatio =
    totalLoc > 0 ? roundTo((sqaleDebtMinutes / (totalLoc * SQALE_MINUTES_PER_LOC)) * 100, 2) : 0;
  const sqaleRating = computeSqaleRating(sqaleDebtRatio);

  const commentLinesDensity =
    totalLoc + totalCommentLines > 0
      ? roundTo((totalCommentLines / (totalLoc + totalCommentLines)) * 100, 2)
      : 0;

  return {
    duplicatedBlocks,
    duplicatedLines,
    duplicatedBlocksCount: duplicatedBlocks.length,
    duplicatedLinesDensity,
    totalLoc,
    commentLines: totalCommentLines,
    commentLinesDensity,
    sqaleDebtMinutes,
    sqaleDebtRatio,
    sqaleRating,
    combinedCoverage: computeCombinedCoverage(coverage),
  };
}

// ============================================================================
// SECTION 4: SCA CVE REACHABILITY & OFFLINE CISA KEV ENRICHMENT
// ============================================================================

function normalizeExternalPackageName(specifier: string): string {
  const cleaned = specifier.trim().replace(/^node:/, '');
  if (!cleaned || cleaned.startsWith('.')) return '';
  if (cleaned.startsWith('@')) {
    const parts = cleaned.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}`.toLowerCase() : cleaned.toLowerCase();
  }
  const slashParts = cleaned.split('/');
  if (slashParts.length > 1) {
    return slashParts[0].toLowerCase();
  }
  // Python dotted imports (e.g. requests.adapters -> requests)
  return cleaned.split('.')[0].toLowerCase();
}

interface PackageImportEvidence {
  importedInFiles: Set<string>;
  symbolsByFile: Map<string, Set<string>>;
}

function buildAstExternalImportIndex(astResults: AstParseResult[]): {
  byPackage: Map<string, PackageImportEvidence>;
  callSitesByFile: Map<string, AstCallSite[]>;
} {
  const byPackage = new Map<string, PackageImportEvidence>();
  const callSitesByFile = new Map<string, AstCallSite[]>();

  for (const ast of astResults) {
    callSitesByFile.set(ast.filePath, ast.callSites || []);
    for (const imp of ast.imports || []) {
      const pkgName = normalizeExternalPackageName(imp.sourcePath);
      if (!pkgName) continue;

      let entry = byPackage.get(pkgName);
      if (!entry) {
        entry = { importedInFiles: new Set(), symbolsByFile: new Map() };
        byPackage.set(pkgName, entry);
      }
      entry.importedInFiles.add(ast.filePath);
      const symSet = entry.symbolsByFile.get(ast.filePath) || new Set<string>();
      for (const sym of imp.importedSymbols || []) {
        if (sym.name) symSet.add(sym.name);
      }
      // Also include bare package leaf name (e.g., `lodash` or `axios`)
      const leaf = pkgName.includes('/') ? pkgName.split('/')[1] : pkgName;
      if (leaf) symSet.add(leaf);
      entry.symbolsByFile.set(ast.filePath, symSet);
    }
  }

  return { byPackage, callSitesByFile };
}

function loadOfflineKevCatalog(
  explicitPath?: string
): { loaded: boolean; catalogPath: string | null; entries: Map<string, { dateAdded?: string }> } {
  const defaultPath = path.resolve(process.cwd(), 'assets', 'threat-intel', 'cisa-kev-subset.json');
  const candidatePath = explicitPath ? path.resolve(explicitPath) : defaultPath;
  if (!fs.existsSync(candidatePath)) {
    return { loaded: false, catalogPath: null, entries: new Map() };
  }

  try {
    const st = fs.lstatSync(candidatePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > 10 * 1024 * 1024) {
      return { loaded: false, catalogPath: null, entries: new Map() };
    }
    const parsed = JSON.parse(fs.readFileSync(candidatePath, 'utf8')) as
      | { vulnerabilities?: Array<{ cveID?: string; cveId?: string; dateAdded?: string }> }
      | Array<{ cveID?: string; cveId?: string; dateAdded?: string }>;
    const list = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed?.vulnerabilities)
        ? parsed.vulnerabilities
        : [];
    const entries = new Map<string, { dateAdded?: string }>();
    for (const item of list) {
      const id = String(item?.cveID || item?.cveId || '')
        .trim()
        .toUpperCase();
      if (id) entries.set(id, { dateAdded: item.dateAdded });
    }
    return { loaded: true, catalogPath: candidatePath, entries };
  } catch {
    return { loaded: false, catalogPath: null, entries: new Map() };
  }
}

function collectNormalizedScaInputs(
  scaCorrelations?: ScaVulnerabilityCorrelation[],
  scaFindings?: ForensicScaInputItem[]
): ForensicScaInputItem[] {
  const items: ForensicScaInputItem[] = [];
  const seen = new Set<string>();

  for (const c of scaCorrelations || []) {
    const cveOrAdvisory = c.cveId || c.ghsaId || c.id;
    const key = `${cveOrAdvisory.toUpperCase()}|${c.packageName.toLowerCase()}|${c.installedVersion}`;
    if (seen.has(key)) continue;
    seen.add(key);
    items.push({
      cveId: cveOrAdvisory,
      packageName: c.packageName,
      installedVersion: c.installedVersion,
      ecosystem: c.ecosystem,
      severity: c.severity,
      cvssScore: c.cvssScore ?? null,
      epssScore: c.epssScore ?? null,
      fixedVersion: c.fixedVersion ?? undefined,
      sourceTool: c.dbSource || 'ScaCorrelator',
      cisaKev: typeof c.cisaKev === 'boolean' ? c.cisaKev : null,
    });
  }

  for (const s of scaFindings || []) {
    const key = `${s.cveId.toUpperCase()}|${s.packageName.toLowerCase()}|${s.installedVersion || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    items.push(s);
  }

  return items;
}

function matchPackageCallSites(
  evidence: PackageImportEvidence,
  callSitesByFile: Map<string, AstCallSite[]>
): ForensicScaCallSiteEvidence[] {
  const matched: ForensicScaCallSiteEvidence[] = [];
  const seen = new Set<string>();

  for (const [filePath, symbols] of evidence.symbolsByFile.entries()) {
    const sites = callSitesByFile.get(filePath) || [];
    for (const cs of sites) {
      const parts = cs.callee.split('.');
      const root = (parts[0] || '').trim();
      const base = (cs.calleeBase || '').trim();
      const leaf = (parts[parts.length - 1] || '').trim();
      if (!symbols.has(root) && !symbols.has(base) && !symbols.has(cs.callee) && !symbols.has(leaf)) {
        continue;
      }
      const key = `${filePath}:${cs.lineNumber}:${cs.callee}`;
      if (seen.has(key)) continue;
      seen.add(key);
      matched.push({
        filePath,
        lineNumber: cs.lineNumber,
        callee: cs.callee,
        enclosingFunction: cs.enclosingFunction || '<module>',
      });
    }
  }

  return matched.sort(
    (a, b) =>
      a.filePath.localeCompare(b.filePath) ||
      a.lineNumber - b.lineNumber ||
      a.callee.localeCompare(b.callee)
  );
}

function buildScaReachabilitySection(
  astResults: AstParseResult[],
  scaCorrelations?: ScaVulnerabilityCorrelation[],
  scaFindings?: ForensicScaInputItem[],
  kevCatalogPath?: string
): ForensicScaReachabilitySection {
  const { byPackage, callSitesByFile } = buildAstExternalImportIndex(astResults);
  const kevCatalog = loadOfflineKevCatalog(kevCatalogPath);
  const normalizedSca = collectNormalizedScaInputs(scaCorrelations, scaFindings);

  const items: ForensicScaReachabilityItem[] = normalizedSca
    .map((sca) => {
      const pkgKey = sca.packageName.trim().toLowerCase();
      const evidence = byPackage.get(pkgKey);
      const importedInFiles = evidence
        ? Array.from(evidence.importedInFiles).sort((a, b) => a.localeCompare(b))
        : [];
      const callSites = evidence ? matchPackageCallSites(evidence, callSitesByFile) : [];

      let reachability: ScaReachabilityClassification = 'TRANSITIVE_UNREACHED';
      if (importedInFiles.length > 0 && callSites.length > 0) {
        reachability = 'DIRECT_REACHABLE';
      } else if (importedInFiles.length > 0) {
        reachability = 'IMPORTED';
      }

      const cveUpper = sca.cveId.trim().toUpperCase();
      let cisaKev: boolean | null = null;
      let kevStatus: ForensicScaReachabilityItem['kevStatus'] = 'KEV_DB_NOT_LOADED';
      let kevDateAdded: string | undefined;

      if (kevCatalog.loaded) {
        const hit = kevCatalog.entries.get(cveUpper);
        cisaKev = Boolean(hit);
        kevStatus = hit ? 'KNOWN_EXPLOITED' : 'NOT_IN_KEV';
        kevDateAdded = hit?.dateAdded;
      } else if (sca.cisaKev === true) {
        cisaKev = true;
        kevStatus = 'KNOWN_EXPLOITED';
      }

      return {
        cveId: cveUpper,
        packageName: sca.packageName,
        installedVersion: sca.installedVersion || 'unknown',
        ecosystem: sca.ecosystem || 'unknown',
        severity: sca.severity || 'HIGH',
        cvssScore: sca.cvssScore ?? null,
        epssScore: sca.epssScore ?? null,
        reachability,
        importedInFiles,
        callSites,
        cisaKev,
        kevStatus,
        ...(kevDateAdded ? { kevDateAdded } : {}),
        ...(sca.fixedVersion ? { fixedVersion: sca.fixedVersion } : {}),
        sourceTool: sca.sourceTool || 'SCA',
      };
    })
    .sort(
      (a, b) =>
        a.cveId.localeCompare(b.cveId) || a.packageName.localeCompare(b.packageName)
    );

  return {
    kevCatalogStatus: kevCatalog.loaded ? 'LOADED' : 'KEV_DB_NOT_LOADED',
    kevCatalogPath: kevCatalog.catalogPath,
    items,
    summary: {
      totalCves: items.length,
      directReachableCount: items.filter((i) => i.reachability === 'DIRECT_REACHABLE').length,
      importedCount: items.filter((i) => i.reachability === 'IMPORTED').length,
      transitiveUnreachedCount: items.filter((i) => i.reachability === 'TRANSITIVE_UNREACHED').length,
      kevConfirmedCount: items.filter((i) => i.kevStatus === 'KNOWN_EXPLOITED').length,
    },
  };
}

// ============================================================================
// SECTION 5: CUSTODY DIGEST & PUBLIC ORCHESTRATOR
// ============================================================================

function buildCustodyDigest(
  filesMap: Record<string, string>,
  canonicalBody: {
    schemaVersion: string;
    runId: string;
    softwareId: string;
    softwareName: string;
    attackSurface: ForensicAttackSurfaceSection;
    architectureGraph: ForensicArchitectureSection;
    duplicationAndDebt: ForensicDuplicationAndDebtSection;
    scaReachability: ForensicScaReachabilitySection;
  }
): ForensicCustodyDigestSection {
  const sortedPaths = Object.keys(filesMap).sort((a, b) => a.localeCompare(b));
  const fileDigests: ForensicFileDigestEntry[] = sortedPaths.map((filePath) => {
    const content = filesMap[filePath] ?? '';
    return {
      filePath,
      sha256: sha256Hex(content),
      bytes: Buffer.byteLength(content, 'utf8'),
    };
  });

  const forensicReportSha256 = sha256Hex(
    JSON.stringify({
      ...canonicalBody,
      fileDigests,
    })
  );

  return {
    algorithm: 'SHA-256',
    filesCount: fileDigests.length,
    fileDigests,
    forensicReportSha256,
  };
}

export class ForensicDissector {
  public static analyze(input: ForensicDissectorInput): ForensicDissectionReport {
    const runId = input.runId || 'run-forensic';
    const softwareId = input.softwareId || 'sw-forensic';
    const softwareName = input.softwareName || softwareId;
    const filesMap = input.filesMap || {};
    const astResults = ensureAstResults(filesMap, input.astResults);
    const taintFindings = input.taintFindings || [];
    const findings = input.findings || [];

    const attackSurface = buildAttackSurfaceSection(filesMap, astResults, taintFindings, findings);
    const architectureGraph = buildArchitectureSection(astResults);
    const duplicationAndDebt = buildDuplicationAndDebtSection(
      filesMap,
      astResults,
      findings,
      input.coverage
    );
    const scaReachability = buildScaReachabilitySection(
      astResults,
      input.scaCorrelations,
      input.scaFindings,
      input.kevCatalogPath
    );
    const supplyChainDestinations: ForensicSupplyChainDestinationsSection =
      SupplyChainTakeoverAnalyzer.analyzeOffline(filesMap, softwareId).destinationsSection;

    const custodyDigest = buildCustodyDigest(filesMap, {
      schemaVersion: '5.0.0-m5',
      runId,
      softwareId,
      softwareName,
      attackSurface,
      architectureGraph,
      duplicationAndDebt,
      scaReachability,
    });

    return {
      schemaVersion: '5.0.0-m5',
      runId,
      softwareId,
      softwareName,
      attackSurface,
      architectureGraph,
      duplicationAndDebt,
      scaReachability,
      custodyDigest,
      supplyChainDestinations,
    };
  }

  public static summarize(report: ForensicDissectionReport): ForensicDissectionSummary {
    return {
      runId: report.runId,
      softwareId: report.softwareId,
      softwareName: report.softwareName,
      forensicReportSha256: report.custodyDigest.forensicReportSha256,
      entrypointsCount: report.attackSurface.summary.entrypointsCount,
      criticalSinksCount: report.attackSurface.summary.criticalSinksCount,
      confirmedPathsCount: report.attackSurface.summary.confirmedPathsCount,
      circularDependenciesCount: report.architectureGraph.summary.circularDependenciesCount,
      godFilesCount: report.architectureGraph.summary.godFilesCount,
      duplicatedBlocksCount: report.duplicationAndDebt.duplicatedBlocksCount,
      duplicatedLinesDensity: report.duplicationAndDebt.duplicatedLinesDensity,
      sqaleDebtMinutes: report.duplicationAndDebt.sqaleDebtMinutes,
      sqaleDebtRatio: report.duplicationAndDebt.sqaleDebtRatio,
      sqaleRating: report.duplicationAndDebt.sqaleRating,
      commentLinesDensity: report.duplicationAndDebt.commentLinesDensity,
      scaTotalCves: report.scaReachability.summary.totalCves,
      scaDirectReachableCount: report.scaReachability.summary.directReachableCount,
      scaImportedCount: report.scaReachability.summary.importedCount,
      scaTransitiveUnreachedCount: report.scaReachability.summary.transitiveUnreachedCount,
      filesCount: report.custodyDigest.filesCount,
      supplyChainDestinationsCount: report.supplyChainDestinations?.summary.totalDestinations ?? 0,
      supplyChainTakeoverRisksCount:
        report.supplyChainDestinations?.summary.unregisteredFreeForTakeoverCount ?? 0,
    };
  }
}
