import {
  buildPackMetadata,
  createRuleSpec,
  isNonExecutableMetadataLine,
  isTestFilePath,
  matchesLanguages,
  scanAstFunctions,
  scanLines,
  type ExecutableRuleSpec,
  type RuleEvaluationContext,
  type RulePackBundle,
} from './rulepackEngine';
import type { CleanCodeAttribute, SupportedAstLanguage } from '../types';
import type { SeverityLevel } from '../../types/benchmark';

const PACK_ID = 'winhood-pack-reliability-bugs';
const JS_TS: SupportedAstLanguage[] = ['TypeScript', 'JavaScript'];

const VALID_TYPEOF_LITERALS = new Set([
  'undefined',
  'object',
  'boolean',
  'number',
  'bigint',
  'string',
  'symbol',
  'function',
]);

function isSimpleSwitchCaseLabel(line: string): boolean {
  if (!(line.startsWith('case ') || line.startsWith('case\t')) || !line.endsWith(':')) return false;
  const inner = line.slice(4, -1).trim();
  return inner.length > 0 && !inner.includes(':');
}

function isLooseEqualityLine(line: string): boolean {
  if (/\bnew\s+RegExp\s*\(/.test(line)) return false;
  const firstSlash = line.indexOf('/');
  const lastSlash = line.lastIndexOf('/');
  if (firstSlash >= 0 && lastSlash > firstSlash) {
    const regexBody = line.slice(firstSlash + 1, lastSlash);
    if (regexBody.includes('==') || regexBody.includes('!=')) return false;
  }
  const hasContext = /\b(?:if|while|return|const|let|var)\b/.test(line) || /[=(]/.test(line);
  if (!hasContext) return false;
  return /(?<![=!<>'"`])(?:==|!=)(?![='"`,])\s+(?!null\b|undefined\b)/.test(line);
}

function hasInvalidTypeofComparison(line: string): boolean {
  const typeofMatch = /\btypeof\s+/.exec(line);
  if (!typeofMatch) return false;
  const afterTypeof = line.slice(typeofMatch.index + typeofMatch[0].length);
  const cmpMatch = /(?:===|!==|==|!=)\s*['"]([A-Za-z]+)['"]/.exec(afterTypeof);
  if (!cmpMatch || !cmpMatch[1]) return false;
  return !VALID_TYPEOF_LITERALS.has(cmpMatch[1]);
}

function hasParseIntWithoutRadix(line: string): boolean {
  const re = /\bparseInt\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(line)) !== null) {
    const start = match.index + match[0].length;
    const end = line.indexOf(')', start);
    if (end <= start) continue;
    const args = line.slice(start, end).trim();
    if (args.length > 0 && !args.includes(',')) return true;
  }
  return false;
}

function hasAwaitCompoundAssignment(line: string): boolean {
  const op = /(?:\+=|-=|\*=)\s*await\b/.exec(line);
  if (!op) return false;
  const lhs = line.slice(0, op.index).trimEnd();
  return /\.[A-Za-z_]\w*$/.test(lhs) && /[A-Za-z_]\w*\.[A-Za-z_]/.test(lhs);
}

interface BugRuleInput {
  id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  cwe: string;
  cleanCodeAttribute?: CleanCodeAttribute;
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

function bugRule(cfg: BugRuleInput): ExecutableRuleSpec {
  const mappedSeverity =
    cfg.severity === 'BLOCKER' ? 'BLOCKER' : cfg.severity === 'CRITICAL' || cfg.severity === 'HIGH' ? 'HIGH' : cfg.severity === 'MEDIUM' ? 'MEDIUM' : 'LOW';
  return createRuleSpec({
    ruleId: `wh-rel:${cfg.id}`,
    packId: PACK_ID,
    title: cfg.title,
    description: cfg.description,
    category: 'CODE_QUALITY',
    severity: cfg.severity,
    cwe: cfg.cwe,
    owaspTop10: 'A04:2025',
    issueKind: 'ISSUE',
    cleanCodeAttribute: cfg.cleanCodeAttribute || 'LOGICAL',
    impacts: [{ softwareQuality: 'RELIABILITY', severity: mappedSeverity }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['reliability', 'bug', ...cfg.tags],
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

function findWindowMatch(
  ctx: RuleEvaluationContext,
  anchorRegex: RegExp,
  windowLines: number,
  check: (windowText: string, anchorLine: string) => boolean
) {
  for (let i = 0; i < ctx.lines.length; i++) {
    const line = ctx.lines[i] || '';
    const trimmed = line.trim();
    if (!trimmed || isNonExecutableMetadataLine(trimmed)) continue;
    if (!anchorRegex.test(line)) continue;
    const windowText = ctx.lines.slice(i, Math.min(ctx.lines.length, i + windowLines)).join('\n');
    if (check(windowText, line)) {
      return [{ lineNumber: i + 1, endLineNumber: i + 1, snippet: trimmed }];
    }
  }
  return [];
}

export const RELIABILITY_BUGS_SPECS: ExecutableRuleSpec[] = [
  // --- Async & Promises (8 rules) ---
  bugRule({
    id: 'BUG-001',
    title: 'Async function declared without any await expression',
    description: 'Marking a function async without awaiting asynchronous operations adds unnecessary Promise overhead and often signals a missing await bug.',
    severity: 'MEDIUM',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'COMPLETE',
    tags: ['async', 'promises'],
    languages: JS_TS,
    requiresAst: true,
    effortMinutes: 10,
    remediation: 'Await the asynchronous call inside the function or remove the unnecessary async keyword.',
    evidenceRequirement: 'File path, line number, and async function body lacking await.',
    sampleFilePath: 'src/asyncHelper.ts',
    positiveExamples: ['export async function computeTotal(a: number, b: number) {\n  return a + b;\n}'],
    negativeExamples: ['export async function loadTotal(id: string) {\n  return await fetchTotal(id);\n}'],
    evaluate: (ctx) =>
      scanAstFunctions(ctx, (fn) => {
        const body = ctx.lines.slice(Math.max(0, fn.startLine - 1), fn.endLine).join('\n');
        return /\basync\s+(?:function\b|\()/.test(body) && !/\bawait\b/.test(body) && !/\bPromise\./.test(body);
      }),
  }),
  bugRule({
    id: 'BUG-002',
    title: 'Promise chain (.then) without .catch() rejection handler',
    description: 'Chaining .then() without .catch() or await risks unhandled Promise rejections crashing Node.js processes.',
    severity: 'HIGH',
    cwe: 'CWE-252',
    cleanCodeAttribute: 'COMPLETE',
    tags: ['async', 'promises', 'error-handling'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Attach .catch() to Promise chains or convert to async/await wrapped in try/catch.',
    evidenceRequirement: 'File path, line number, and .then() chain lacking .catch().',
    sampleFilePath: 'src/workerTask.ts',
    positiveExamples: ['sendMetrics(payload).then((res) => updateGauge(res));'],
    negativeExamples: ['sendMetrics(payload).then((res) => updateGauge(res)).catch((err) => logger.error(err));'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => /\.then\s*\(.+\)\s*;/.test(t) && !/\.catch\s*\(|\breturn\b|\bawait\b/.test(t)
      ),
  }),
  bugRule({
    id: 'BUG-003',
    title: 'Sequential await I/O call inside loop causing blocking latency',
    description: 'Awaiting fetch/query/readFile sequentially inside a for/while loop serializes independent I/O calls.',
    severity: 'MEDIUM',
    cwe: 'CWE-400',
    cleanCodeAttribute: 'EFFICIENT',
    tags: ['async', 'performance', 'loop'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Batch independent async I/O operations with Promise.all() or bounded concurrency pools.',
    evidenceRequirement: 'File path, line number, and await I/O inside loop body.',
    sampleFilePath: 'src/batchLoader.ts',
    positiveExamples: ['for (const id of userIds) {\n  const profile = await fetch(`/api/users/${id}`);\n  results.push(profile);\n}'],
    negativeExamples: ['const results = await Promise.all(userIds.map((id) => fetch(`/api/users/${id}`)));'],
    evaluate: (ctx) =>
      findWindowMatch(
        ctx,
        /^\s*(?:for|while)\s*\(/,
        5,
        (w) =>
          /\bawait\s+(?:fetch|axios\.\w+|db\.query|fs\.promises\.readFile)\s*\(/.test(w) &&
          !/\b(?:break|return)\b/.test(w)
      ),
  }),
  bugRule({
    id: 'BUG-004',
    title: 'Async executor function passed to new Promise(async ...)',
    description: 'Using an async function as the Promise constructor executor causes thrown errors to be silently lost instead of rejecting the Promise.',
    severity: 'HIGH',
    cwe: 'CWE-755',
    tags: ['async', 'promises'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Avoid wrapping async functions in new Promise(); return the async function result directly.',
    evidenceRequirement: 'File path, line number, and new Promise(async ...) expression.',
    sampleFilePath: 'src/promiseWrap.ts',
    positiveExamples: ['const p = new Promise(async (resolve) => { resolve(await loadConfig()); });'],
    negativeExamples: ['const p = loadConfig();'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bnew\s+Promise\s*\(\s*async\b/.test(t)),
  }),
  bugRule({
    id: 'BUG-005',
    title: 'Return value of pure array transformation (.map/.filter) discarded',
    description: 'Calling .map() or .filter() as a standalone statement discards the newly created array, indicating a bug or misplaced .forEach().',
    severity: 'MEDIUM',
    cwe: 'CWE-252',
    tags: ['arrays', 'return-value'],
    languages: JS_TS,
    effortMinutes: 10,
    remediation: 'Assign/return the resulting array or use .forEach() for intentional side effects.',
    evidenceRequirement: 'File path, line number, and standalone .map()/.filter() statement.',
    sampleFilePath: 'src/transform.ts',
    positiveExamples: ['items.map((item) => item.price * 2);'],
    negativeExamples: ['const doubled = items.map((item) => item.price * 2);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => /^[A-Za-z_][\w.]*\.(?:map|filter)\s*\(.+\)\s*;/.test(t) && !/^(?:return|const|let|var|await)\b/.test(t)
      ),
  }),
  bugRule({
    id: 'BUG-006',
    title: 'Unawaited async callback inside Array.prototype.forEach()',
    description: 'Array.prototype.forEach ignores returned Promises, causing subsequent statements to execute before async work completes.',
    severity: 'HIGH',
    cwe: 'CWE-362',
    tags: ['async', 'promises', 'foreach'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Replace .forEach(async ...) with Promise.all(arr.map(async ...)) or a for...of loop.',
    evidenceRequirement: 'File path, line number, and .forEach(async ...) invocation.',
    sampleFilePath: 'src/syncUsers.ts',
    positiveExamples: ['users.forEach(async (u) => { await saveUser(u); });'],
    negativeExamples: ['await Promise.all(users.map(async (u) => saveUser(u)));'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\.forEach\s*\(\s*async\b/.test(t)),
  }),
  bugRule({
    id: 'BUG-007',
    title: 'Redundant Promise.resolve(await ...) wrapping already awaited value',
    description: 'Wrapping an awaited expression in Promise.resolve() inside an async function introduces redundant microtask ticks.',
    severity: 'LOW',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'EFFICIENT',
    tags: ['async', 'promises'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Return the awaited value or Promise directly.',
    evidenceRequirement: 'File path, line number, and Promise.resolve(await ...) expression.',
    sampleFilePath: 'src/resolver.ts',
    positiveExamples: ['return Promise.resolve(await fetchRecord(id));'],
    negativeExamples: ['return fetchRecord(id);'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bPromise\.resolve\s*\(\s*await\b/.test(t)),
  }),
  bugRule({
    id: 'BUG-008',
    title: 'Outbound server fetch() missing AbortSignal timeout option',
    description: 'Calling fetch() on a remote URL without an explicit timeout/AbortSignal can hang worker threads indefinitely.',
    severity: 'MEDIUM',
    cwe: 'CWE-400',
    cleanCodeAttribute: 'COMPLETE',
    tags: ['network', 'timeout', 'resilience'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Pass { signal: AbortSignal.timeout(10_000) } to every outbound fetch() call.',
    evidenceRequirement: 'File path, line number, and fetch() to https:// without signal option.',
    sampleFilePath: 'src/externalSync.ts',
    positiveExamples: ['const res = await fetch("https://api.partner.example/status");'],
    negativeExamples: ['const res = await fetch("https://api.partner.example/status", { signal: AbortSignal.timeout(5000) });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => /\bfetch\s*\(\s*['"]https:\/\/[^'"]+['"]\s*\)/.test(t) && !/signal\s*:|AbortSignal/i.test(t)
      ),
  }),

  // --- Resource & Memory Management (8 rules) ---
  bugRule({
    id: 'BUG-009',
    title: 'Node.js file descriptor opened with fs.openSync without fs.closeSync',
    description: 'Opening low-level file descriptors with fs.openSync without a corresponding fs.closeSync leaks OS file handles.',
    severity: 'HIGH',
    cwe: 'CWE-775',
    tags: ['resource-leak', 'filesystem'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Always close file descriptors inside a try { ... } finally { fs.closeSync(fd); } block.',
    evidenceRequirement: 'File path, line number, and fs.openSync call without fs.closeSync.',
    sampleFilePath: 'src/fdReader.ts',
    positiveExamples: ['const fd = fs.openSync(targetPath, "r");\nconst buf = Buffer.alloc(64);\nfs.readSync(fd, buf, 0, 64, 0);'],
    negativeExamples: ['const fd = fs.openSync(targetPath, "r");\ntry { fs.readSync(fd, buf, 0, 64, 0); } finally { fs.closeSync(fd); }'],
    evaluate: (ctx) => {
      if (/\bcloseSync\s*\(/.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /\bfs\.openSync\s*\(/.test(t));
    },
  }),
  bugRule({
    id: 'BUG-010',
    title: 'Database connection acquired via pool.connect() without release()',
    description: 'Checking out a client from a database pool without calling client.release() in a finally block exhausts connection pools.',
    severity: 'CRITICAL',
    cwe: 'CWE-404',
    tags: ['resource-leak', 'database'],
    languages: JS_TS,
    effortMinutes: 20,
    remediation: 'Wrap pooled client usage in try { ... } finally { client.release(); }.',
    evidenceRequirement: 'File path, line number, and pool.connect() lacking release().',
    sampleFilePath: 'src/txService.ts',
    positiveExamples: ['const client = await pool.connect();\nawait client.query("SELECT 1");'],
    negativeExamples: ['const client = await pool.connect();\ntry { await client.query("SELECT 1"); } finally { client.release(); }'],
    evaluate: (ctx) => {
      if (/\.release\s*\(\)/.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /\bpool\.connect\s*\(\)/.test(t));
    },
  }),
  bugRule({
    id: 'BUG-011',
    title: 'React useEffect registers setInterval without clearInterval cleanup',
    description: 'Starting setInterval inside useEffect without returning a cleanup calling clearInterval leaks timers across mounts.',
    severity: 'HIGH',
    cwe: 'CWE-401',
    tags: ['memory-leak', 'react', 'timer'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Return () => clearInterval(timerId) from the useEffect hook.',
    evidenceRequirement: 'Component file, line number, and useEffect with setInterval lacking clearInterval.',
    sampleFilePath: 'src/ClockWidget.tsx',
    positiveExamples: ['useEffect(() => {\n  setInterval(() => setTick((t) => t + 1), 1000);\n}, []);'],
    negativeExamples: ['useEffect(() => {\n  const id = setInterval(() => setTick((t) => t + 1), 1000);\n  return () => clearInterval(id);\n}, []);'],
    evaluate: (ctx) =>
      findWindowMatch(ctx, /\buseEffect\s*\(/, 8, (w) => /\bsetInterval\s*\(/.test(w) && !/\bclearInterval\s*\(/.test(w)),
  }),
  bugRule({
    id: 'BUG-012',
    title: 'React useEffect attaches addEventListener without removeEventListener cleanup',
    description: 'Registering DOM event listeners inside useEffect without removing them on unmount leaks memory and duplicates handlers.',
    severity: 'HIGH',
    cwe: 'CWE-401',
    tags: ['memory-leak', 'react', 'events'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Return a cleanup function invoking removeEventListener with the exact listener reference.',
    evidenceRequirement: 'Component file, line number, and useEffect with addEventListener missing removeEventListener.',
    sampleFilePath: 'src/ResizeTracker.tsx',
    positiveExamples: ['useEffect(() => {\n  window.addEventListener("resize", onResize);\n}, []);'],
    negativeExamples: ['useEffect(() => {\n  window.addEventListener("resize", onResize);\n  return () => window.removeEventListener("resize", onResize);\n}, []);'],
    evaluate: (ctx) =>
      findWindowMatch(
        ctx,
        /\buseEffect\s*\(/,
        8,
        (w) => /\.addEventListener\s*\(/.test(w) && !/\.removeEventListener\s*\(/.test(w)
      ),
  }),
  bugRule({
    id: 'BUG-013',
    title: 'Python open() called outside a with context manager',
    description: 'Opening files without a Python with-statement risks leaving descriptors open when exceptions occur.',
    severity: 'MEDIUM',
    cwe: 'CWE-775',
    tags: ['resource-leak', 'python'],
    languages: ['Python'],
    effortMinutes: 10,
    remediation: 'Use `with open(path, mode, encoding="utf-8") as fh:` to guarantee deterministic closure.',
    evidenceRequirement: 'Python file, line number, and bare open() assignment without with.',
    sampleFilePath: 'app/io_util.py',
    positiveExamples: ['fh = open("report.txt", "r", encoding="utf-8")\ndata = fh.read()'],
    negativeExamples: ['with open("report.txt", "r", encoding="utf-8") as fh:\n    data = fh.read()'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /^[A-Za-z_]\w*\s*=\s*open\s*\(/.test(t) && !/^with\s+open\s*\(/.test(t)),
  }),
  bugRule({
    id: 'BUG-014',
    title: 'Java Closeable stream/connection opened without try-with-resources',
    description: 'Instantiating FileInputStream or BufferedReader outside try-with-resources risks resource descriptor leaks.',
    severity: 'HIGH',
    cwe: 'CWE-775',
    tags: ['resource-leak', 'java'],
    languages: ['Java'],
    effortMinutes: 15,
    remediation: 'Declare AutoCloseable streams inside try (var in = new FileInputStream(...)) { ... }.',
    evidenceRequirement: 'Java file, line number, and FileInputStream/BufferedReader outside try(...).',
    sampleFilePath: 'src/FileLoader.java',
    positiveExamples: ['FileInputStream fis = new FileInputStream(path);'],
    negativeExamples: ['try (FileInputStream fis = new FileInputStream(path)) { fis.read(); }'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\bnew\s+(?:FileInputStream|FileOutputStream|BufferedReader)\s*\(/.test(t) &&
          !/^try\s*\(/.test(t)
      ),
  }),
  bugRule({
    id: 'BUG-015',
    title: 'Go http.Get or os.Open resource handle without defer Close()',
    description: 'Omitting defer resp.Body.Close() or defer f.Close() in Go leaks TCP connections and file descriptors.',
    severity: 'HIGH',
    cwe: 'CWE-775',
    tags: ['resource-leak', 'go'],
    languages: ['Go'],
    effortMinutes: 15,
    remediation: 'Add defer resp.Body.Close() or defer f.Close() immediately after checking err != nil.',
    evidenceRequirement: 'Go file, line number, and http.Get/os.Open without defer Close().',
    sampleFilePath: 'pkg/client/fetch.go',
    positiveExamples: ['resp, err := http.Get(endpoint)\nif err != nil { return err }\nbody, _ := io.ReadAll(resp.Body)'],
    negativeExamples: ['resp, err := http.Get(endpoint)\nif err != nil { return err }\ndefer resp.Body.Close()'],
    evaluate: (ctx) => {
      if (/\bdefer\s+[A-Za-z0-9_.]+\.Close\s*\(\)/.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /\b(?:http\.Get|os\.Open)\s*\(/.test(t));
    },
  }),
  bugRule({
    id: 'BUG-016',
    title: 'Unbounded in-memory cache accumulation without eviction cap',
    description: 'Pushing unbounded entries into a module-level Map/Set cache without checking size limits causes progressive OOM crashes.',
    severity: 'MEDIUM',
    cwe: 'CWE-400',
    cleanCodeAttribute: 'EFFICIENT',
    tags: ['memory-leak', 'cache'],
    languages: JS_TS,
    effortMinutes: 20,
    remediation: 'Enforce a maximum cache size (e.g. LRU eviction or cache.size > MAX_ENTRIES guard) before inserting.',
    evidenceRequirement: 'File path, line number, and unbounded global cache.set() insertion.',
    sampleFilePath: 'src/cacheStore.ts',
    positiveExamples: ['const globalCache = new Map<string, string>();\nexport function cacheEntry(k: string, v: string) { globalCache.set(k, v); }'],
    negativeExamples: ['const globalCache = new Map<string, string>();\nexport function cacheEntry(k: string, v: string) { if (globalCache.size > 1000) globalCache.clear(); globalCache.set(k, v); }'],
    evaluate: (ctx) => {
      if (!/\bglobalCache\s*=\s*new\s+Map\b/.test(ctx.content)) return [];
      if (/\.size\s*[><=]|MAX_|evict|lru/i.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /\bglobalCache\.set\s*\(/.test(t));
    },
  }),

  // --- Logic & Control Flow (14 rules) ---
  bugRule({
    id: 'BUG-017',
    title: 'Empty catch block silently swallows runtime exceptions',
    description: 'An empty catch block hides unexpected failures, complicating incident triage and corrupting state.',
    severity: 'HIGH',
    cwe: 'CWE-390',
    tags: ['error-handling', 'empty-catch'],
    languages: ['TypeScript', 'JavaScript', 'Java', 'C#'],
    effortMinutes: 10,
    remediation: 'Log the error with context, rethrow, or explicitly handle the expected recovery path.',
    evidenceRequirement: 'File path, line number, and empty catch {} block.',
    sampleFilePath: 'src/parseSafe.ts',
    positiveExamples: ['try { parseConfig(raw); } catch (err) {}'],
    negativeExamples: ['try { parseConfig(raw); } catch (err) { logger.warn("Parse failed", err); }'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bcatch(?:\s*\([^)]*\))?\s*\{\s*\}/.test(t)),
  }),
  bugRule({
    id: 'BUG-018',
    title: 'Identical operand self-comparison always evaluates true or false',
    description: 'Comparing an identifier against itself (x === x, a !== a) is almost always a typo indicating a broken condition.',
    severity: 'HIGH',
    cwe: 'CWE-570',
    tags: ['logic', 'tautology'],
    languages: ['TypeScript', 'JavaScript', 'Java', 'C#', 'Go', 'Python'],
    effortMinutes: 10,
    remediation: 'Compare against the intended second variable or use Number.isNaN(x) if testing for NaN.',
    evidenceRequirement: 'File path, line number, and identical-operand comparison.',
    sampleFilePath: 'src/compare.ts',
    positiveExamples: ['if (userId === userId) { grantAccess(); }'],
    negativeExamples: ['if (userId === expectedUserId) { grantAccess(); }'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /(?<![.\w])([A-Za-z_]\w*)\s*(?:===|!==|==|!=)\s*\1(?![.\w])/.test(t)),
  }),
  bugRule({
    id: 'BUG-019',
    title: 'Accidental assignment inside conditional expression (if (a = b))',
    description: 'Using a single assignment operator = inside an if/while condition usually indicates a typo for ===.',
    severity: 'HIGH',
    cwe: 'CWE-481',
    tags: ['logic', 'conditional'],
    languages: ['TypeScript', 'JavaScript', 'C', 'C++', 'Java', 'PHP'],
    effortMinutes: 10,
    remediation: 'Replace = with strict comparison === or perform the assignment before the conditional.',
    evidenceRequirement: 'File path, line number, and assignment inside if(...) condition.',
    sampleFilePath: 'src/guard.ts',
    positiveExamples: ['if (isAuthorized = checkFlag) { proceed(); }'],
    negativeExamples: ['if (isAuthorized === checkFlag) { proceed(); }'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bif\s*\(\s*[A-Za-z_$][\w$]*\s*=\s*[^\s=)][^)]*\)/.test(t)),
  }),
  bugRule({
    id: 'BUG-020',
    title: 'Direct equality comparison against NaN (always false)',
    description: 'In IEEE-754 arithmetic, x === NaN is always false and x !== NaN is always true.',
    severity: 'HIGH',
    cwe: 'CWE-570',
    tags: ['logic', 'nan'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Use Number.isNaN(value) to test for NaN reliably.',
    evidenceRequirement: 'File path, line number, and === NaN or !== NaN expression.',
    sampleFilePath: 'src/mathUtil.ts',
    positiveExamples: ['if (score === NaN) { return 0; }'],
    negativeExamples: ['if (Number.isNaN(score)) { return 0; }'],
    evaluate: (ctx) => scanLines(ctx, (t) => /(?:===|!==|==|!=)\s*NaN\b|\bNaN\s*(?:===|!==|==|!=)/.test(t)),
  }),
  bugRule({
    id: 'BUG-021',
    title: 'Literal division or modulo by zero',
    description: 'Dividing or computing modulo by literal zero produces Infinity, NaN, or runtime ArithmeticException.',
    severity: 'HIGH',
    cwe: 'CWE-369',
    tags: ['arithmetic', 'division-by-zero'],
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'Go', 'C#'],
    effortMinutes: 10,
    remediation: 'Guard denominators against zero before performing division or modulo operations.',
    evidenceRequirement: 'File path, line number, and literal / 0 or % 0 operation.',
    sampleFilePath: 'src/ratio.ts',
    positiveExamples: ['const ratio = totalCount / 0;'],
    negativeExamples: ['const ratio = denominator > 0 ? totalCount / denominator : 0;'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /[A-Za-z0-9_)\]]\s+(?:\/|%)\s+0(?:\.0+)?(?:\s*[;),]|$)/.test(t) &&
          !t.includes('http://') &&
          !t.includes('https://') &&
          !/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/0\b/.test(t)
      ),
  }),
  bugRule({
    id: 'BUG-022',
    title: 'Switch statement missing a default branch',
    description: 'Omitting a default case in switch statements leaves unexpected enum or input values unhandled.',
    severity: 'MEDIUM',
    cwe: 'CWE-478',
    cleanCodeAttribute: 'COMPLETE',
    tags: ['control-flow', 'switch'],
    languages: ['TypeScript', 'JavaScript', 'Java', 'C#', 'Go'],
    effortMinutes: 10,
    remediation: 'Add an explicit default: branch handling unexpected values or exhaustive assertions.',
    evidenceRequirement: 'File path, line number, and switch block without default:.',
    sampleFilePath: 'src/statusMapper.ts',
    positiveExamples: ['switch (status) {\n  case "OK":\n    return 200;\n  case "ERR":\n    return 500;\n}'],
    negativeExamples: ['switch (status) {\n  case "OK":\n    return 200;\n  default:\n    return 500;\n}'],
    evaluate: (ctx) =>
      findWindowMatch(ctx, /^\s*switch\s*\(/, 60, (w) => /\bcase\b/.test(w) && !/\bdefault\s*:/.test(w)),
  }),
  bugRule({
    id: 'BUG-023',
    title: 'Accidental switch case fallthrough without break, return, or throw',
    description: 'Non-empty switch cases lacking break, return, or throw silently fall through into the next case.',
    severity: 'HIGH',
    cwe: 'CWE-484',
    tags: ['control-flow', 'switch', 'fallthrough'],
    languages: ['TypeScript', 'JavaScript', 'Java', 'C', 'C++'],
    effortMinutes: 10,
    remediation: 'Terminate every non-empty case with break, return, or throw.',
    evidenceRequirement: 'File path, line number, and switch case falling into next case.',
    sampleFilePath: 'src/dispatcher.ts',
    positiveExamples: ['switch (role) {\n  case "USER":\n    level = 1;\n  case "ADMIN":\n    level = 9;\n    break;\n  default:\n    level = 0;\n}'],
    negativeExamples: ['switch (role) {\n  case "USER":\n    level = 1;\n    break;\n  case "ADMIN":\n    level = 9;\n    break;\n  default:\n    level = 0;\n}'],
    evaluate: (ctx) => {
      for (let i = 0; i < ctx.lines.length - 2; i++) {
        const cur = (ctx.lines[i] || '').trim();
        const body = (ctx.lines[i + 1] || '').trim();
        const next = (ctx.lines[i + 2] || '').trim();
        if (
          isSimpleSwitchCaseLabel(cur) &&
          body.length > 0 &&
          !/^(?:case\b|default\s*:|break\b|return\b|throw\b)/.test(body) &&
          /^(?:case\b|default\s*:)/.test(next)
        ) {
          return [{ lineNumber: i + 1, endLineNumber: i + 2, snippet: `${cur} ${body}` }];
        }
      }
      return [];
    },
  }),
  bugRule({
    id: 'BUG-024',
    title: 'Loose equality operator (== / !=) used instead of strict (=== / !==)',
    description: 'JavaScript loose equality performs implicit type coercion (e.g. "" == 0, "0" == false), causing subtle logic bugs.',
    severity: 'MEDIUM',
    cwe: 'CWE-697',
    cleanCodeAttribute: 'CLEAR',
    tags: ['equality', 'coercion'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Use strict equality (===) and strict inequality (!==).',
    evidenceRequirement: 'File path, line number, and loose == or != operator.',
    sampleFilePath: 'src/check.ts',
    positiveExamples: ['if (statusCode == "200") { return true; }'],
    negativeExamples: ['if (statusCode === 200) { return true; }'],
    evaluate: (ctx) => scanLines(ctx, isLooseEqualityLine),
  }),
  bugRule({
    id: 'BUG-025',
    title: 'Direct reassignment of function input parameter',
    description: 'Reassigning function parameters obscures original inputs and introduces aliasing bugs.',
    severity: 'LOW',
    cwe: 'CWE-710',
    cleanCodeAttribute: 'CLEAR',
    tags: ['immutability', 'parameters'],
    languages: JS_TS,
    requiresAst: true,
    effortMinutes: 10,
    remediation: 'Assign normalized values to a new local const variable rather than mutating parameters.',
    evidenceRequirement: 'File path, line number, and parameter reassignment inside function body.',
    sampleFilePath: 'src/normalize.ts',
    positiveExamples: ['export function normalizeName(rawName: string) {\n  rawName = rawName.trim();\n  return rawName;\n}'],
    negativeExamples: ['export function normalizeName(rawName: string) {\n  const cleaned = rawName.trim();\n  return cleaned;\n}'],
    evaluate: (ctx) => {
      const hits = [];
      for (const fn of ctx.parseResult.functions) {
        let bodyStarted = (ctx.lines[Math.max(0, fn.startLine - 1)] || '').includes('{');
        for (let lineIdx = fn.startLine; lineIdx < fn.endLine; lineIdx++) {
          const t = (ctx.lines[lineIdx] || '').trim();
          if (!bodyStarted) {
            if (t.includes('{')) bodyStarted = true;
            continue;
          }
          if (!t.endsWith(';')) continue;
          for (const param of fn.params) {
            if (/^[A-Za-z_$][\w$]*$/.test(param) && new RegExp(`^${param}\\s*=(?!=)`).test(t)) {
              hits.push({ lineNumber: lineIdx + 1, endLineNumber: lineIdx + 1, snippet: t });
            }
          }
        }
      }
      return hits;
    },
  }),
  bugRule({
    id: 'BUG-026',
    title: 'Negated left operand in "in" or "instanceof" expression (!key in obj)',
    description: 'Operator precedence binds ! tighter than in/instanceof, evaluating (!key) in obj instead of !(key in obj).',
    severity: 'HIGH',
    cwe: 'CWE-783',
    tags: ['precedence', 'logic'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Wrap the membership check in parentheses: !(key in obj) or !(val instanceof Type).',
    evidenceRequirement: 'File path, line number, and !x in y / !x instanceof Y expression.',
    sampleFilePath: 'src/typeCheck.ts',
    positiveExamples: ['if (!key in configMap) { return null; }'],
    negativeExamples: ['if (!(key in configMap)) { return null; }'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /!\s*[A-Za-z_$][\w$]*\s+(?:in|instanceof)\s+[A-Za-z_$]/.test(t)),
  }),
  bugRule({
    id: 'BUG-027',
    title: 'typeof expression compared against invalid JavaScript type literal',
    description: 'Comparing typeof x against misspelled type names like "null", "array", or "str" always evaluates false.',
    severity: 'HIGH',
    cwe: 'CWE-570',
    tags: ['typeof', 'logic'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Compare typeof strictly against valid values (string, number, boolean, undefined, object, function, symbol, bigint).',
    evidenceRequirement: 'File path, line number, and invalid typeof comparison.',
    sampleFilePath: 'src/typeofGuard.ts',
    positiveExamples: ['if (typeof payload === "str") { return payload; }'],
    negativeExamples: ['if (typeof payload === "string") { return payload; }'],
    evaluate: (ctx) => scanLines(ctx, hasInvalidTypeofComparison),
  }),
  bugRule({
    id: 'BUG-028',
    title: 'Duplicate property key declared in the same object literal',
    description: 'Declaring the same key twice in an object literal silently overwrites the first value.',
    severity: 'MEDIUM',
    cwe: 'CWE-561',
    tags: ['object-literal', 'duplicate-key'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Remove or rename the duplicated object property key.',
    evidenceRequirement: 'File path, line number, and duplicated object literal property.',
    sampleFilePath: 'src/options.ts',
    positiveExamples: ['const cfg = { retries: 3, timeout: 1000, retries: 5 };'],
    negativeExamples: ['const cfg = { retries: 3, timeout: 1000 };'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => {
        const objMatch = t.match(/\{([^{}]+)\}/);
        if (!objMatch) return false;
        const keys = Array.from(objMatch[1]!.matchAll(/(?:^|,)\s*([A-Za-z_]\w*)\s*:/g)).map((m) => m[1]!);
        return new Set(keys).size < keys.length;
      }),
  }),
  bugRule({
    id: 'BUG-029',
    title: 'parseInt() invoked without explicit numeric radix',
    description: 'Calling parseInt(str) without specifying radix 10 can parse leading-zero strings unpredictably across runtimes.',
    severity: 'LOW',
    cwe: 'CWE-704',
    cleanCodeAttribute: 'CLEAR',
    tags: ['parsing', 'radix'],
    languages: JS_TS,
    effortMinutes: 5,
    remediation: 'Pass radix 10 explicitly: parseInt(str, 10) or use Number.parseInt(str, 10).',
    evidenceRequirement: 'File path, line number, and single-argument parseInt() call.',
    sampleFilePath: 'src/numbers.ts',
    positiveExamples: ['const port = parseInt(rawPort);'],
    negativeExamples: ['const port = parseInt(rawPort, 10);'],
    evaluate: (ctx) => scanLines(ctx, hasParseIntWithoutRadix),
  }),
  bugRule({
    id: 'BUG-030',
    title: 'return or throw statement inside finally block masks original exceptions',
    description: 'Using return or throw inside a finally block discards exceptions thrown from the try or catch block.',
    severity: 'HIGH',
    cwe: 'CWE-584',
    tags: ['error-handling', 'finally'],
    languages: ['TypeScript', 'JavaScript', 'Java', 'Python'],
    effortMinutes: 15,
    remediation: 'Restrict finally blocks to cleanup logic and move return/throw statements outside finally.',
    evidenceRequirement: 'File path, line number, and return/throw inside finally block.',
    sampleFilePath: 'src/cleanup.ts',
    positiveExamples: ['try { runJob(); } finally { return true; }'],
    negativeExamples: ['let ok = false; try { ok = runJob(); } finally { releaseLock(); } return ok;'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bfinally\s*\{[^}]*\b(?:return|throw)\b/.test(t)),
  }),

  // --- Concurrency & State (5 rules) ---
  bugRule({
    id: 'BUG-031',
    title: 'Non-atomic read-modify-write across await boundary (lost update race)',
    description: 'Reading a shared counter/balance before await and assigning it afterwards causes lost updates under concurrent requests.',
    severity: 'HIGH',
    cwe: 'CWE-362',
    tags: ['concurrency', 'race-condition', 'async'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Await the value into a local variable first, then apply the state update atomically.',
    evidenceRequirement: 'File path, line number, and += await / x = x + await pattern.',
    sampleFilePath: 'src/ledger.ts',
    positiveExamples: ['state.balance += await fetchDelta(userId);'],
    negativeExamples: ['const delta = await fetchDelta(userId); state.balance += delta;'],
    evaluate: (ctx) => scanLines(ctx, hasAwaitCompoundAssignment),
  }),
  bugRule({
    id: 'BUG-032',
    title: 'Array mutated via splice() while iterating forward over the same array',
    description: 'Calling arr.splice() during a forward index loop shifts indices and silently skips adjacent elements.',
    severity: 'MEDIUM',
    cwe: 'CWE-670',
    tags: ['arrays', 'iteration', 'mutation'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Create a filtered array via .filter() or iterate backward when removing items in-place.',
    evidenceRequirement: 'File path, line number, and forward for-loop calling .splice().',
    sampleFilePath: 'src/prune.ts',
    positiveExamples: ['for (let i = 0; i < items.length; i++) {\n  if (items[i].expired) items.splice(i, 1);\n}'],
    negativeExamples: ['const active = items.filter((item) => !item.expired);'],
    evaluate: (ctx) =>
      findWindowMatch(
        ctx,
        /for\s*\(\s*let\s+(\w+)\s*=\s*0\s*;\s*\1\s*<\s*(\w+)\.length\s*;\s*\1\+\+\s*\)/,
        5,
        (w) => /\.splice\s*\(/.test(w)
      ),
  }),
  bugRule({
    id: 'BUG-033',
    title: 'Blocking synchronous filesystem I/O inside async HTTP route handler',
    description: 'Invoking fs.readFileSync or fs.writeFileSync inside an async Express route handler stalls the Node.js event loop.',
    severity: 'MEDIUM',
    cwe: 'CWE-400',
    cleanCodeAttribute: 'EFFICIENT',
    tags: ['nodejs', 'event-loop', 'blocking-io'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Use non-blocking fs.promises.readFile/writeFile inside async HTTP route handlers.',
    evidenceRequirement: 'File path, line number, and fs.*Sync call inside async Express route.',
    sampleFilePath: 'src/routes/files.ts',
    positiveExamples: ['app.get("/api/doc", async (req, res) => {\n  const txt = fs.readFileSync(safeDocPath, "utf8");\n  res.send(txt);\n});'],
    negativeExamples: ['app.get("/api/doc", async (req, res) => {\n  const txt = await fs.promises.readFile(safeDocPath, "utf8");\n  res.send(txt);\n});'],
    evaluate: (ctx) =>
      findWindowMatch(
        ctx,
        /\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\([^)]*async\b/,
        6,
        (w) => /\bfs\.(?:readFileSync|writeFileSync|readdirSync|statSync)\s*\(/.test(w)
      ),
  }),
  bugRule({
    id: 'BUG-034',
    title: 'Shared module-level mutable request state written inside async handler',
    description: 'Storing per-request user/tenant context in a module-level variable causes cross-request data bleed under concurrency.',
    severity: 'CRITICAL',
    cwe: 'CWE-362',
    tags: ['concurrency', 'shared-state'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Pass request context explicitly or use Node AsyncLocalStorage instead of module-global mutable state.',
    evidenceRequirement: 'File path, line number, and module-level currentUser/currentTenant mutation inside route.',
    sampleFilePath: 'src/contextBug.ts',
    positiveExamples: ['let currentRequestUser = "";\napp.post("/api/run", async (req, res) => { currentRequestUser = req.user.id; res.end(); });'],
    negativeExamples: ['app.post("/api/run", async (req, res) => { const requestUser = req.user.id; res.json({ requestUser }); });'],
    evaluate: (ctx) => {
      if (!/\blet\s+currentRequest(?:User|Tenant|Context)\b/.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /\bcurrentRequest(?:User|Tenant|Context)\s*=\s*req\./.test(t));
    },
  }),
  bugRule({
    id: 'BUG-035',
    title: 'Time-of-Check to Time-of-Use (TOCTOU) race via fs.existsSync before file operation',
    description: 'Checking fs.existsSync() before fs.readFile/fs.unlink introduces a race condition if the file changes between calls.',
    severity: 'MEDIUM',
    cwe: 'CWE-367',
    tags: ['concurrency', 'toctou', 'filesystem'],
    languages: JS_TS,
    effortMinutes: 15,
    remediation: 'Perform the file operation directly and handle ENOENT / EEXIST error codes atomically.',
    evidenceRequirement: 'File path, line number, and fs.existsSync followed by fs.unlink/readFile.',
    sampleFilePath: 'src/fileOps.ts',
    positiveExamples: ['if (fs.existsSync(lockFile)) {\n  fs.unlinkSync(lockFile);\n}'],
    negativeExamples: ['try { fs.unlinkSync(lockFile); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }'],
    evaluate: (ctx) => {
      for (let i = 0; i < ctx.lines.length; i++) {
        const line = ctx.lines[i] || '';
        const trimmed = line.trim();
        if (!trimmed || isNonExecutableMetadataLine(trimmed)) continue;
        if (!/\bif\s*\(\s*fs\.existsSync\s*\(/.test(trimmed)) continue;
        const prevLine = (ctx.lines[Math.max(0, i - 1)] || '').trim();
        if (/\btry\s*\{/.test(prevLine)) continue;
        const windowText = ctx.lines.slice(i, Math.min(ctx.lines.length, i + 4)).join('\n');
        if (/\bfs\.(?:unlinkSync|unlink|readFile|openSync)\s*\(/.test(windowText) && !/\bcatch\b/.test(windowText)) {
          return [{ lineNumber: i + 1, endLineNumber: i + 1, snippet: trimmed }];
        }
      }
      return [];
    },
  }),

  // --- Multi-language Reliability (10 rules: Python/Java/Go/C#/Rust) ---
  bugRule({
    id: 'BUG-036',
    title: 'Python bare except: clause catches BaseException including KeyboardInterrupt',
    description: 'A bare except: in Python intercepts SystemExit and KeyboardInterrupt, masking fatal errors and breaking shutdown signals.',
    severity: 'HIGH',
    cwe: 'CWE-396',
    tags: ['python', 'error-handling'],
    languages: ['Python'],
    effortMinutes: 10,
    remediation: 'Catch specific exception subclasses (e.g. except ValueError as exc:).',
    evidenceRequirement: 'Python file, line number, and bare except: clause.',
    sampleFilePath: 'app/parser.py',
    positiveExamples: ['try:\n    parse(data)\nexcept:\n    return None'],
    negativeExamples: ['try:\n    parse(data)\nexcept ValueError as exc:\n    logger.warning(exc)\n    return None'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^except\s*:/.test(t)),
  }),
  bugRule({
    id: 'BUG-037',
    title: 'Python mutable default argument (list/dict/set) shared across invocations',
    description: 'Default mutable arguments (def fn(items=[])) are evaluated once at function definition time and persist mutations across calls.',
    severity: 'HIGH',
    cwe: 'CWE-662',
    tags: ['python', 'mutable-default'],
    languages: ['Python'],
    effortMinutes: 10,
    remediation: 'Use None as default parameter and initialize a fresh list/dict inside the function body.',
    evidenceRequirement: 'Python file, line number, and def with [] or {} default parameter.',
    sampleFilePath: 'app/collector.py',
    positiveExamples: ['def append_item(item, bucket=[]):\n    bucket.append(item)\n    return bucket'],
    negativeExamples: ['def append_item(item, bucket=None):\n    target = [] if bucket is None else bucket\n    target.append(item)\n    return target'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /^def\s+[A-Za-z_]\w*\s*\([^)]*=\s*(?:\[\s*\]|\{\s*\}|set\s*\(\s*\))/.test(t)),
  }),
  bugRule({
    id: 'BUG-038',
    title: 'Python identity operator (is / is not) used with string or numeric literal',
    description: 'Using `is` to compare strings or numbers relies on CPython interning implementation details instead of value equality.',
    severity: 'MEDIUM',
    cwe: 'CWE-595',
    tags: ['python', 'equality'],
    languages: ['Python'],
    effortMinutes: 5,
    remediation: 'Use == / != for value comparisons; reserve `is` strictly for None/True/False singletons.',
    evidenceRequirement: 'Python file, line number, and `is` comparison with literal.',
    sampleFilePath: 'app/check.py',
    positiveExamples: ['if status is "READY":\n    start()'],
    negativeExamples: ['if status == "READY":\n    start()'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bis(?:\s+not)?\s+(?:['"][^'"]*['"]|-?\d+\b)/.test(t)),
  }),
  bugRule({
    id: 'BUG-039',
    title: 'Go error return value explicitly discarded with blank identifier (_)',
    description: 'Assigning an error return to _ ignores runtime failures in I/O, encoding, or cryptographic operations.',
    severity: 'HIGH',
    cwe: 'CWE-252',
    tags: ['go', 'error-handling'],
    languages: ['Go'],
    effortMinutes: 10,
    remediation: 'Capture and inspect err != nil explicitly instead of discarding with _.',
    evidenceRequirement: 'Go file, line number, and discarded error return (_ = / , _ :=).',
    sampleFilePath: 'pkg/io/writer.go',
    positiveExamples: ['data, _ := json.Marshal(record)'],
    negativeExamples: ['data, err := json.Marshal(record)\nif err != nil { return err }'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /(?:,\s*_\s*:?=|^_\s*=)\s*[A-Za-z0-9_.]+\s*\(/.test(t)),
  }),
  bugRule({
    id: 'BUG-040',
    title: 'Go defer statement placed inside for loop accumulating handles',
    description: 'Deferring Close() inside a Go loop delays resource release until the enclosing function exits, causing descriptor exhaustion.',
    severity: 'HIGH',
    cwe: 'CWE-775',
    tags: ['go', 'defer', 'resource-leak'],
    languages: ['Go'],
    effortMinutes: 15,
    remediation: 'Extract the loop body into a helper function or close resources explicitly at the end of each iteration.',
    evidenceRequirement: 'Go file, line number, and defer statement inside for loop.',
    sampleFilePath: 'pkg/io/batch.go',
    positiveExamples: ['for _, p := range paths {\n  f, _ := os.Open(p)\n  defer f.Close()\n}'],
    negativeExamples: ['for _, p := range paths {\n  processFile(p)\n}'],
    evaluate: (ctx) => findWindowMatch(ctx, /^\s*for\b/, 5, (w) => /\bdefer\s+/.test(w)),
  }),
  bugRule({
    id: 'BUG-041',
    title: 'Rust .unwrap() invoked in production code causing unrecoverable panics',
    description: 'Calling .unwrap() on Result or Option in non-test production code terminates the worker thread/process on invalid input.',
    severity: 'HIGH',
    cwe: 'CWE-755',
    tags: ['rust', 'panic'],
    languages: ['Rust'],
    effortMinutes: 15,
    remediation: 'Propagate errors with the ? operator or handle None/Err explicitly with match / unwrap_or_else.',
    evidenceRequirement: 'Rust production file, line number, and .unwrap() call.',
    sampleFilePath: 'src/handler.rs',
    positiveExamples: ['let port: u16 = raw_port.parse().unwrap();'],
    negativeExamples: ['let port: u16 = raw_port.parse().unwrap_or(8080);'],
    evaluate: (ctx) => {
      if (isTestFilePath(ctx.filePath) || /#\[cfg\(test\)\]/.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /\.unwrap\s*\(\s*\)/.test(t));
    },
  }),
  bugRule({
    id: 'BUG-042',
    title: 'Rust panic!() or .expect() invoked on runtime I/O or parsing in production handler',
    description: 'Triggering panic!() or .expect() on external data turns recoverable request errors into service crashes.',
    severity: 'HIGH',
    cwe: 'CWE-755',
    tags: ['rust', 'panic'],
    languages: ['Rust'],
    effortMinutes: 15,
    remediation: 'Return Result<T, AppError> instead of panicking on external input or I/O failures.',
    evidenceRequirement: 'Rust production file, line number, and panic!()/expect() invocation.',
    sampleFilePath: 'src/api.rs',
    positiveExamples: ['let body = std::fs::read_to_string(path).expect("failed reading payload");'],
    negativeExamples: ['let body = std::fs::read_to_string(path)?;'],
    evaluate: (ctx) => {
      if (isTestFilePath(ctx.filePath) || /#\[cfg\(test\)\]/.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /\bpanic!\s*\(|\.expect\s*\(\s*"[^"]+"/.test(t));
    },
  }),
  bugRule({
    id: 'BUG-043',
    title: 'Java String equality checked with == or != instead of .equals()',
    description: 'Comparing Java String instances using == checks object reference identity rather than character content.',
    severity: 'HIGH',
    cwe: 'CWE-595',
    tags: ['java', 'strings', 'equality'],
    languages: ['Java'],
    effortMinutes: 10,
    remediation: 'Use Objects.equals(a, b) or constant.equals(variable) for String comparisons.',
    evidenceRequirement: 'Java file, line number, and == comparison against String literal.',
    sampleFilePath: 'src/AuthCheck.java',
    positiveExamples: ['if (role == "ADMIN") { allow(); }'],
    negativeExamples: ['if ("ADMIN".equals(role)) { allow(); }'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /(?:==|!=)\s*"[^"]+"|"[^"]+"\s*(?:==|!=)/.test(t)),
  }),
  bugRule({
    id: 'BUG-044',
    title: 'Potential NullPointerException / NullReferenceException on unchecked nullable lookup',
    description: 'Dereferencing Map.get() or FirstOrDefault() directly without a null check throws NullPointerException/NullReferenceException.',
    severity: 'HIGH',
    cwe: 'CWE-476',
    tags: ['java', 'csharp', 'null-safety'],
    languages: ['Java', 'C#'],
    effortMinutes: 15,
    remediation: 'Check for null explicitly or use Optional / null-conditional (?.) operators.',
    evidenceRequirement: 'Java/C# file, line number, and direct dereference on Map.get/FirstOrDefault.',
    sampleFilePath: 'src/AccountLookup.cs',
    positiveExamples: ['var email = users.FirstOrDefault(u => u.Id == id).Email;'],
    negativeExamples: ['var email = users.FirstOrDefault(u => u.Id == id)?.Email ?? string.Empty;'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\.(?:FirstOrDefault|SingleOrDefault|Find|get)\s*\([^)]*\)\.[A-Za-z_]\w*/.test(t)),
  }),
  bugRule({
    id: 'BUG-045',
    title: 'C# async void method outside UI event handler causes uncatchable crashes',
    description: 'Exceptions thrown inside C# async void methods cannot be caught by callers and crash the application process.',
    severity: 'HIGH',
    cwe: 'CWE-755',
    tags: ['csharp', 'async'],
    languages: ['C#'],
    effortMinutes: 15,
    remediation: 'Change return type from async void to async Task so callers can await and handle exceptions.',
    evidenceRequirement: 'C# file, line number, and async void method signature.',
    sampleFilePath: 'Services/JobRunner.cs',
    positiveExamples: ['public async void ProcessOrderAsync(int orderId) { await SaveAsync(orderId); }'],
    negativeExamples: ['public async Task ProcessOrderAsync(int orderId) { await SaveAsync(orderId); }'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\basync\s+void\s+[A-Za-z_]\w*\s*\((?![^)]*EventArgs)/.test(t)),
  }),
];

export const RELIABILITY_BUGS_PACK: RulePackBundle = {
  metadata: buildPackMetadata(PACK_ID, 'WinHood Reliability & Multi-Language Bugs RulePack (45 Rules)', RELIABILITY_BUGS_SPECS),
  specs: RELIABILITY_BUGS_SPECS,
};
