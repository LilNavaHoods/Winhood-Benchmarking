import {
  buildPackMetadata,
  createRuleSpec,
  matchesLanguages,
  scanAstCallSites,
  scanLines,
  type ExecutableRuleSpec,
  type RulePackBundle,
} from './rulepackEngine';
import type { CleanCodeAttribute, RuleStandardsMapping, SoftwareQualityImpact, SupportedAstLanguage } from '../types';
import type { SeverityLevel } from '../../types/benchmark';

const PACK_ID = 'winhood-pack-sast-injection';
const JS_TS: SupportedAstLanguage[] = ['TypeScript', 'JavaScript'];

function hasCSharpRawSqlInterpolation(line: string): boolean {
  const m = /(?:FromSqlRaw|ExecuteSqlRaw|new\s+SqlCommand)\s*\(\s*/i.exec(line);
  if (!m) return false;
  const rest = line.slice(m.index + m[0].length);
  if (rest.startsWith('$"')) {
    const closeQuote = rest.indexOf('"', 2);
    const inner = closeQuote > 2 ? rest.slice(2, closeQuote) : rest.slice(2);
    const openBrace = inner.indexOf('{');
    return openBrace >= 0 && inner.indexOf('}', openBrace + 1) > openBrace + 1;
  }
  if (rest.startsWith('"')) {
    const closeQuote = rest.indexOf('"', 1);
    if (closeQuote < 0) return false;
    const inner = rest.slice(1, closeQuote);
    const after = rest.slice(closeQuote + 1).trimStart();
    return after.startsWith('+') && /\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(inner);
  }
  return false;
}

function hasDynamicPythonOsExec(line: string): boolean {
  const m = /\bos\.(?:system|popen)\s*\(/.exec(line);
  if (!m) return false;
  const start = m.index + m[0].length;
  const end = line.indexOf(')', start);
  const args = (end >= 0 ? line.slice(start, end) : line.slice(start)).trim();
  if (!args) return false;
  if (args.includes('+') || args.includes('.format(') || args.includes('%')) return true;
  if (/(?:^|[\s(,])f['"]/.test(args)) return true;
  return end >= 0 && /[A-Za-z_]\w*$/.test(args);
}

interface InjRuleInput {
  id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  cwe: string;
  owasp2025: string[];
  asvs?: string[];
  cweTop25?: boolean;
  cleanCodeAttribute?: CleanCodeAttribute;
  impacts?: SoftwareQualityImpact[];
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

function injRule(cfg: InjRuleInput): ExecutableRuleSpec {
  const standards: RuleStandardsMapping = {
    owasp2025: cfg.owasp2025,
    asvs: cfg.asvs || ['5.3.4'],
    cweTop25: cfg.cweTop25 ?? true,
    pciDss: ['6.2.4'],
    nistSsdf: ['PW.8'],
  };
  return createRuleSpec({
    ruleId: `wh-sast:${cfg.id}`,
    packId: PACK_ID,
    title: cfg.title,
    description: cfg.description,
    category: 'SAST',
    severity: cfg.severity,
    cwe: cfg.cwe,
    owaspTop10: cfg.owasp2025[0] || 'A05:2025',
    issueKind: 'ISSUE',
    cleanCodeAttribute: cfg.cleanCodeAttribute || 'COMPLETE',
    impacts: cfg.impacts || [
      { softwareQuality: 'SECURITY', severity: cfg.severity === 'CRITICAL' ? 'BLOCKER' : 'HIGH' },
    ],
    standards,
    tags: ['security', 'injection', ...cfg.tags],
    languages: cfg.languages,
    requiresAst: cfg.requiresAst ?? true,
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

function scanCallSitesWithTopLevelFallback(
  ctx: Parameters<typeof scanAstCallSites>[0],
  callPredicate: Parameters<typeof scanAstCallSites>[1],
  linePredicate: Parameters<typeof scanLines>[1]
) {
  const astHits = scanAstCallSites(ctx, callPredicate);
  const coveredLines = new Set(ctx.parseResult.callSites.map((s) => s.lineNumber));
  const isBabel = ctx.parseResult.parserKind === 'BABEL_AST';
  const fallbackHits = scanLines(ctx, (trimmed, lineIdx, raw) => {
    const lineNumber = lineIdx + 1;
    if (coveredLines.has(lineNumber)) return false;
    if (/\\`|\\\$\{/.test(raw)) return false;
    if (isBabel && ctx.parseResult.functions.some((fn) => lineNumber >= fn.startLine && lineNumber <= fn.endLine)) {
      return false;
    }
    return linePredicate(trimmed, lineIdx, raw);
  });
  return [...astHits, ...fallbackHits];
}

export const SAST_INJECTION_SPECS: ExecutableRuleSpec[] = [
  // --- SQL Injection (8 rules) ---
  injRule({
    id: 'INJ-001',
    title: 'SQL Injection via string concatenation in JS/TS query call',
    description: 'Detects SQL statements built with string concatenation (+) passed directly into database query execution methods.',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owasp2025: ['A05:2025'],
    tags: ['sql', 'sqli', 'javascript', 'typescript'],
    languages: JS_TS,
    effortMinutes: 30,
    remediation: 'Use parameterized prepared statements with positional or named placeholders (?, $1).',
    evidenceRequirement: 'File path, line number, and concatenated SQL query expression.',
    sampleFilePath: 'src/repo.ts',
    positiveExamples: ['db.query("SELECT * FROM users WHERE email = \'" + userEmail + "\'");'],
    negativeExamples: ['db.query("SELECT id, email FROM users WHERE email = $1", [userEmail]);'],
    evaluate: (ctx) =>
      scanCallSitesWithTopLevelFallback(
        ctx,
        (s) => {
          const callee = s.calleeBase || s.callee.split('.').pop() || s.callee;
          if (!/^(?:query|execute|all|get|run|prepare)$/i.test(callee)) return false;
          const firstArg = s.argsText[0] || s.snippet;
          return /\b(?:SELECT\s+[\w*,`"]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b/i.test(firstArg) && /\+/.test(firstArg) && !/\bparseInt\s*\(/.test(firstArg);
        },
        (t) =>
          /\.(?:query|execute|all|get|run|prepare)\s*\(/.test(t) &&
          /\b(?:SELECT\s+[\w*,`"]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b/i.test(t) &&
          /\+/.test(t) &&
          !/\bparseInt\s*\(/.test(t)
      ),
  }),
  injRule({
    id: 'INJ-002',
    title: 'SQL Injection via template literal interpolation in JS/TS',
    description: 'Detects template literal expressions (${...}) interpolating variables directly into SQL statements without parameterized bindings.',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owasp2025: ['A05:2025'],
    tags: ['sql', 'sqli', 'template-literal'],
    languages: JS_TS,
    effortMinutes: 30,
    remediation: 'Replace interpolated template literals with bound parameters passed as a separate array.',
    evidenceRequirement: 'File path, line number, and interpolated SQL template literal.',
    sampleFilePath: 'src/ordersRepo.ts',
    positiveExamples: ['db.query(`SELECT id FROM orders WHERE customer_id = ${req.params.id}`);'],
    negativeExamples: ['db.query(`SELECT id FROM orders WHERE customer_id = $1`, [req.params.id]);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /`[^`]*\b(?:SELECT\s+[\w*,`"]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`]*\$\{[^}]+\}[^`]*`/i.test(
            t
          ) && !/\b(?:sql|Prisma\.sql)\s*`/.test(t)
      ),
  }),
  injRule({
    id: 'INJ-003',
    title: 'ORM raw SQL query injection (Sequelize, Prisma, Knex, TypeORM)',
    description: 'Detects unsafe raw ORM query APIs ($queryRawUnsafe, sequelize.query, knex.raw) called with concatenated or interpolated variables.',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owasp2025: ['A05:2025'],
    tags: ['sql', 'orm', 'prisma', 'sequelize', 'knex'],
    languages: JS_TS,
    effortMinutes: 35,
    remediation: 'Use safe tagged template APIs ($queryRaw) or pass replacements/bindings arrays explicitly.',
    evidenceRequirement: 'File path, line number, and raw ORM call with interpolated SQL.',
    sampleFilePath: 'src/ormService.ts',
    positiveExamples: ['await prisma.$queryRawUnsafe(`SELECT * FROM accounts WHERE id = ${accountId}`);'],
    negativeExamples: ['await prisma.$queryRaw`SELECT id FROM accounts WHERE id = ${accountId}`;'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\$(?:query|execute)RawUnsafe\s*\(/i.test(t) ||
          /(?:sequelize\.query|knex\.raw|createQueryBuilder)\s*\([^)]*(?:\+|\$\{)/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-004',
    title: 'Python SQL Injection via f-string, .format(), or % formatting',
    description: 'Detects Python database cursor.execute() calls using f-strings, str.format(), or % interpolation instead of DB-API bind parameters.',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owasp2025: ['A05:2025'],
    tags: ['sql', 'python', 'dbapi'],
    languages: ['Python'],
    effortMinutes: 30,
    remediation: 'Pass parameters as the second tuple argument: cursor.execute("SELECT ... WHERE id = %s", (user_id,)).',
    evidenceRequirement: 'Python file, line number, and formatted SQL execute call.',
    sampleFilePath: 'app/repository.py',
    positiveExamples: ['cursor.execute(f"SELECT id FROM users WHERE name = \'{username}\'")'],
    negativeExamples: ['cursor.execute("SELECT id FROM users WHERE name = %s", (username,))'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\.execute(?:many)?\s*\(\s*(?:f['"]|['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*(?:\.format\s*\(|%|\+))/i.test(
            t
          )
      ),
  }),
  injRule({
    id: 'INJ-005',
    title: 'Java JDBC Statement SQL Injection via string concatenation',
    description: 'Detects Java Statement.executeQuery/executeUpdate invoked with concatenated SQL strings instead of PreparedStatement.',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owasp2025: ['A05:2025'],
    tags: ['sql', 'java', 'jdbc'],
    languages: ['Java'],
    effortMinutes: 35,
    remediation: 'Replace Statement with PreparedStatement and setString/setInt parameter bindings.',
    evidenceRequirement: 'Java file, line number, and concatenated JDBC execute call.',
    sampleFilePath: 'src/UserDao.java',
    positiveExamples: ['stmt.executeQuery("SELECT * FROM users WHERE login = \'" + login + "\'");'],
    negativeExamples: ['PreparedStatement ps = conn.prepareStatement("SELECT id FROM users WHERE login = ?");'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\.(?:executeQuery|executeUpdate|execute)\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-006',
    title: 'Go SQL Injection via fmt.Sprintf passed to database/sql',
    description: 'Detects SQL queries built with fmt.Sprintf and passed into db.Query or db.Exec instead of positional placeholders.',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owasp2025: ['A05:2025'],
    tags: ['sql', 'go'],
    languages: ['Go'],
    effortMinutes: 30,
    remediation: 'Use positional placeholders ($1 or ?) directly in db.Query(query, args...).',
    evidenceRequirement: 'Go file, line number, and fmt.Sprintf SQL expression.',
    sampleFilePath: 'pkg/store/users.go',
    positiveExamples: ['rows, err := db.Query(fmt.Sprintf("SELECT id FROM users WHERE name = \'%s\'", name))'],
    negativeExamples: ['rows, err := db.Query("SELECT id FROM users WHERE name = $1", name)'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /fmt\.Sprintf\s*\(\s*["`][^"`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"`]*%[svdq]/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-007',
    title: 'PHP SQL Injection via interpolated variable in mysqli_query / PDO::query',
    description: 'Detects PHP SQL queries containing directly interpolated $variables inside double-quoted SQL strings or string concatenation.',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owasp2025: ['A05:2025'],
    tags: ['sql', 'php', 'pdo'],
    languages: ['PHP'],
    effortMinutes: 30,
    remediation: 'Use $pdo->prepare() with execute([...]) or mysqli_prepare() with bind_param().',
    evidenceRequirement: 'PHP file, line number, and interpolated SQL query.',
    sampleFilePath: 'src/UserRepo.php',
    positiveExamples: ['$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET["id"]);'],
    negativeExamples: ['$stmt = $pdo->prepare("SELECT id FROM users WHERE id = ?"); $stmt->execute([$id]);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /(?:mysqli_query|->query)\s*\([^)]*(?:"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\$[A-Za-z_]|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\.\s*\$)/i.test(
            t
          )
      ),
  }),
  injRule({
    id: 'INJ-008',
    title: 'C# SQL Injection via FromSqlRaw or SqlCommand string interpolation',
    description: 'Detects Entity Framework FromSqlRaw or ADO.NET SqlCommand constructed via C# interpolated strings ($"...") or concatenation.',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owasp2025: ['A05:2025'],
    tags: ['sql', 'csharp', 'efcore'],
    languages: ['C#'],
    effortMinutes: 30,
    remediation: 'Use FromSqlInterpolated or SqlParameter bindings instead of FromSqlRaw with interpolated strings.',
    evidenceRequirement: 'C# file, line number, and interpolated FromSqlRaw/SqlCommand invocation.',
    sampleFilePath: 'Services/UserRepository.cs',
    positiveExamples: ['var list = ctx.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = \'{name}\'").ToList();'],
    negativeExamples: ['var list = ctx.Users.FromSqlInterpolated($"SELECT Id FROM Users WHERE Name = {name}").ToList();'],
    evaluate: (ctx) => scanLines(ctx, hasCSharpRawSqlInterpolation),
  }),

  // --- NoSQL Injection (3 rules) ---
  injRule({
    id: 'INJ-009',
    title: 'MongoDB $where JavaScript expression injection',
    description: 'Detects usage of MongoDB $where operator with dynamic expressions, allowing server-side JavaScript injection.',
    severity: 'CRITICAL',
    cwe: 'CWE-943',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.4'],
    tags: ['nosql', 'mongodb'],
    languages: JS_TS,
    effortMinutes: 30,
    remediation: 'Replace $where with structured equality/range query operators and strict schema validation.',
    evidenceRequirement: 'File path, line number, and $where operator usage.',
    sampleFilePath: 'src/mongoRepo.ts',
    positiveExamples: ['db.collection("users").find({ $where: `this.username == "${input}"` });'],
    negativeExamples: ['db.collection("users").find({ username: String(input) });'],
    evaluate: (ctx) => scanLines(ctx, (t) => /['"]?\$where['"]?\s*:/.test(t)),
  }),
  injRule({
    id: 'INJ-010',
    title: 'Unsanitized req.body or req.query passed directly to NoSQL query filter',
    description: 'Passing raw Express req.body or req.query objects directly into MongoDB find/update filters allows operator injection ($ne, $gt).',
    severity: 'CRITICAL',
    cwe: 'CWE-943',
    owasp2025: ['A05:2025'],
    tags: ['nosql', 'mongodb', 'express'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Validate and coerce individual primitive fields (e.g., Zod schema or String()) before querying.',
    evidenceRequirement: 'File path, line number, and direct req.body/req.query filter pass-through.',
    sampleFilePath: 'src/authController.ts',
    positiveExamples: ['const user = await UserModel.findOne(req.body);'],
    negativeExamples: ['const user = await UserModel.findOne({ email: String(req.body.email) });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\.(?:find|findOne|findOneAndUpdate|updateOne|deleteOne|deleteMany)\s*\(\s*req\.(?:body|query)\s*[,)]/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-011',
    title: 'Dynamic NoSQL operator ($regex/$ne/$gt) populated directly from request input',
    description: 'Constructing MongoDB $regex or comparison operator values directly from untrusted request input enables NoSQL injection and ReDoS.',
    severity: 'HIGH',
    cwe: 'CWE-943',
    owasp2025: ['A05:2025'],
    tags: ['nosql', 'mongodb', 'regex'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Escape regex metacharacters and validate request fields as strict primitive strings.',
    evidenceRequirement: 'File path, line number, and MongoDB operator bound to req.*.',
    sampleFilePath: 'src/searchRepo.ts',
    positiveExamples: ['const docs = await Products.find({ name: { $regex: req.query.q } });'],
    negativeExamples: ['const docs = await Products.find({ name: { $regex: escapeRegex(String(req.query.q || "")) } });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\$regex\s*:\s*(?:req\.(?:query|body|params)|new\s+RegExp\s*\(\s*req\.)/i.test(t) &&
          !/escapeReg/i.test(t)
      ),
  }),

  // --- OS Command Injection (7 rules) ---
  injRule({
    id: 'INJ-012',
    title: 'OS Command Injection via Node.js exec/execSync with dynamic interpolation',
    description: 'Invoking child_process.exec or execSync with concatenated or template-interpolated commands allows arbitrary shell injection.',
    severity: 'BLOCKER',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.8'],
    tags: ['command-injection', 'shell', 'nodejs'],
    languages: JS_TS,
    effortMinutes: 35,
    remediation: 'Use execFile/spawn with an argument array and { shell: false }.',
    evidenceRequirement: 'File path, line number, and dynamic exec/execSync invocation.',
    sampleFilePath: 'src/runner.ts',
    positiveExamples: ['execSync(`ping -c 1 ${hostInput}`);'],
    negativeExamples: ['execFileSync("ping", ["-c", "1", validatedHost], { shell: false });'],
    evaluate: (ctx) =>
      scanCallSitesWithTopLevelFallback(
        ctx,
        (s) => {
          if (!/^(?:(?:child_process|childProcess|cp)\.)?(?:exec|execSync)$/.test(s.callee)) return false;
          const firstArg = s.argsText[0] || s.snippet;
          return /\$\{|\+/.test(firstArg) && !/shell\s*:\s*false/i.test(s.snippet);
        },
        (t) =>
          /(?:^|[^\w./])(?:(?:child_process|childProcess|cp)\.)?(?:exec|execSync)\s*\(/.test(t) &&
          !/\/\.exec\s*\(/.test(t) &&
          /\$\{|\+/.test(t) &&
          !/shell\s*:\s*false/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-013',
    title: 'Node.js child_process.spawn invoked with shell: true',
    description: 'Enabling { shell: true } in spawn or spawnSync routes arguments through a system shell, exposing the process to metacharacter injection.',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.8'],
    tags: ['command-injection', 'spawn', 'nodejs'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Set { shell: false } and pass explicit executable path and argument array.',
    evidenceRequirement: 'File path, line number, and spawn/spawnSync call with shell: true.',
    sampleFilePath: 'src/cliExec.ts',
    positiveExamples: ['spawn("git", ["clone", repoUrl], { shell: true });'],
    negativeExamples: ['spawn("git", ["clone", repoUrl], { shell: false });'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*shell\s*:\s*true\b/.test(t)),
  }),
  injRule({
    id: 'INJ-014',
    title: 'Python OS Command Injection via os.system or os.popen',
    description: 'os.system and os.popen execute commands through the OS shell and are vulnerable to command injection when given dynamic input.',
    severity: 'BLOCKER',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.8'],
    tags: ['command-injection', 'python'],
    languages: ['Python'],
    effortMinutes: 30,
    remediation: 'Use subprocess.run([...], shell=False, check=True) with a fixed argument list.',
    evidenceRequirement: 'Python file, line number, and os.system/os.popen call.',
    sampleFilePath: 'scripts/ops.py',
    positiveExamples: ['os.system("rm -rf " + target_dir)'],
    negativeExamples: ['subprocess.run(["ls", "-la", safe_dir], shell=False, check=True)'],
    evaluate: (ctx) => scanLines(ctx, hasDynamicPythonOsExec),
  }),
  injRule({
    id: 'INJ-015',
    title: 'Python subprocess invoked with shell=True',
    description: 'Using shell=True with Python subprocess.run/Popen/call enables shell command injection when arguments contain untrusted data.',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.8'],
    tags: ['command-injection', 'python', 'subprocess'],
    languages: ['Python'],
    effortMinutes: 25,
    remediation: 'Pass a list of arguments and explicitly set shell=False.',
    evidenceRequirement: 'Python file, line number, and subprocess call with shell=True.',
    sampleFilePath: 'scripts/build.py',
    positiveExamples: ['subprocess.run(f"tar -xf {archive}", shell=True)'],
    negativeExamples: ['subprocess.run(["tar", "-xf", archive], shell=False, check=True)'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True/.test(t)),
  }),
  injRule({
    id: 'INJ-016',
    title: 'Java Runtime.getRuntime().exec() with concatenated command string',
    description: 'Invoking Runtime.exec() with a concatenated command string splits arguments inconsistently and allows command injection.',
    severity: 'BLOCKER',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.8'],
    tags: ['command-injection', 'java'],
    languages: ['Java'],
    effortMinutes: 35,
    remediation: 'Use ProcessBuilder with a discrete List<String> of validated arguments and no shell wrapper.',
    evidenceRequirement: 'Java file, line number, and Runtime.exec() concatenation.',
    sampleFilePath: 'src/HostTool.java',
    positiveExamples: ['Runtime.getRuntime().exec("ping -c 1 " + host);'],
    negativeExamples: ['new ProcessBuilder("ping", "-c", "1", validatedHost).start();'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+/.test(t)),
  }),
  injRule({
    id: 'INJ-017',
    title: 'Java ProcessBuilder invoking OS shell (/bin/sh -c or cmd /c) with dynamic input',
    description: 'Wrapping commands in /bin/sh -c or cmd.exe /c inside ProcessBuilder reintroduces shell metacharacter injection.',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.8'],
    tags: ['command-injection', 'java', 'processbuilder'],
    languages: ['Java'],
    effortMinutes: 30,
    remediation: 'Invoke the target binary directly via ProcessBuilder without a shell interpreter.',
    evidenceRequirement: 'Java file, line number, and ProcessBuilder shell invocation.',
    sampleFilePath: 'src/ShellRunner.java',
    positiveExamples: ['new ProcessBuilder("/bin/sh", "-c", "ls " + userDir).start();'],
    negativeExamples: ['new ProcessBuilder("/usr/bin/ls", safeDir).start();'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /ProcessBuilder\s*\([^)]*(?:"\/bin\/(?:ba)?sh"|"cmd(?:\.exe)?")[^)]*(?:"-c"|"\/c")/i.test(t)),
  }),
  injRule({
    id: 'INJ-018',
    title: 'PHP OS Command Injection via shell_exec, passthru, system, or proc_open',
    description: 'Passing dynamic variables to PHP shell execution primitives allows arbitrary operating system command execution.',
    severity: 'BLOCKER',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.8'],
    tags: ['command-injection', 'php'],
    languages: ['PHP'],
    effortMinutes: 35,
    remediation: 'Avoid shell execution or sanitize arguments strictly with escapeshellarg() and an explicit command allowlist.',
    evidenceRequirement: 'PHP file, line number, and shell execution call with variable.',
    sampleFilePath: 'src/Diagnostics.php',
    positiveExamples: ['$out = shell_exec("whois " . $_GET["domain"]);'],
    negativeExamples: ['$out = shell_exec("whois " . escapeshellarg($safeDomain));'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:shell_exec|passthru|system|proc_open)\s*\([^)]*\$[A-Za-z_]/i.test(t) &&
          !/escapeshellarg|escapeshellcmd/i.test(t)
      ),
  }),

  // --- Code Injection (4 rules) ---
  injRule({
    id: 'INJ-019',
    title: 'Dynamic JavaScript/TypeScript code execution via eval()',
    description: 'Passing non-literal runtime expressions to eval() permits arbitrary code execution in the application context.',
    severity: 'BLOCKER',
    cwe: 'CWE-95',
    owasp2025: ['A05:2025'],
    asvs: ['5.2.4'],
    tags: ['code-injection', 'eval'],
    languages: JS_TS,
    effortMinutes: 35,
    remediation: 'Replace eval() with JSON.parse() or a deterministic allowlisted expression parser.',
    evidenceRequirement: 'File path, line number, and eval() call with dynamic argument.',
    sampleFilePath: 'src/calc.ts',
    positiveExamples: ['const result = eval(userFormula);'],
    negativeExamples: ['const result = JSON.parse(userPayload);'],
    evaluate: (ctx) =>
      scanCallSitesWithTopLevelFallback(
        ctx,
        (s) => (s.calleeBase === 'eval' || s.callee === 'eval') && s.argsText.length > 0,
        (t) => /(?:^|[^\w.])eval\s*\([^)]+\)/.test(t)
      ),
  }),
  injRule({
    id: 'INJ-020',
    title: 'Dynamic code construction via new Function()',
    description: 'Constructing executable functions from runtime strings via new Function() is equivalent to eval() and enables code injection.',
    severity: 'CRITICAL',
    cwe: 'CWE-95',
    owasp2025: ['A05:2025'],
    asvs: ['5.2.4'],
    tags: ['code-injection', 'function-constructor'],
    languages: JS_TS,
    effortMinutes: 30,
    remediation: 'Use static functions or a declarative AST/rules interpreter instead of new Function().',
    evidenceRequirement: 'File path, line number, and new Function(...) expression.',
    sampleFilePath: 'src/rulesEval.ts',
    positiveExamples: ['const fn = new Function("ctx", dynamicRuleBody);'],
    negativeExamples: ['const fn = (ctx: Record<string, number>) => ctx.score > 10;'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bnew\s+Function\s*\(/.test(t)),
  }),
  injRule({
    id: 'INJ-021',
    title: 'Unsafe Node.js vm.runInNewContext / runInThisContext with dynamic code',
    description: 'Node.js vm module is not a security sandbox; executing untrusted code via vm.runIn*Context allows host sandbox escape.',
    severity: 'CRITICAL',
    cwe: 'CWE-94',
    owasp2025: ['A05:2025'],
    asvs: ['5.2.4'],
    tags: ['code-injection', 'nodejs', 'vm'],
    languages: JS_TS,
    effortMinutes: 40,
    remediation: 'Avoid Node vm for untrusted input; use isolated OS processes or WebAssembly sandboxes.',
    evidenceRequirement: 'File path, line number, and vm.runIn*Context invocation.',
    sampleFilePath: 'src/pluginSandbox.ts',
    positiveExamples: ['vm.runInNewContext(userScript, { result: null });'],
    negativeExamples: ['const parsed = JSON.parse(userConfig);'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(/.test(t)),
  }),
  injRule({
    id: 'INJ-022',
    title: 'Python arbitrary code execution via eval() or exec()',
    description: 'Invoking Python built-in eval() or exec() on runtime strings enables full arbitrary code execution.',
    severity: 'BLOCKER',
    cwe: 'CWE-95',
    owasp2025: ['A05:2025'],
    asvs: ['5.2.4'],
    tags: ['code-injection', 'python'],
    languages: ['Python'],
    effortMinutes: 30,
    remediation: 'Use ast.literal_eval() for safe Python literals or json.loads() for structured data.',
    evidenceRequirement: 'Python file, line number, and eval/exec invocation.',
    sampleFilePath: 'app/evaluator.py',
    positiveExamples: ['value = eval(request_expr)'],
    negativeExamples: ['value = ast.literal_eval(request_expr)'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /(?<![.\w])(?:eval|exec)\s*\([^)]+\)/.test(t) && !/literal_eval/.test(t)),
  }),

  // --- XSS & DOM Injection (5 rules) ---
  injRule({
    id: 'INJ-023',
    title: 'React dangerouslySetInnerHTML without HTML sanitizer',
    description: 'Injecting raw HTML strings via React dangerouslySetInnerHTML without DOMPurify or sanitization exposes users to stored/reflected XSS.',
    severity: 'HIGH',
    cwe: 'CWE-79',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.3'],
    tags: ['xss', 'react'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Render plain JSX text nodes or sanitize HTML with DOMPurify.sanitize() before assignment.',
    evidenceRequirement: 'TSX/JSX file, line number, and unsanitized dangerouslySetInnerHTML prop.',
    sampleFilePath: 'src/CommentView.tsx',
    positiveExamples: ['<div dangerouslySetInnerHTML={{ __html: userBio }} />'],
    negativeExamples: ['<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:/.test(t) && !/DOMPurify\.sanitize|sanitizeHtml|escapeHtml/i.test(t)),
  }),
  injRule({
    id: 'INJ-024',
    title: 'DOM XSS via direct assignment to innerHTML or outerHTML',
    description: 'Assigning dynamic content directly to element.innerHTML or outerHTML parses arbitrary HTML and executes embedded scripts.',
    severity: 'HIGH',
    cwe: 'CWE-79',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.3'],
    tags: ['xss', 'dom'],
    languages: JS_TS,
    effortMinutes: 20,
    remediation: 'Use element.textContent or DOMPurify.sanitize() when HTML markup is strictly necessary.',
    evidenceRequirement: 'File path, line number, and innerHTML/outerHTML assignment.',
    sampleFilePath: 'src/widget.ts',
    positiveExamples: ['container.innerHTML = "<span>" + username + "</span>";'],
    negativeExamples: ['container.textContent = username;'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\.(?:innerHTML|outerHTML)\s*(?:\+)?=\s*(?!['"`]\s*['"`])/.test(t) &&
          !/DOMPurify\.sanitize|sanitizeHtml|escapeHtml/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-025',
    title: 'DOM XSS via document.write() or document.writeln()',
    description: 'Using document.write() with dynamic expressions introduces DOM XSS vulnerabilities and degrades page rendering.',
    severity: 'HIGH',
    cwe: 'CWE-79',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.3'],
    tags: ['xss', 'dom'],
    languages: JS_TS,
    effortMinutes: 20,
    remediation: 'Construct DOM nodes via document.createElement() and assign textContent.',
    evidenceRequirement: 'File path, line number, and document.write call.',
    sampleFilePath: 'src/legacyRender.js',
    positiveExamples: ['document.write("<p>" + queryName + "</p>");'],
    negativeExamples: ['const p = document.createElement("p"); p.textContent = queryName;'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bdocument\.write(?:ln)?\s*\(/.test(t)),
  }),
  injRule({
    id: 'INJ-026',
    title: 'Reflected XSS via Express res.send() interpolating unescaped HTML with request input',
    description: 'Sending concatenated HTML markup containing req.query, req.params, or req.body via res.send() enables reflected XSS.',
    severity: 'HIGH',
    cwe: 'CWE-79',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.3'],
    tags: ['xss', 'express', 'http'],
    languages: JS_TS,
    effortMinutes: 25,
    remediation: 'Escape dynamic values with escapeHtml() or return structured JSON via res.json().',
    evidenceRequirement: 'File path, line number, and res.send() HTML interpolation.',
    sampleFilePath: 'src/routes.ts',
    positiveExamples: ['res.send(`<h1>Hello ${req.query.name}</h1>`);'],
    negativeExamples: ['res.send(`<h1>Hello ${escapeHtml(String(req.query.name || ""))}</h1>`);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\bres\.(?:send|end)\s*\([^)]*<[a-z][^>]*>[^)]*(?:\$\{|(?:\+\s*req\.))[^)]*\)/i.test(t) &&
          !/escapeHtml|sanitizeHtml|DOMPurify/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-027',
    title: 'Unsanitized HTML binding via Vue v-html or Angular [innerHTML]',
    description: 'Binding dynamic expressions directly to v-html or [innerHTML] bypasses framework auto-escaping and causes XSS.',
    severity: 'HIGH',
    cwe: 'CWE-79',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.3'],
    tags: ['xss', 'vue', 'angular', 'html'],
    languages: ['HTML', 'TypeScript', 'JavaScript'],
    requiresAst: false,
    effortMinutes: 20,
    remediation: 'Use standard interpolation ({{ value }}) or sanitize via DOMPurify before binding.',
    evidenceRequirement: 'Template file, line number, and v-html or [innerHTML] directive.',
    sampleFilePath: 'src/ProfileCard.html',
    positiveExamples: ['<section v-html="userProfileBio"></section>'],
    negativeExamples: ['<section>{{ userProfileBio }}</section>'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /(?:\bv-html|\[innerHTML\])\s*=\s*["'][^"']+["']/.test(t) && !/sanitize/i.test(t)),
  }),

  // --- SSRF (2 rules) ---
  injRule({
    id: 'INJ-028',
    title: 'Server-Side Request Forgery (SSRF) via JS/TS HTTP client with request-controlled URL',
    description: 'Passing req.body/req.query URLs directly to fetch(), axios, or http.get() without allowlist validation permits access to internal metadata services.',
    severity: 'CRITICAL',
    cwe: 'CWE-918',
    owasp2025: ['A01:2025'],
    asvs: ['12.6.1'],
    tags: ['ssrf', 'network'],
    languages: JS_TS,
    effortMinutes: 35,
    remediation: 'Validate target URL against an explicit domain allowlist and block loopback/RFC1918/169.254.169.254 addresses.',
    evidenceRequirement: 'File path, line number, and outbound HTTP call receiving request URL.',
    sampleFilePath: 'src/webhookProxy.ts',
    positiveExamples: ['const resp = await fetch(req.body.callbackUrl);'],
    negativeExamples: ['const safeUrl = validateAllowedUrl(req.body.callbackUrl); const resp = await fetch(safeUrl);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:fetch|axios\.(?:get|post|request)|http\.get|https\.get)\s*\(\s*req\.(?:body|query|params)\./i.test(t) &&
          !/ssrfGuard|validateAllowedUrl|allowlist/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-029',
    title: 'Python SSRF via requests or urllib with untrusted user URL',
    description: 'Passing user-supplied request parameters directly to requests.get() or urllib.request.urlopen() enables SSRF against internal networks.',
    severity: 'CRITICAL',
    cwe: 'CWE-918',
    owasp2025: ['A01:2025'],
    asvs: ['12.6.1'],
    tags: ['ssrf', 'python'],
    languages: ['Python'],
    effortMinutes: 35,
    remediation: 'Parse URL with urllib.parse, restrict scheme to https, and validate resolved IP against private/link-local ranges.',
    evidenceRequirement: 'Python file, line number, and outbound request call with untrusted URL.',
    sampleFilePath: 'app/fetcher.py',
    positiveExamples: ['resp = requests.get(request.args["url"], timeout=5)'],
    negativeExamples: ['safe_url = validate_outbound_url(request.args["url"]); resp = requests.get(safe_url, timeout=5)'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen)\s*\(\s*request\.(?:args|form|json|values)/i.test(
            t
          )
      ),
  }),

  // --- Path Traversal & Zip Slip (2 rules) ---
  injRule({
    id: 'INJ-030',
    title: 'Path Traversal via unvalidated request path in fs/path.join',
    description: 'Joining or reading filesystem paths derived directly from req.params/req.query without path.basename() or base-directory confinement allows reading arbitrary files.',
    severity: 'CRITICAL',
    cwe: 'CWE-22',
    owasp2025: ['A01:2025'],
    asvs: ['12.3.1'],
    tags: ['path-traversal', 'filesystem'],
    languages: JS_TS,
    effortMinutes: 30,
    remediation: 'Normalize with path.resolve() and assert resolved.startsWith(baseDir + path.sep) or use path.basename().',
    evidenceRequirement: 'File path, line number, and filesystem call using request-controlled path.',
    sampleFilePath: 'src/downloadRoute.ts',
    positiveExamples: ['const data = fs.readFileSync(path.join(UPLOAD_DIR, req.query.file));'],
    negativeExamples: ['const data = fs.readFileSync(path.join(UPLOAD_DIR, path.basename(String(req.query.file))));'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /(?:fs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlinkSync)|path\.join)\s*\([^)]*req\.(?:query|params|body)\./i.test(
            t
          ) && !/path\.basename|startsWith\s*\(/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-031',
    title: 'Zip Slip archive extraction without directory confinement check',
    description: 'Writing archive entries (entry.fileName/entry.name/member.filename) directly to disk without validating against ../ traversal allows arbitrary file overwrite.',
    severity: 'CRITICAL',
    cwe: 'CWE-22',
    owasp2025: ['A01:2025'],
    asvs: ['12.3.2'],
    tags: ['zip-slip', 'path-traversal', 'archive'],
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java'],
    effortMinutes: 35,
    remediation: 'Resolve destination path canonically and reject any archive entry escaping the target extraction root.',
    evidenceRequirement: 'File path, line number, and archive extraction write without confinement.',
    sampleFilePath: 'src/unzipper.ts',
    positiveExamples: ['fs.writeFileSync(path.join(extractDir, entry.entryName), entry.getData());'],
    negativeExamples: ['const dest = assertInsideDir(extractDir, entry.entryName); fs.writeFileSync(dest, entry.getData());'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /(?:fs\.writeFile(?:Sync)?|createWriteStream)\s*\(\s*path\.join\s*\([^)]*\b(?:entry|zipEntry|member)\.(?:name|entryName|fileName|path)\b/i.test(
            t
          ) && !/assertInsideDir|path\.basename/i.test(t)
      ),
  }),

  // --- XXE & Unsafe Deserialization (2 rules) ---
  injRule({
    id: 'INJ-032',
    title: 'Unsafe deserialization of untrusted payloads (pickle, yaml.load, ObjectInputStream, unserialize)',
    description: 'Deserializing untrusted streams with pickle.loads, yaml.load without SafeLoader, Java ObjectInputStream, PHP unserialize, or node-serialize allows remote code execution.',
    severity: 'BLOCKER',
    cwe: 'CWE-502',
    owasp2025: ['A08:2025'],
    asvs: ['5.5.3'],
    tags: ['deserialization', 'rce'],
    languages: ['Python', 'Java', 'PHP', 'TypeScript', 'JavaScript'],
    effortMinutes: 40,
    remediation: 'Use JSON.parse with schema validation, yaml.safe_load, or SafeLoader/ObjectInputFilter.',
    evidenceRequirement: 'File path, line number, and unsafe deserializer invocation.',
    sampleFilePath: 'app/session_loader.py',
    positiveExamples: ['session = pickle.loads(raw_cookie)'],
    negativeExamples: ['session = json.loads(raw_cookie)'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|new\s+ObjectInputStream\s*\(|\bnode-serialize\b|\bunserialize\s*\(\s*\$_(?:GET|POST|COOKIE|REQUEST)/i.test(
            t
          )
      ),
  }),
  injRule({
    id: 'INJ-033',
    title: 'XML External Entity (XXE) processing enabled in XML parser',
    description: 'Configuring XML parsers with external entity resolution enabled (noent: true, resolve_entities=True, FEATURE_EXTERNAL_GENERAL_ENTITIES) allows local file disclosure and SSRF.',
    severity: 'CRITICAL',
    cwe: 'CWE-611',
    owasp2025: ['A05:2025'],
    asvs: ['5.5.2'],
    tags: ['xxe', 'xml'],
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'PHP'],
    effortMinutes: 30,
    remediation: 'Disable DTDs and external entity resolution (defusedxml, disallow-doctype-decl=true, noent: false).',
    evidenceRequirement: 'File path, line number, and insecure XML parser option.',
    sampleFilePath: 'src/xmlParser.ts',
    positiveExamples: ['const doc = libxmljs.parseXml(xmlBody, { noent: true, dtdload: true });'],
    negativeExamples: ['const doc = libxmljs.parseXml(xmlBody, { noent: false, dtdload: false });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\bnoent\s*:\s*true\b|\bresolve_entities\s*=\s*True\b|external-general-entities["']\s*,\s*true|\bLIBXML_NOENT\b/i.test(
            t
          )
      ),
  }),

  // --- LDAP / XPath / SSTI / Open Redirect (2 rules) ---
  injRule({
    id: 'INJ-034',
    title: 'LDAP, XPath, or Server-Side Template Injection (SSTI) via unescaped interpolation',
    description: 'Interpolating untrusted input directly into LDAP filters, XPath queries, or template rendering strings (render_template_string, nunjucks.renderString) enables injection and RCE.',
    severity: 'CRITICAL',
    cwe: 'CWE-90',
    owasp2025: ['A05:2025'],
    asvs: ['5.3.7'],
    cweTop25: false,
    tags: ['ldap', 'xpath', 'ssti', 'template-injection'],
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java'],
    effortMinutes: 35,
    remediation: 'Escape LDAP/XPath special characters and render static template files with data passed as context parameters.',
    evidenceRequirement: 'File path, line number, and interpolated LDAP/XPath/SSTI call.',
    sampleFilePath: 'app/views.py',
    positiveExamples: ['return render_template_string("<h1>" + user_greeting + "</h1>")'],
    negativeExamples: ['return render_template("greeting.html", greeting=user_greeting)'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:render_template_string|nunjucks\.renderString|ejs\.render)\s*\([^)]*(?:\+|\$\{|f['"])/i.test(t) ||
          /(?:ldap|xpath).*(?:filter|query|select)\s*\([^)]*(?:\+|\$\{)/i.test(t)
      ),
  }),
  injRule({
    id: 'INJ-035',
    title: 'Open Redirect via unvalidated user-controlled redirect destination',
    description: 'Passing req.query/req.body URLs directly to res.redirect() or window.location allows attackers to redirect victims to phishing domains.',
    severity: 'HIGH',
    cwe: 'CWE-601',
    owasp2025: ['A01:2025'],
    asvs: ['5.1.5'],
    cweTop25: false,
    tags: ['open-redirect', 'http'],
    languages: JS_TS,
    effortMinutes: 20,
    remediation: 'Restrict redirects to validated relative paths starting with a single "/" or an explicit allowlist of trusted hosts.',
    evidenceRequirement: 'File path, line number, and unvalidated redirect call.',
    sampleFilePath: 'src/loginRedirect.ts',
    positiveExamples: ['res.redirect(String(req.query.next));'],
    negativeExamples: ['res.redirect(sanitizeRelativeRedirect(String(req.query.next || "/")));'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\bres\.redirect\s*\([^)]*req\.(?:query|body|params)\./i.test(t) &&
          !/sanitizeRelativeRedirect|isAllowedRedirect|allowlist/i.test(t)
      ),
  }),
];

export const SAST_INJECTION_PACK: RulePackBundle = {
  metadata: buildPackMetadata(PACK_ID, 'WinHood SAST Injection RulePack (35 Rules)', SAST_INJECTION_SPECS),
  specs: SAST_INJECTION_SPECS,
};
