import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const targetPath = process.env.INPUT_PATH || '.';
const gateId = process.env.INPUT_GATE || 'winhood-standard-v2';
const profile = process.env.INPUT_PROFILE || 'mqr-strict';
const failOn = (process.env['INPUT_FAIL-ON'] || 'BLOCKED').toUpperCase();
const sarifOut = process.env['INPUT_SARIF-OUTPUT'] || 'winhood-results.sarif';
const enforceGate = (process.env['INPUT_ENFORCE-GATE'] || 'true') === 'true';
const coveragePath = (process.env['INPUT_COVERAGE-PATH'] || '').trim();
const newCodeBase = (process.env['INPUT_NEW-CODE-BASE'] || '').trim();
const workerUrl = (process.env['INPUT_WORKER-URL'] || '').trim();

const actionDir = path.dirname(fileURLToPath(import.meta.url));
const actionRepoRoot = path.resolve(actionDir, '..', '..');
const bundledCliPath = path.join(actionRepoRoot, 'dist-cli', 'winhood-cli.mjs');
const tsCliPath = path.join(actionRepoRoot, 'cli', 'winhood-cli.ts');

const cliArgs = [
  'report',
  '--path',
  targetPath,
  '--gate',
  gateId,
  '--profile',
  profile,
  '--format',
  'sarif',
  '--deterministic',
  '--ci-exit-codes',
  '--out',
  sarifOut,
];
if (enforceGate) cliArgs.push('--enforce-gate');
if (coveragePath) cliArgs.push('--coverage', coveragePath);
if (newCodeBase) cliArgs.push('--new-code-base', newCodeBase);
if (workerUrl) cliArgs.push('--worker-url', workerUrl);

const useBundledCli = fs.existsSync(bundledCliPath);
const spawnArgs = useBundledCli
  ? [bundledCliPath, ...cliArgs]
  : ['--import', 'tsx', tsCliPath, ...cliArgs];

const res = spawnSync(process.execPath, spawnArgs, { stdio: 'inherit', shell: false });
let exitCode = res.status ?? 4;
let decision = 'INCONCLUSIVE';

const resolvedReportPath = path.resolve(process.cwd(), sarifOut);

if (fs.existsSync(resolvedReportPath)) {
  try {
    const sarif = JSON.parse(fs.readFileSync(resolvedReportPath, 'utf8'));
    const props = sarif?.runs?.[0]?.properties || {};
    const results = sarif?.runs?.[0]?.results || [];
    const overallDecision = props.gateDecision || 'APPROVED';
    decision = (newCodeBase && props.newCode?.gateDecision) || overallDecision;

    const prCommentLines = [
      `### WinHood Independent Audit & Quality Gate (\`${profile}\`)`,
      `- **Quality Gate (Overall):** \`${gateId}\` -> **${overallDecision}**`,
      `- **Total Findings:** \`${results.length}\``,
    ];
    if (props.coverage && typeof props.coverage.lineCoveragePercent === 'number') {
      prCommentLines.push(
        `- **Test Coverage (${props.coverage.format}):** \`${props.coverage.lineCoveragePercent}%\``
      );
    }
    if (props.newCode && typeof props.newCode.baseRef === 'string') {
      prCommentLines.push(
        `- **New Code Gate (\`${props.newCode.baseRef}\`):** \`${props.newCode.gateDecision || (props.newCode.passed ? 'APPROVED' : 'BLOCKED')}\` (${props.newCode.newCodeFindingsCount ?? 0} new finding(s))`
      );
    }
    prCommentLines.push(
      `- **Report Artifact:** \`${sarifOut}\``,
      `- **Merge Policy (\`fail-on: ${failOn}\`):** ${decision === 'BLOCKED' || decision === 'REJECTED' ? 'MERGE BLOCKED' : 'MERGE ALLOWED'}`
    );
    const prComment = prCommentLines.join('\n');
    fs.writeFileSync(path.resolve(process.cwd(), 'winhood-pr-comment.md'), prComment, 'utf8');

    if (process.env.GITHUB_STEP_SUMMARY) {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${prComment}\n`);
    }
    if (process.env.GITHUB_OUTPUT) {
      fs.appendFileSync(process.env.GITHUB_OUTPUT, `decision=${decision}\n`);
      fs.appendFileSync(process.env.GITHUB_OUTPUT, `gate-decision=${decision}\n`);
      fs.appendFileSync(process.env.GITHUB_OUTPUT, `exit-code=${exitCode}\n`);
      fs.appendFileSync(process.env.GITHUB_OUTPUT, `report-path=${resolvedReportPath}\n`);
    }
  } catch {
    exitCode = 4;
  }
}

if (enforceGate) {
  if (
    (failOn === 'BLOCKED' && (decision === 'BLOCKED' || decision === 'REJECTED')) ||
    (failOn === 'APPROVED_WITH_RESERVATIONS' && decision !== 'APPROVED') ||
    (failOn === 'INCONCLUSIVE' && decision === 'INCONCLUSIVE')
  ) {
    process.exit(exitCode > 0 ? exitCode : 2);
  }
}

process.exit(0);
