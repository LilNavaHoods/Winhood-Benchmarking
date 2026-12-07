import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { register } from 'tsx/esm/api';

register();

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const outIdx = args.indexOf('--out-dir');
const outDir = outIdx >= 0 && args[outIdx + 1]
  ? path.resolve(rootDir, args[outIdx + 1])
  : path.join(rootDir, 'reports');
const deterministic = args.includes('--deterministic');

const { PrecisionBenchmarkRunner } = await import('../src/validation/PrecisionBenchmarkSuite.ts');

const report = PrecisionBenchmarkRunner.run(
  deterministic ? { deterministicTimestamp: '2026-12-07T00:00:00.000Z' } : undefined
);
const html = PrecisionBenchmarkRunner.renderHtml(report);

fs.mkdirSync(outDir, { recursive: true });
const jsonPath = path.join(outDir, 'precision-benchmark-report.json');
const htmlPath = path.join(outDir, 'precision-benchmark-report.html');

fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2), 'utf8');
fs.writeFileSync(htmlPath, html, 'utf8');

console.log(
  JSON.stringify(
    {
      reportId: report.reportId,
      corpusIntegrityVerified: report.corpusIntegrityVerified,
      summary: report.summary,
      byProvenance: {
        REAL_EXTERNAL_BENCHMARK: {
          total: report.byProvenance.REAL_EXTERNAL_BENCHMARK.totalEvaluated,
          precision: report.byProvenance.REAL_EXTERNAL_BENCHMARK.precision,
        },
        REFERENCE_PATTERN_ADAPTED: {
          total: report.byProvenance.REFERENCE_PATTERN_ADAPTED.totalEvaluated,
          precision: report.byProvenance.REFERENCE_PATTERN_ADAPTED.precision,
          recall: report.byProvenance.REFERENCE_PATTERN_ADAPTED.recall,
          f1Score: report.byProvenance.REFERENCE_PATTERN_ADAPTED.f1Score,
          accuracy: report.byProvenance.REFERENCE_PATTERN_ADAPTED.accuracy,
        },
        INTERNAL_SYNTHETIC: {
          total: report.byProvenance.INTERNAL_SYNTHETIC.totalEvaluated,
          precision: report.byProvenance.INTERNAL_SYNTHETIC.precision,
          recall: report.byProvenance.INTERNAL_SYNTHETIC.recall,
          f1Score: report.byProvenance.INTERNAL_SYNTHETIC.f1Score,
          accuracy: report.byProvenance.INTERNAL_SYNTHETIC.accuracy,
        },
      },
      falsePositives: report.falsePositivesList.length,
      falseNegatives: report.falseNegativesList.length,
      jsonPath: path.relative(rootDir, jsonPath),
      htmlPath: path.relative(rootDir, htmlPath),
      reportSha256: report.reportSha256,
    },
    null,
    2
  )
);
