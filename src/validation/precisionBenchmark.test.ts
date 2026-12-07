import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computePrecisionBenchmarkMetrics,
  INDEPENDENT_PRECISION_BENCHMARK_CORPUS,
  PrecisionBenchmarkRunner,
} from './PrecisionBenchmarkSuite';

test('computePrecisionBenchmarkMetrics computes exact TP/FP/TN/FN, Precision, Recall, F1, Accuracy and returns NOT_MEASURED on zero denominators', () => {
  const empty = computePrecisionBenchmarkMetrics({ tp: 0, fp: 0, tn: 0, fn: 0 });
  assert.equal(empty.precision, 'NOT_MEASURED');
  assert.equal(empty.recall, 'NOT_MEASURED');
  assert.equal(empty.f1Score, 'NOT_MEASURED');
  assert.equal(empty.accuracy, 'NOT_MEASURED');
  assert.equal(empty.confidenceIntervals95.precision.pointEstimate, null);

  const onlyNeg = computePrecisionBenchmarkMetrics({ tp: 0, fp: 0, tn: 5, fn: 0 });
  assert.equal(onlyNeg.precision, 'NOT_MEASURED');
  assert.equal(onlyNeg.recall, 'NOT_MEASURED');
  assert.equal(onlyNeg.f1Score, 'NOT_MEASURED');
  assert.equal(onlyNeg.accuracy, 1);

  const mixed = computePrecisionBenchmarkMetrics({ tp: 8, fp: 2, tn: 6, fn: 4 });
  assert.equal(mixed.precision, 0.8);
  assert.equal(mixed.recall, 0.6667);
  assert.equal(mixed.f1Score, 0.7273);
  assert.equal(mixed.accuracy, 0.7);
  assert.equal(mixed.totalEvaluated, 20);
});

test('PrecisionBenchmarkRunner executes full 12-class + multi-file suite deterministically, separates real vs synthetic, and renders XSS-safe HTML', () => {
  const r1 = PrecisionBenchmarkRunner.run({ deterministicTimestamp: '2026-12-07T00:00:00.000Z' });
  const r2 = PrecisionBenchmarkRunner.run({ deterministicTimestamp: '2026-12-07T00:00:00.000Z' });

  assert.equal(r1.reportSha256, r2.reportSha256, 'Benchmark report must be bit-for-bit reproducible');
  assert.equal(r1.corpusIntegrityVerified, true);
  assert.equal(r1.integrityErrors.length, 0);
  assert.equal(r1.summary.totalEvaluated, INDEPENDENT_PRECISION_BENCHMARK_CORPUS.length);
  assert.ok(r1.summary.tp >= 15);
  assert.ok(r1.summary.tn >= 13);
  assert.equal(r1.falsePositivesList.length, 0, `Unexpected FPs: ${JSON.stringify(r1.falsePositivesList)}`);
  assert.equal(r1.falseNegativesList.length, 0, `Unexpected FNs: ${JSON.stringify(r1.falseNegativesList)}`);
  assert.equal(r1.summary.precision, 1);
  assert.equal(r1.summary.recall, 1);
  assert.equal(r1.summary.f1Score, 1);
  assert.equal(r1.summary.accuracy, 1);

  // Real external benchmark must strictly report NOT_MEASURED when absent (zero fabrication)
  assert.equal(r1.byProvenance.REAL_EXTERNAL_BENCHMARK.totalEvaluated, 0);
  assert.equal(r1.byProvenance.REAL_EXTERNAL_BENCHMARK.precision, 'NOT_MEASURED');
  assert.equal(r1.byProvenance.REAL_EXTERNAL_BENCHMARK.recall, 'NOT_MEASURED');
  assert.equal(r1.byProvenance.REAL_EXTERNAL_BENCHMARK.f1Score, 'NOT_MEASURED');
  assert.equal(r1.byProvenance.REAL_EXTERNAL_BENCHMARK.accuracy, 'NOT_MEASURED');
  assert.ok(r1.byProvenance.REFERENCE_PATTERN_ADAPTED.totalEvaluated >= 10);
  assert.ok(r1.byProvenance.INTERNAL_SYNTHETIC.totalEvaluated >= 15);

  // Every TP case must attach verifiable SHA-256 evidence
  for (const c of r1.cases.filter((x) => x.classification === 'TP')) {
    assert.ok(c.evidence.length >= 1, `Missing evidence for TP case ${c.caseId}`);
    assert.equal(c.evidence[0]?.evidenceSha256.length, 64);
  }

  // HTML rendering escapes untrusted strings safely
  const xssReport = {
    ...r1,
    realVsSyntheticDisclosure: '<script>alert(1)</script>',
  };
  const html = PrecisionBenchmarkRunner.renderHtml(xssReport);
  assert.ok(html.includes('<!DOCTYPE html>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(!html.includes('<script>alert(1)</script>'));
});

test('PrecisionBenchmarkRunner explicitly identifies FP, FN, and SHA-256 tampering', () => {
  const basePos = INDEPENDENT_PRECISION_BENCHMARK_CORPUS[0]!;
  const baseNeg = INDEPENDENT_PRECISION_BENCHMARK_CORPUS[2]!;

  const customCorpus = [
    // Inverted expectation on vulnerable snippet -> must be classified as FP
    { ...basePos, caseId: 'SYN-FP', expectedVulnerable: false },
    // Inverted expectation on clean snippet -> must be classified as FN
    { ...baseNeg, caseId: 'SYN-FN', expectedVulnerable: true },
    // Tampered hash
    { ...basePos, caseId: 'SYN-TAMPER', contentSha256: 'f'.repeat(64) },
  ];

  const report = PrecisionBenchmarkRunner.run({
    corpus: customCorpus,
    deterministicTimestamp: '2026-12-07T00:00:00.000Z',
  });

  assert.equal(report.corpusIntegrityVerified, false);
  assert.ok(report.integrityErrors.some((e) => e.includes('SYN-TAMPER')));
  assert.equal(report.falsePositivesList.length, 1);
  assert.equal(report.falsePositivesList[0]?.caseId, 'SYN-FP');
  assert.equal(report.falseNegativesList.length, 1);
  assert.equal(report.falseNegativesList[0]?.caseId, 'SYN-FN');
  assert.equal(report.summary.tp, 1);
  assert.equal(report.summary.fp, 1);
  assert.equal(report.summary.fn, 1);
  assert.equal(report.summary.precision, 0.5);
  assert.equal(report.summary.recall, 0.5);
});
