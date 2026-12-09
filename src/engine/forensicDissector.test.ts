import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ForensicDissector,
  computeSqaleRating,
  type ForensicScaInputItem,
} from './ForensicDissector';
import { executeBenchmarkRunOrchestration } from './benchmarkOrchestrator';
import { DEFAULT_CATEGORY_WEIGHTS } from './scoringEngine';
import { buildTechnicalInventory } from './staticAnalyzer';
import { SqliteDatabaseAdapter } from '../storage/SqliteDatabaseAdapter';
import type { NormalizedFinding, Software } from '../types/benchmark';

function makeMinimalFinding(overrides: Partial<NormalizedFinding> = {}): NormalizedFinding {
  return {
    id: overrides.id || 'fnd-1',
    runId: overrides.runId || 'run-test',
    softwareId: overrides.softwareId || 'sw-1',
    softwareName: overrides.softwareName || 'TargetApp',
    softwareVersion: overrides.softwareVersion || '1.0.0',
    toolId: overrides.toolId || 'winhood-native',
    toolName: overrides.toolName || 'WinHood Native',
    toolVersion: overrides.toolVersion || '5.0.0',
    originalRuleId: overrides.originalRuleId || 'WH-CODE-001',
    category: overrides.category || 'CODE_QUALITY',
    severity: overrides.severity || 'MEDIUM',
    title: overrides.title || 'Sample Issue',
    description: overrides.description || 'Sample finding for SQALE test.',
    filePath: overrides.filePath || 'src/a.ts',
    lineNumber: overrides.lineNumber ?? 1,
    component: overrides.component || 'src/a.ts',
    snippet: overrides.snippet || 'export const v1 = 1;',
    whyItIsAnIssue: overrides.whyItIsAnIssue || 'Sample maintainability issue.',
    evaluationImpactSummary: overrides.evaluationImpactSummary || 'Maintainability: MEDIUM',
    remediation: overrides.remediation || 'Fix it.',
    remediationEffortMinutes: overrides.remediationEffortMinutes ?? 30,
    confidence: overrides.confidence || 'HIGH',
    cleanCodeAttribute: overrides.cleanCodeAttribute || 'CONSISTENT',
    mqrImpacts: overrides.mqrImpacts || [],
    evidenceSha256: overrides.evidenceSha256 || '0'.repeat(64),
    validationStatus: overrides.validationStatus || 'OPEN',
    collectedAt: overrides.collectedAt || '2026-01-01T00:00:00.000Z',
    isNewCode: overrides.isNewCode ?? true,
    ...overrides,
  };
}

test('M5.1: detects A -> B -> C -> A dependency cycle deterministically with exact fanIn/fanOut/instability', () => {
  const filesMap: Record<string, string> = {
    'src/a.ts': `import { runB } from './b';\nexport function runA(x: number): number { return runB(x) + 1; }\n`,
    'src/b.ts': `import { runC } from './c';\nexport function runB(x: number): number { return runC(x) + 2; }\n`,
    'src/c.ts': `import { runA } from './a';\nimport { leafUtil } from './leaf';\nexport function runC(x: number): number { return x > 0 ? leafUtil(x) : runA(1); }\n`,
    'src/leaf.ts': `export function leafUtil(x: number): number { return x * 2; }\n`,
  };

  const report = ForensicDissector.analyze({
    runId: 'run-cycle-1',
    softwareId: 'sw-cycle',
    softwareName: 'CycleApp',
    filesMap,
  });

  const cycles = report.architectureGraph.circularDependencies;
  assert.equal(cycles.length, 1, 'Expected exactly 1 circular dependency SCC');
  assert.equal(cycles[0].length, 3);
  assert.deepEqual(
    cycles[0].nodes,
    ['src/a.ts', 'src/b.ts', 'src/c.ts', 'src/a.ts'],
    'Cycle nodes must form a canonically closed chain'
  );

  const byFile = new Map(report.architectureGraph.nodes.map((n) => [n.filePath, n]));
  const nodeA = byFile.get('src/a.ts')!;
  const nodeB = byFile.get('src/b.ts')!;
  const nodeC = byFile.get('src/c.ts')!;
  const nodeLeaf = byFile.get('src/leaf.ts')!;

  assert.equal(nodeA.fanIn, 1);
  assert.equal(nodeA.fanOut, 1);
  assert.equal(nodeA.instability, 0.5);

  assert.equal(nodeB.fanIn, 1);
  assert.equal(nodeB.fanOut, 1);
  assert.equal(nodeB.instability, 0.5);

  assert.equal(nodeC.fanIn, 1);
  assert.equal(nodeC.fanOut, 2);
  assert.equal(nodeC.instability, 0.6667);

  // Leaf module has no outgoing edges (TN: not in cycle, instability = 0)
  assert.equal(nodeLeaf.fanIn, 1);
  assert.equal(nodeLeaf.fanOut, 0);
  assert.equal(nodeLeaf.instability, 0);
});

test('M5.2: detects calibrated clones (>=100 tokens over >=10 lines for TS and >=10 statements for Java) with 0 FP on distinct code', () => {
  const duplicatedLogicBlock = [
    'export function processInvoiceBatch(items: Array<{ id: string; amount: number; taxRate: number; discount: number }>) {',
    '  const normalizedTotals: Array<{ invoiceId: string; grossAmount: number; taxAmount: number; netAmount: number }> = [];',
    '  let cumulativeGross = 0;',
    '  let cumulativeTax = 0;',
    '  let cumulativeDiscount = 0;',
    '  for (const currentItem of items) {',
    '    const safeAmount = Math.max(0, Number(currentItem.amount || 0));',
    '    const safeDiscount = Math.min(safeAmount, Math.max(0, Number(currentItem.discount || 0)));',
    '    const taxableBase = safeAmount - safeDiscount;',
    '    const taxAmount = Math.round(taxableBase * currentItem.taxRate * 100) / 100;',
    '    const netAmount = Math.round((taxableBase + taxAmount) * 100) / 100;',
    '    cumulativeGross += safeAmount;',
    '    cumulativeTax += taxAmount;',
    '    cumulativeDiscount += safeDiscount;',
    '    normalizedTotals.push({ invoiceId: currentItem.id, grossAmount: safeAmount, taxAmount, netAmount });',
    '  }',
    '  return { normalizedTotals, cumulativeGross, cumulativeTax, cumulativeDiscount };',
    '}',
  ].join('\n');

  const tpReport = ForensicDissector.analyze({
    runId: 'run-clone-tp',
    softwareId: 'sw-clone-tp',
    softwareName: 'CloneTpApp',
    filesMap: {
      'src/billing/invoiceAlpha.ts': duplicatedLogicBlock,
      'src/billing/invoiceBeta.ts': duplicatedLogicBlock,
    },
  });

  assert.ok(
    tpReport.duplicationAndDebt.duplicatedBlocksCount >= 1,
    'Expected at least one calibrated duplicated block (TP)'
  );
  assert.equal(tpReport.duplicationAndDebt.duplicatedBlocks[0].calibrationMode, 'TOKENS_100_LINES_10');
  assert.ok(tpReport.duplicationAndDebt.duplicatedBlocks[0].tokenCount >= 100);
  assert.ok(tpReport.duplicationAndDebt.duplicatedBlocks[0].lineCount >= 10);
  assert.ok(tpReport.duplicationAndDebt.duplicatedLinesDensity > 0);

  // Java >= 10 consecutive statements calibration (TP)
  const javaBody = [
    'package com.winhood.audit;',
    'public class LedgerCalc {',
    '  public int compute(int base) {',
    '    int step1 = base + 10;',
    '    int step2 = step1 * 2;',
    '    int step3 = step2 - 4;',
    '    int step4 = step3 + 7;',
    '    int step5 = step4 * 3;',
    '    int step6 = step5 - 9;',
    '    int step7 = step6 + 11;',
    '    int step8 = step7 * 4;',
    '    int step9 = step8 - 13;',
    '    int step10 = step9 + 15;',
    '    return step10;',
    '  }',
    '}',
  ].join('\n');

  const javaTpReport = ForensicDissector.analyze({
    runId: 'run-java-clone',
    softwareId: 'sw-java-clone',
    softwareName: 'JavaCloneApp',
    filesMap: {
      'src/LedgerAlpha.java': javaBody,
      'src/LedgerBeta.java': javaBody.replace('LedgerCalc', 'LedgerCalcCopy'),
    },
  });
  assert.ok(
    javaTpReport.duplicationAndDebt.duplicatedBlocks.some(
      (b) => b.calibrationMode === 'JAVA_STATEMENTS_10'
    ),
    'Expected Java >=10 statements clone detection (TP)'
  );

  // TN: Distinct code must report 0 duplicated blocks
  const tnReport = ForensicDissector.analyze({
    runId: 'run-clone-tn',
    softwareId: 'sw-clone-tn',
    softwareName: 'DistinctApp',
    filesMap: {
      'src/alpha.ts': `export function computeArea(width: number, height: number): number {\n  if (width <= 0 || height <= 0) return 0;\n  return width * height;\n}\n`,
      'src/beta.ts': `export function formatUsername(first: string, last: string): string {\n  return \`\${first.trim().toLowerCase()}.\${last.trim().toLowerCase()}\`;\n}\n`,
    },
  });

  assert.equal(tnReport.duplicationAndDebt.duplicatedBlocksCount, 0, 'Expected 0 FP clones on distinct code');
  assert.equal(tnReport.duplicationAndDebt.duplicatedLines, 0);
  assert.equal(tnReport.duplicationAndDebt.duplicatedLinesDensity, 0);
});

test('M5.3: calculates exact sqaleDebtRatio (A-E), commentLinesDensity, and combined coverage formula', () => {
  // Exact SQALE rating boundaries: A <= 5%, B < 10%, C < 20%, D < 50%, E >= 50%
  assert.equal(computeSqaleRating(0), 'A');
  assert.equal(computeSqaleRating(5.0), 'A');
  assert.equal(computeSqaleRating(5.01), 'B');
  assert.equal(computeSqaleRating(9.99), 'B');
  assert.equal(computeSqaleRating(10.0), 'C');
  assert.equal(computeSqaleRating(19.99), 'C');
  assert.equal(computeSqaleRating(20.0), 'D');
  assert.equal(computeSqaleRating(49.99), 'D');
  assert.equal(computeSqaleRating(50.0), 'E');

  // 10 code lines + 2 comment lines -> commentLinesDensity = (2 / (10 + 2)) * 100 = 16.67%
  // Development cost = 10 * 30 = 300 min. With 45 min debt -> sqaleDebtRatio = (45 / 300) * 100 = 15% -> Rating C
  const sourceFile = [
    '// Comment line 1',
    '// Comment line 2',
    'export const v1 = 1;',
    'export const v2 = 2;',
    'export const v3 = 3;',
    'export const v4 = 4;',
    'export const v5 = 5;',
    'export const v6 = 6;',
    'export const v7 = 7;',
    'export const v8 = 8;',
    'export const v9 = 9;',
    'export const v10 = 10;',
  ].join('\n');

  const measuredReport = ForensicDissector.analyze({
    runId: 'run-sqale-1',
    softwareId: 'sw-sqale',
    softwareName: 'SqaleApp',
    filesMap: { 'src/constants.ts': sourceFile },
    findings: [makeMinimalFinding({ remediationEffortMinutes: 45 })],
    coverage: { ct: 8, cf: 6, lc: 80, b: 10, el: 100 },
  });

  assert.equal(measuredReport.duplicationAndDebt.totalLoc, 10);
  assert.equal(measuredReport.duplicationAndDebt.commentLines, 2);
  assert.equal(measuredReport.duplicationAndDebt.commentLinesDensity, 16.67);
  assert.equal(measuredReport.duplicationAndDebt.sqaleDebtMinutes, 45);
  assert.equal(measuredReport.duplicationAndDebt.sqaleDebtRatio, 15);
  assert.equal(measuredReport.duplicationAndDebt.sqaleRating, 'C');

  // Combined coverage = (8 + 6 + 80) / (2 * 10 + 100) = 94 / 120 = 78.33%
  assert.equal(measuredReport.duplicationAndDebt.combinedCoverage.status, 'MEASURED');
  assert.equal(measuredReport.duplicationAndDebt.combinedCoverage.combinedCoveragePercent, 78.33);

  // Absent coverage must honestly report NOT_MEASURED (never fabricate)
  const unmeasuredReport = ForensicDissector.analyze({
    runId: 'run-sqale-2',
    softwareId: 'sw-sqale',
    softwareName: 'SqaleApp',
    filesMap: { 'src/constants.ts': sourceFile },
  });
  assert.equal(unmeasuredReport.duplicationAndDebt.combinedCoverage.status, 'NOT_MEASURED');
  assert.equal(unmeasuredReport.duplicationAndDebt.combinedCoverage.combinedCoveragePercent, null);
});

test('M5.4: classifies DIRECT_REACHABLE, IMPORTED, and TRANSITIVE_UNREACHED CVEs and respects offline KEV catalog state', () => {
  const filesMap: Record<string, string> = {
    'src/httpClient.ts': [
      `import axios from 'axios';`,
      `import _ from 'lodash';`,
      `export async function fetchStatus(url: string) {`,
      `  return axios.get(url);`,
      `}`,
      `export const keepRef = Boolean(_);`,
    ].join('\n'),
  };

  const scaFindings: ForensicScaInputItem[] = [
    {
      cveId: 'CVE-2024-39338',
      packageName: 'axios',
      installedVersion: '1.6.0',
      severity: 'HIGH',
      cvssScore: 7.5,
      epssScore: 0.42,
      fixedVersion: '1.7.4',
      sourceTool: 'Grype',
    },
    {
      cveId: 'CVE-2021-23337',
      packageName: 'lodash',
      installedVersion: '4.17.20',
      severity: 'HIGH',
      cvssScore: 7.2,
      epssScore: 0.31,
      fixedVersion: '4.17.21',
      sourceTool: 'OSV-Scanner',
    },
    {
      cveId: 'CVE-2022-25883',
      packageName: 'semver',
      installedVersion: '5.7.1',
      severity: 'MEDIUM',
      cvssScore: 5.3,
      epssScore: 0.05,
      fixedVersion: '7.5.2',
      sourceTool: 'Grype',
    },
  ];

  // Without KEV catalog file -> explicit KEV_DB_NOT_LOADED
  const missingKevPath = path.join(os.tmpdir(), `winhood-missing-kev-${Date.now()}.json`);
  const reportWithoutKev = ForensicDissector.analyze({
    runId: 'run-sca-1',
    softwareId: 'sw-sca',
    softwareName: 'ScaApp',
    filesMap,
    scaFindings,
    kevCatalogPath: missingKevPath,
  });

  const byCve = new Map(reportWithoutKev.scaReachability.items.map((item) => [item.cveId, item]));
  assert.equal(byCve.get('CVE-2024-39338')?.reachability, 'DIRECT_REACHABLE');
  assert.ok((byCve.get('CVE-2024-39338')?.callSites.length || 0) >= 1);
  assert.equal(byCve.get('CVE-2021-23337')?.reachability, 'IMPORTED');
  assert.equal(byCve.get('CVE-2022-25883')?.reachability, 'TRANSITIVE_UNREACHED');

  assert.equal(reportWithoutKev.scaReachability.summary.directReachableCount, 1);
  assert.equal(reportWithoutKev.scaReachability.summary.importedCount, 1);
  assert.equal(reportWithoutKev.scaReachability.summary.transitiveUnreachedCount, 1);
  assert.equal(reportWithoutKev.scaReachability.kevCatalogStatus, 'KEV_DB_NOT_LOADED');
  assert.equal(byCve.get('CVE-2024-39338')?.cisaKev, null);

  // With valid offline KEV catalog file -> LOADED_OFFLINE and accurate hit detection
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-kev-'));
  const kevPath = path.join(tmpDir, 'cisa-kev-subset.json');
  try {
    fs.writeFileSync(
      kevPath,
      JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2024-39338' }] }),
      'utf8'
    );
    const reportWithKev = ForensicDissector.analyze({
      runId: 'run-sca-2',
      softwareId: 'sw-sca',
      softwareName: 'ScaApp',
      filesMap,
      scaFindings,
      kevCatalogPath: kevPath,
    });
    const byCveKev = new Map(reportWithKev.scaReachability.items.map((item) => [item.cveId, item]));
    assert.equal(reportWithKev.scaReachability.kevCatalogStatus, 'LOADED');
    assert.equal(reportWithKev.scaReachability.summary.kevConfirmedCount, 1);
    assert.equal(byCveKev.get('CVE-2024-39338')?.cisaKev, true);
    assert.equal(byCveKev.get('CVE-2021-23337')?.cisaKev, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('M5.5: maps attack surface entrypoints, critical sinks, and deterministic SHA-256 custody digest', () => {
  const filesMap: Record<string, string> = {
    'src/routes/users.ts': [
      `import express from 'express';`,
      `import { execSync } from 'node:child_process';`,
      `const app = express();`,
      `app.get('/api/users/:id', (req, res) => {`,
      `  const cmd = req.params.id;`,
      `  const out = execSync('id ' + cmd);`,
      `  res.send(out.toString());`,
      `});`,
    ].join('\n'),
  };

  const first = ForensicDissector.analyze({
    runId: 'run-det-1',
    softwareId: 'sw-det',
    softwareName: 'DetApp',
    filesMap,
  });
  const second = ForensicDissector.analyze({
    runId: 'run-det-1',
    softwareId: 'sw-det',
    softwareName: 'DetApp',
    filesMap,
  });

  assert.equal(
    first.custodyDigest.forensicReportSha256,
    second.custodyDigest.forensicReportSha256,
    'Consecutive runs on identical snapshot must yield bit-for-bit identical forensicReportSha256'
  );
  assert.match(first.custodyDigest.forensicReportSha256, /^[a-f0-9]{64}$/);
  assert.ok(first.attackSurface.summary.entrypointsCount >= 1, 'Expected Express HTTP route entrypoint');
  assert.ok(first.attackSurface.summary.criticalSinksCount >= 1, 'Expected shell/process critical sink');

  const mutated = ForensicDissector.analyze({
    runId: 'run-det-1',
    softwareId: 'sw-det',
    softwareName: 'DetApp',
    filesMap: {
      'src/routes/users.ts': `${filesMap['src/routes/users.ts']}\n// mutated`,
    },
  });
  assert.notEqual(
    first.custodyDigest.forensicReportSha256,
    mutated.custodyDigest.forensicReportSha256,
    'Any source mutation must alter forensicReportSha256'
  );
});

test('M5.6: orchestrator attaches forensicDissection and SqliteDatabaseAdapter persists/reloads forensic_dissections', () => {
  const swFiles: Record<string, string> = {
    'src/index.ts': `import { helper } from './helper';\nexport function main(input: string) { return helper(input); }\n`,
    'src/helper.ts': `export function helper(val: string) { return val.trim(); }\n`,
  };
  const inventory = buildTechnicalInventory(swFiles, '/isolated/sw-forensic-orch');
  const sw: Software = {
    id: 'sw-forensic-orch',
    projectId: 'proj-forensic',
    name: 'ForensicSample',
    version: '1.0.0',
    category: 'CLI',
    vendor: 'WinHood',
    description: 'Sample fixture for M5 forensic orchestration test',
    languages: ['TypeScript'],
    architecture: 'Modular',
    operatingSystem: 'Linux',
    distributionModel: 'CLI',
    licenseType: 'MIT',
    officialUrl: 'https://example.invalid/forensic-sample',
    repositoryUrl: 'https://example.invalid/forensic-sample.git',
    documentationUrl: 'https://example.invalid/docs',
    owner: 'local-operator',
    notes: '',
    sourceType: 'LOCAL_UPLOAD',
    commitHash: 'abc1234567890def',
    packageSha256: inventory.packageSha256,
    createdAt: '2026-01-01T00:00:00.000Z',
    inventory,
    sourceFilesContent: swFiles,
  };

  const run = executeBenchmarkRunOrchestration({
    projectId: 'proj-forensic',
    projectName: 'Forensic Project',
    profileName: 'Default Profile',
    softwares: [sw],
    weights: { ...DEFAULT_CATEGORY_WEIGHTS },
    enablePenaltyCaps: true,
    equivalenceEnvironment: {
      cpuCoresLimit: 4,
      memoryMbLimit: 4096,
      osTarget: 'Linux',
      workloadConcurrency: 2,
    },
    deterministicTimestamp: '2026-01-01T00:00:00.000Z',
  });

  assert.ok(run.forensicDissection, 'BenchmarkRun must include forensicDissection');
  assert.ok(
    run.forensicDissectionsBySoftware?.[sw.id],
    'BenchmarkRun must include forensicDissectionsBySoftware[sw.id]'
  );
  assert.match(run.forensicDissection.custodyDigest.forensicReportSha256, /^[a-f0-9]{64}$/);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-fdis-sqlite-'));
  try {
    const adapter = SqliteDatabaseAdapter.getOrCreate(tmpDir);
    adapter.saveFullWorkspaceState({
      projects: [
        {
          id: 'proj-forensic',
          name: 'Forensic Project',
          createdAt: '2026-01-01T00:00:00.000Z',
          updatedAt: '2026-01-01T00:00:00.000Z',
        },
      ],
      softwares: [sw],
      runs: [run],
      auditLogs: [],
    });

    const loaded = adapter.getForensicDissectionByRunId(run.id, sw.id);
    assert.ok(loaded.primary, 'SQLite forensic_dissections must persist and return report by runId');
    assert.equal(
      loaded.primary.custodyDigest.forensicReportSha256,
      run.forensicDissection.custodyDigest.forensicReportSha256
    );
    assert.equal(loaded.summariesBySoftware[sw.id]?.softwareName, 'ForensicSample');
    adapter.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
