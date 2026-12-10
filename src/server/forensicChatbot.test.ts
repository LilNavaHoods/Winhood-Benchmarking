import test from 'node:test';
import assert from 'node:assert/strict';
import {
  detectForensicChatIntent,
  generateInstantChatbotReply,
  normalizePortugueseText,
} from './chatbot/ForensicChatbotEngine';
import type { BenchmarkRun, NormalizedFinding } from '../types/benchmark';
import type { ForensicDissectionReport } from '../types/forensic';

function createSampleRunAndDissection(): {
  run: BenchmarkRun;
  dissection: ForensicDissectionReport;
} {
  const findings = [
    {
      id: 'f-crit-sqli',
      softwareId: 'sw-alpha',
      softwareName: 'AlphaVault',
      ruleId: 'winhood:INJ-001',
      originalRuleId: 'S3649',
      category: 'SAST',
      severity: 'CRITICAL',
      issueKind: 'ISSUE',
      title: 'SQL Injection em consulta dinâmica',
      description: 'Concatenação direta de entrada não sanitizada.',
      filePath: 'src/db/repository.ts',
      lineNumber: 44,
      cwe: 'CWE-89',
      remediation: 'Use prepared statements parametrizados.',
      whyItIsAnIssue: 'Permite leitura/alteração arbitrária do banco.',
      evaluationImpactSummary: 'Aciona Kill Switch de segurança.',
      mqrImpacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
    },
    {
      id: 'f-high-takeover',
      softwareId: 'sw-alpha',
      softwareName: 'AlphaVault',
      ruleId: 'winhood:SC-TAKEOVER-001',
      originalRuleId: 'winhood:SC-TAKEOVER-001',
      category: 'IAC',
      severity: 'HIGH',
      issueKind: 'ISSUE',
      title: 'Imagem Docker sem digest @sha256 e namespace livre',
      description: 'Destino externo sujeito a Image Takeover.',
      filePath: 'Dockerfile',
      lineNumber: 3,
      cwe: 'CWE-829',
      remediation: 'Fixe a imagem por digest imutável @sha256.',
      mqrImpacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    },
    {
      id: 'f-med-hotspot',
      softwareId: 'sw-alpha',
      softwareName: 'AlphaVault',
      ruleId: 'winhood:HOT-004',
      originalRuleId: 'S5852',
      category: 'SAST',
      severity: 'MEDIUM',
      issueKind: 'SECURITY_HOTSPOT',
      hotspotReviewStatus: 'TO_REVIEW',
      title: 'Expressão regular potencialmente custosa',
      description: 'Revisar backtracking em entrada externa.',
      filePath: 'src/utils/parser.ts',
      lineNumber: 120,
      cwe: 'CWE-1333',
      remediation: 'Substituir por busca linear.',
      mqrImpacts: [{ softwareQuality: 'SECURITY', severity: 'MEDIUM' }],
    },
  ] as unknown as NormalizedFinding[];

  const run = {
    id: 'run-m10-test-001',
    projectId: 'proj-m10',
    projectName: 'AlphaVault Suite',
    profileName: 'Strict MQR',
    softwareIds: ['sw-alpha'],
    winnerSoftwareId: 'sw-alpha',
    status: 'COMPLETED',
    startedAt: '2026-04-01T10:00:00.000Z',
    completedAt: '2026-04-01T10:01:00.000Z',
    qualityGate: {
      status: 'FAILED',
      conditionsMet: 4,
      conditionsFailed: 1,
      failedMetrics: ['CRITICAL_SECURITY_FINDINGS'],
    },
    scoreCards: [
      {
        softwareId: 'sw-alpha',
        softwareName: 'AlphaVault',
        softwareVersion: '2.1.0',
        groupedScores: {
          functionalScore: 4.5,
          securityScore: 2.1,
          technicalScore: 3.4,
          performanceScore: 4.2,
          architectureScore: 4.0,
          qualityScore: 3.8,
          overallScore: 3.25,
        },
        penaltyCapsTriggered: [
          {
            ruleId: 'KILL-SQLI',
            reason: 'SQL Injection CRITICAL confirmado',
            maxAllowedScore: 2.5,
          },
        ],
      },
    ],
    findings,
    evidenceChain: [],
  } as unknown as BenchmarkRun;

  const dissection = {
    runId: run.id,
    softwareId: 'sw-alpha',
    softwareName: 'AlphaVault',
    attackSurface: {
      entrypoints: [],
      criticalSinks: [],
      confirmedPaths: [
        {
          id: 'taint-1',
          ruleId: 'winhood:INJ-001',
          title: 'SQL Injection via req.query.id',
          cwe: 'CWE-89',
          severity: 'CRITICAL',
          entrypointFile: 'src/routes/users.ts',
          entrypointLine: 18,
          entrypointLabel: 'req.query.id',
          sinkFile: 'src/db/repository.ts',
          sinkLine: 44,
          sinkLabel: 'db.query',
          snippet: 'db.query("SELECT * FROM users WHERE id=" + id)',
          steps: [],
        },
      ],
      summary: {
        entrypointsCount: 5,
        criticalSinksCount: 2,
        confirmedPathsCount: 1,
      },
    },
    scaReachability: {
      kevCatalogStatus: 'LOADED',
      kevCatalogPath: null,
      items: [
        {
          cveId: 'CVE-2025-12345',
          packageName: 'lodash',
          installedVersion: '4.17.20',
          ecosystem: 'npm',
          severity: 'HIGH',
          cvssScore: 7.5,
          epssScore: 0.42,
          reachability: 'DIRECT_REACHABLE',
          importedInFiles: ['src/utils/merge.ts'],
          callSites: [],
          cisaKev: true,
          kevStatus: 'KNOWN_EXPLOITED',
          fixedVersion: '4.17.21',
          sourceTool: 'grype',
        },
      ],
      summary: {
        totalCves: 1,
        directReachableCount: 1,
        importedCount: 0,
        transitiveUnreachedCount: 0,
        kevConfirmedCount: 1,
      },
    },
    supplyChainDestinations: {
      items: [
        {
          id: 'dest-1',
          kind: 'CONTAINER_IMAGE',
          rawReference: 'ghcr.io/abandoned-org/tool:latest',
          normalizedTarget: 'ghcr.io/abandoned-org/tool:latest',
          host: 'ghcr.io',
          namespace: 'abandoned-org',
          artifactName: 'tool',
          filePath: 'Dockerfile',
          lineNumber: 3,
          snippet: 'FROM ghcr.io/abandoned-org/tool:latest',
          hasIntegrityDigest: false,
          executionRisk: 'PULLS_IMAGE',
          registrationState: 'UNREGISTERED_FREE_FOR_TAKEOVER',
          remediation: 'Substituir por imagem oficial fixada em @sha256.',
        },
      ],
      summary: {
        totalDestinations: 1,
        unregisteredFreeForTakeoverCount: 1,
        missingIntegrityDigestCount: 1,
        registeredActiveCount: 0,
        verificationSkippedOfflineCount: 0,
      },
    },
  } as unknown as ForensicDissectionReport;

  return { run, dissection };
}

test('M10: detectForensicChatIntent classifies Portuguese queries accurately without nested regex backtracking', () => {
  assert.equal(detectForensicChatIntent(normalizePortugueseText('Como foi o Quality Gate no resumo?')), 'overview');
  assert.equal(detectForensicChatIntent(normalizePortugueseText('O que devo corrigir primeiro para subir nota?')), 'priorities');
  assert.equal(detectForensicChatIntent(normalizePortugueseText('Mostre os achados críticos em repository.ts')), 'findings_filter');
  assert.equal(detectForensicChatIntent(normalizePortugueseText('Explique os fluxos Taint de SQLi')), 'taint');
  assert.equal(detectForensicChatIntent(normalizePortugueseText('Tem algum endereço livre ou imagem Docker sem sha256?')), 'takeover');
  assert.equal(detectForensicChatIntent(normalizePortugueseText('Quais CVEs de dependência SCA são transitivas?')), 'sca');
  assert.equal(detectForensicChatIntent(normalizePortugueseText('Quais hotspots precisam de triagem?')), 'hotspots');
  assert.equal(detectForensicChatIntent(normalizePortugueseText('Gerar diff CodeFix para corrigir SQLi')), 'deep_request');
  assert.equal(detectForensicChatIntent(normalizePortugueseText('Criar teste unitário TP/TN para esse bug')), 'deep_request');
});

test('M10: generateInstantChatbotReply answers overview, priorities, findings_filter, taint, takeover, sca, hotspots, and deep_request with real data', () => {
  const { run, dissection } = createSampleRunAndDissection();

  const overview = generateInstantChatbotReply({
    message: 'Resumo geral do benchmarking',
    run,
    softwareId: 'sw-alpha',
    dissection,
    hotspotsCount: 1,
  });
  assert.equal(overview.intent, 'overview');
  assert.equal(overview.readOnlyEnforced, true);
  assert.ok(overview.suggestedFollowUps.length >= 3);
  assert.ok(overview.reply.includes('AlphaVault'));
  assert.ok(overview.reply.includes('3.25 / 5.00'));
  assert.ok(overview.reply.includes('FAILED'));
  assert.ok(overview.reply.includes('SQL Injection CRITICAL confirmado'));

  const priorities = generateInstantChatbotReply({
    message: 'O que devo corrigir primeiro?',
    run,
    softwareId: 'sw-alpha',
    dissection,
    hotspotsCount: 1,
  });
  assert.equal(priorities.intent, 'priorities');
  assert.equal(priorities.readOnlyEnforced, true);
  assert.ok(priorities.reply.includes('src/db/repository.ts:44'));
  assert.ok(priorities.reply.includes('winhood:INJ-001'));

  const filtered = generateInstantChatbotReply({
    message: 'Listar achados críticos em repository.ts',
    run,
    softwareId: 'sw-alpha',
    dissection,
    hotspotsCount: 1,
  });
  assert.equal(filtered.intent, 'findings_filter');
  assert.ok(filtered.reply.includes('src/db/repository.ts:44'));
  assert.ok(filtered.reply.includes('CWE-89'));

  const taint = generateInstantChatbotReply({
    message: 'Mostre os fluxos taint confirmados',
    run,
    softwareId: 'sw-alpha',
    dissection,
    hotspotsCount: 1,
  });
  assert.equal(taint.intent, 'taint');
  assert.ok(taint.reply.includes('src/routes/users.ts:18'));
  assert.ok(taint.reply.includes('db.query'));

  const takeover = generateInstantChatbotReply({
    message: 'Existe algum endereço livre para takeover?',
    run,
    softwareId: 'sw-alpha',
    dissection,
    hotspotsCount: 1,
  });
  assert.equal(takeover.intent, 'takeover');
  assert.ok(takeover.reply.includes('ghcr.io/abandoned-org/tool:latest'));
  assert.ok(takeover.reply.includes('UNREGISTERED_FREE_FOR_TAKEOVER'));

  const sca = generateInstantChatbotReply({
    message: 'Como está o SCA e as dependências CVE?',
    run,
    softwareId: 'sw-alpha',
    dissection,
    hotspotsCount: 1,
  });
  assert.equal(sca.intent, 'sca');
  assert.ok(sca.reply.includes('CVE-2025-12345'));
  assert.ok(sca.reply.includes('lodash@4.17.20'));

  const hotspots = generateInstantChatbotReply({
    message: 'Quais security hotspots estão em triagem?',
    run,
    softwareId: 'sw-alpha',
    dissection,
    hotspotsCount: 1,
  });
  assert.equal(hotspots.intent, 'hotspots');
  assert.ok(hotspots.reply.includes('TO_REVIEW'));
  assert.ok(hotspots.reply.includes('src/utils/parser.ts:120'));

  const deep = generateInstantChatbotReply({
    message: 'Gere um diff CodeFix para o achado mais crítico',
    run,
    softwareId: 'sw-alpha',
    dissection,
    hotspotsCount: 1,
  });
  assert.equal(deep.intent, 'deep_request');
  assert.equal(deep.shouldOfferDeepOllama, true);
  assert.equal(deep.recommendedActionMode, 'codefix');
  assert.equal(deep.readOnlyEnforced, true);
  assert.ok(deep.suggestedFollowUps.length > 0);
});

test('M10: generateInstantChatbotReply handles focused findingId queries and null run safely', () => {
  const { run, dissection } = createSampleRunAndDissection();

  const focused = generateInstantChatbotReply({
    message: 'Explica isso sobre esse achado',
    run,
    softwareId: 'sw-alpha',
    findingId: 'f-crit-sqli',
    dissection,
    hotspotsCount: 1,
  });
  assert.ok(focused.reply.includes('winhood:INJ-001'));
  assert.ok(focused.reply.includes('src/db/repository.ts:44'));
  assert.equal(focused.readOnlyEnforced, true);

  const emptyRun = generateInstantChatbotReply({
    message: 'Resumo geral',
    run: null,
    dissection: null,
    hotspotsCount: 0,
  });
  assert.equal(emptyRun.intent, 'overview');
  assert.equal(emptyRun.readOnlyEnforced, true);
  assert.equal(emptyRun.shouldOfferDeepOllama, false);
  assert.ok(emptyRun.suggestedFollowUps.length > 0);
  assert.ok(emptyRun.reply.includes('Nenhuma execução'));
});
