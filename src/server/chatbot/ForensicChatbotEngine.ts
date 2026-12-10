import type {
  BenchmarkRun,
  NormalizedFinding,
  SeverityLevel,
  SoftwareScoreCard,
} from '../../types/benchmark';
import type { ForensicDissectionReport } from '../../types/forensic';
import type { OllamaActionMode } from '../routes/ollamaTranslatorRoutes';

export type ForensicChatIntent =
  | 'overview'
  | 'priorities'
  | 'findings_filter'
  | 'taint'
  | 'takeover'
  | 'sca'
  | 'hotspots'
  | 'deep_request';

export interface ForensicChatbotInput {
  message: string;
  run: BenchmarkRun | null;
  softwareId?: string;
  findingId?: string;
  dissection: ForensicDissectionReport | null;
  hotspotsCount: number;
}

export interface ForensicChatbotOutput {
  reply: string;
  intent: ForensicChatIntent;
  suggestedFollowUps: string[];
  shouldOfferDeepOllama: boolean;
  recommendedActionMode: OllamaActionMode;
  deepOllamaPrompt: string;
  nonNormativeBadge: string;
  readOnlyEnforced: true;
}

export const CHATBOT_NON_NORMATIVE_BADGE =
  'Assistente Forense Instantâneo (não normativo · somente leitura)';

const SEVERITY_WEIGHT: Record<SeverityLevel, number> = {
  BLOCKER: 6,
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

const DEEP_REQUEST_KEYWORDS = [
  'diff',
  'codefix',
  'reescrev',
  'refator',
  'teste unitario',
  'tp/tn',
  'gerar script',
  'ai studio',
  'cursor',
  'claude code',
];

const TAKEOVER_KEYWORDS = [
  'endereco livre',
  'enderecos livres',
  'takeover',
  'repojack',
  'docker',
  'sha256',
  'curl',
  'registro',
];

const TAINT_KEYWORDS = [
  'taint',
  'fluxo',
  'source',
  'sink',
  'propagator',
  'injecao',
  'sqli',
  'xss',
  'rce',
];

const SCA_KEYWORDS = [
  'sca',
  'dependencia',
  'biblioteca',
  'pacote',
  'cve',
  'transitiv',
];

const HOTSPOT_KEYWORDS = ['hotspot', 'to_review', 'triagem'];

const PRIORITIES_KEYWORDS = [
  'primeiro',
  'prioridade',
  'comeco',
  'comecar',
  'plano',
  'subir nota',
  'o que fazer',
  'resolver',
];

const FINDINGS_FILTER_KEYWORDS = [
  'critico',
  'critical',
  'alto',
  'high',
  'seguranca',
  'security',
  'bug',
  'reliability',
  'arquivo',
  '.ts',
  '.tsx',
  '.js',
  '.py',
];

const FINDING_FOCUS_PHRASES = [
  'esse achado',
  'esse erro',
  'explica isso',
  'foco',
];

export function normalizePortugueseText(raw: string): string {
  return String(raw || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();
}

function includesAnyKeyword(text: string, keywords: ReadonlyArray<string>): boolean {
  for (const kw of keywords) {
    if (text.includes(kw)) return true;
  }
  return false;
}

export function detectForensicChatIntent(normalizedMsg: string): ForensicChatIntent {
  if (includesAnyKeyword(normalizedMsg, DEEP_REQUEST_KEYWORDS)) return 'deep_request';
  if (includesAnyKeyword(normalizedMsg, TAKEOVER_KEYWORDS)) return 'takeover';
  if (includesAnyKeyword(normalizedMsg, TAINT_KEYWORDS)) return 'taint';
  if (includesAnyKeyword(normalizedMsg, SCA_KEYWORDS)) return 'sca';
  if (includesAnyKeyword(normalizedMsg, HOTSPOT_KEYWORDS)) return 'hotspots';
  if (includesAnyKeyword(normalizedMsg, PRIORITIES_KEYWORDS)) return 'priorities';
  if (
    includesAnyKeyword(normalizedMsg, FINDINGS_FILTER_KEYWORDS) ||
    /\bs\d{3,5}\b/.test(normalizedMsg)
  ) {
    return 'findings_filter';
  }
  return 'overview';
}

function resolveSoftwareContext(
  run: BenchmarkRun,
  softwareId?: string
): {
  resolvedSoftwareId: string;
  scoreCard: SoftwareScoreCard | null;
  findings: NormalizedFinding[];
} {
  const effectiveSwId =
    softwareId && run.scoreCards.some((c) => c.softwareId === softwareId)
      ? softwareId
      : softwareId || run.winnerSoftwareId || run.scoreCards[0]?.softwareId || '';

  const scoreCard =
    run.scoreCards.find((c) => c.softwareId === effectiveSwId) ||
    run.scoreCards[0] ||
    null;

  const findings = effectiveSwId
    ? run.findings.filter((f) => f.softwareId === effectiveSwId)
    : run.findings;

  return {
    resolvedSoftwareId: effectiveSwId,
    scoreCard,
    findings,
  };
}

function countBySeverity(findings: ReadonlyArray<NormalizedFinding>): Record<SeverityLevel, number> {
  const counts: Record<SeverityLevel, number> = {
    BLOCKER: 0,
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }
  return counts;
}

function isKillSwitchOrTakeoverFinding(
  f: NormalizedFinding,
  scoreCard: SoftwareScoreCard | null
): boolean {
  const rule = (f.ruleId || f.originalRuleId || '').toLowerCase();
  if (rule.includes('takeover') || rule.includes('dangling') || f.category === 'SECRETS') {
    return true;
  }
  if (!scoreCard || !Array.isArray(scoreCard.penaltyCapsTriggered) || scoreCard.penaltyCapsTriggered.length === 0) {
    return false;
  }
  return (
    (f.severity === 'BLOCKER' || f.severity === 'CRITICAL') &&
    (f.category === 'SAST' || f.category === 'SCA')
  );
}

function sortFindingsByPriority(
  findings: ReadonlyArray<NormalizedFinding>,
  scoreCard: SoftwareScoreCard | null
): NormalizedFinding[] {
  return [...findings].sort((a, b) => {
    const aBoost = isKillSwitchOrTakeoverFinding(a, scoreCard) ? 10 : 0;
    const bBoost = isKillSwitchOrTakeoverFinding(b, scoreCard) ? 10 : 0;
    const diff = SEVERITY_WEIGHT[b.severity] + bBoost - (SEVERITY_WEIGHT[a.severity] + aBoost);
    if (diff !== 0) return diff;
    return (a.filePath || '').localeCompare(b.filePath || '');
  });
}

function formatFocusedFindingReply(finding: NormalizedFinding): string {
  const rule = finding.ruleId || finding.originalRuleId || finding.category;
  const action = finding.remediation || finding.description || 'Revisar e aplicar validação/correção segura.';
  return [
    `**Foco no Achado Selecionado:** \`${rule}\` ([${finding.severity}])`,
    `- **Título:** ${finding.title}`,
    `- **Localização:** \`${finding.filePath}:${finding.lineNumber || 1}\``,
    `- **Categoria / CWE:** ${finding.category} · ${finding.cwe || 'CWE-N/A'}`,
    `- **Impacto:** ${finding.evaluationImpactSummary || finding.whyItIsAnIssue || finding.description}`,
    `- **Próximo passo recomendado:** ${action}`,
  ].join('\n');
}

function extractDissectionOverviewMetrics(dissection: ForensicDissectionReport | null): {
  taintCount: number;
  freeTakeover: number;
  missingDigests: number;
} {
  if (!dissection) {
    return { taintCount: 0, freeTakeover: 0, missingDigests: 0 };
  }
  const taintCount = dissection.attackSurface?.summary?.confirmedPathsCount ?? 0;
  const supply = dissection.supplyChainDestinations?.summary;
  const freeTakeover = supply?.unregisteredFreeForTakeoverCount ?? 0;
  const missingDigests = supply?.missingIntegrityDigestCount ?? 0;
  return { taintCount, freeTakeover, missingDigests };
}

function formatKillSwitchesSummary(scoreCard: SoftwareScoreCard | null): string {
  const caps = scoreCard?.penaltyCapsTriggered ?? [];
  if (caps.length === 0) {
    return '- **Kill Switches:** nenhum cap punitivo acionado.';
  }
  const topReasons = caps
    .slice(0, 3)
    .map((c) => c.reason || c.ruleId)
    .join('; ');
  return `- **Kill Switches acionados (${caps.length}):** ${topReasons}`;
}

function buildOverviewReply(
  run: BenchmarkRun,
  scoreCard: SoftwareScoreCard | null,
  findings: NormalizedFinding[],
  dissection: ForensicDissectionReport | null,
  hotspotsCount: number
): string {
  const swName = scoreCard?.softwareName || dissection?.softwareName || run.projectName;
  const overall = scoreCard ? `${scoreCard.groupedScores.overallScore.toFixed(2)} / 5.00` : 'N/A';
  const qgStatus = run.qualityGate?.status || 'NOT_EVALUATED';
  const counts = countBySeverity(findings);
  const { taintCount, freeTakeover, missingDigests } = extractDissectionOverviewMetrics(dissection);
  const capsLine = formatKillSwitchesSummary(scoreCard);
  const blockerPart = counts.BLOCKER > 0 ? `${counts.BLOCKER} BLOCKER · ` : '';

  return [
    `**Resumo Forense Instantâneo — ${swName}**`,
    `- **Nota Geral:** ${overall} · **Quality Gate:** ${qgStatus}`,
    capsLine,
    `- **Achados (${findings.length}):** ${blockerPart}${counts.CRITICAL} CRITICAL · ${counts.HIGH} HIGH · ${counts.MEDIUM} MEDIUM · ${counts.LOW} LOW`,
    `- **Fluxos Taint Confirmados:** ${taintCount} · **Security Hotspots:** ${hotspotsCount}`,
    `- **Supply Chain / Endereços Livres:** ${freeTakeover} livre(s) p/ takeover · ${missingDigests} destino(s) sem digest \`@sha256\``,
  ].join('\n');
}

function buildPrioritiesReply(
  scoreCard: SoftwareScoreCard | null,
  findings: NormalizedFinding[]
): string {
  const prioritized = sortFindingsByPriority(findings, scoreCard).slice(0, 5);
  if (prioritized.length === 0) {
    return 'Nenhum achado pendente foi encontrado neste software. O Quality Gate não possui bloqueadores imediatos.';
  }

  const lines = prioritized.map((f, idx) => {
    const rule = f.ruleId || f.originalRuleId || f.category;
    const tag = isKillSwitchOrTakeoverFinding(f, scoreCard) ? ' [PRIORIDADE MÁXIMA]' : '';
    const nextStep = f.remediation || f.description;
    return `${idx + 1}. **[${f.severity}]${tag}** \`${rule}\` em \`${f.filePath}:${f.lineNumber || 1}\` — ${f.title}\n   ↳ *Próximo passo:* ${nextStep}`;
  });

  return [
    `**Top ${prioritized.length} Prioridades para Corrigir Primeiro:**`,
    ...lines,
    '',
    'Se quiser gerar um diff unificado (CodeFix) ou um Script p/ Agente para esses itens, clique em **"Aprofundar com Ollama (2º plano)"**.',
  ].join('\n');
}

const LEADING_TOKEN_PUNCT = new Set(['`', "'", '"', '(', '[', '{']);
const TRAILING_TOKEN_PUNCT = new Set(['`', "'", '"', '.', ',', ':', ';', '!', '?', ')', ']', '}']);

function stripTokenEdgePunctuation(token: string): string {
  let start = 0;
  let end = token.length;
  while (start < end && LEADING_TOKEN_PUNCT.has(token[start] || '')) {
    start += 1;
  }
  while (end > start && TRAILING_TOKEN_PUNCT.has(token[end - 1] || '')) {
    end -= 1;
  }
  return token.slice(start, end);
}

function extractRequestedFileToken(normalizedMsg: string): string | null {
  const tokens = normalizedMsg.split(/\s+/);
  for (const tok of tokens) {
    const cleaned = stripTokenEdgePunctuation(tok);
    if (
      cleaned.endsWith('.ts') ||
      cleaned.endsWith('.tsx') ||
      cleaned.endsWith('.js') ||
      cleaned.endsWith('.jsx') ||
      cleaned.endsWith('.py') ||
      cleaned.endsWith('.go') ||
      cleaned.endsWith('.java')
    ) {
      return cleaned;
    }
  }
  return null;
}

function filterFindingsByMessage(
  findings: NormalizedFinding[],
  normalizedMsg: string
): { matched: NormalizedFinding[]; filterSummary: string } {
  const ruleMatch = normalizedMsg.match(/\b(s\d{3,5})\b/);
  const fileToken = extractRequestedFileToken(normalizedMsg);
  const wantsCritical = normalizedMsg.includes('critico') || normalizedMsg.includes('critical');
  const wantsHigh = normalizedMsg.includes('alto') || normalizedMsg.includes('high');
  const wantsSecurity = normalizedMsg.includes('seguranca') || normalizedMsg.includes('security');
  const wantsReliability = normalizedMsg.includes('bug') || normalizedMsg.includes('reliability');

  const filtersApplied: string[] = [];
  let subset = [...findings];

  if (ruleMatch) {
    const targetRule = ruleMatch[1]!;
    filtersApplied.push(`regra ${targetRule.toUpperCase()}`);
    subset = subset.filter((f) =>
      `${f.ruleId || ''} ${f.originalRuleId || ''}`.toLowerCase().includes(targetRule)
    );
  }
  if (fileToken) {
    filtersApplied.push(`arquivo "${fileToken}"`);
    subset = subset.filter((f) => f.filePath.toLowerCase().includes(fileToken));
  }
  if (wantsCritical && !wantsHigh) {
    filtersApplied.push('severidade CRITICAL');
    subset = subset.filter((f) => f.severity === 'CRITICAL');
  } else if (wantsHigh && !wantsCritical) {
    filtersApplied.push('severidade HIGH');
    subset = subset.filter((f) => f.severity === 'HIGH');
  } else if (wantsCritical && wantsHigh) {
    filtersApplied.push('severidades CRITICAL/HIGH');
    subset = subset.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  }
  if (wantsSecurity) {
    filtersApplied.push('segurança (SAST/SECRETS/SCA/IAC)');
    subset = subset.filter((f) =>
      f.category === 'SAST' ||
      f.category === 'SECRETS' ||
      f.category === 'SCA' ||
      f.category === 'IAC'
    );
  }
  if (wantsReliability) {
    filtersApplied.push('confiabilidade/bugs');
    subset = subset.filter(
      (f) =>
        f.category === 'CODE_QUALITY' ||
        (f.mqrImpacts || []).some((m) => m.softwareQuality === 'RELIABILITY')
    );
  }

  if (subset.length === 0 && filtersApplied.length > 0) {
    return {
      matched: [],
      filterSummary: filtersApplied.join(' + '),
    };
  }

  return {
    matched: sortFindingsByPriority(subset, null),
    filterSummary: filtersApplied.join(' + ') || 'mais severos',
  };
}

function buildFindingsFilterReply(
  findings: NormalizedFinding[],
  normalizedMsg: string
): string {
  const { matched, filterSummary } = filterFindingsByMessage(findings, normalizedMsg);
  if (matched.length === 0) {
    const fallbackTop = sortFindingsByPriority(findings, null).slice(0, 5);
    if (fallbackTop.length === 0) {
      return `Nenhum achado encontrado para o filtro (${filterSummary}) e a execução não possui achados ativos.`;
    }
    const fallbackLines = fallbackTop.map(
      (f) =>
        `- [${f.severity}] \`${f.ruleId || f.originalRuleId}\` em \`${f.filePath}:${f.lineNumber || 1}\` — ${f.title} (${f.cwe || 'CWE-N/A'})`
    );
    return [
      `Nenhum achado correspondeu exatamente ao filtro **${filterSummary}**.`,
      `Exibindo os **${fallbackTop.length} achados mais severos** disponíveis:`,
      ...fallbackLines,
    ].join('\n');
  }

  const displayed = matched.slice(0, 6);
  const lines = displayed.map(
    (f) =>
      `- **[${f.severity}]** \`${f.ruleId || f.originalRuleId}\` em \`${f.filePath}:${f.lineNumber || 1}\` — ${f.title} (${f.cwe || 'CWE-N/A'})`
  );

  return [
    `**Achados Filtrados (${filterSummary}) — ${matched.length} encontrado(s) (mostrando ${displayed.length}):**`,
    ...lines,
  ].join('\n');
}

function buildTaintReply(dissection: ForensicDissectionReport | null): string {
  const atk = dissection?.attackSurface;
  if (!atk || atk.confirmedPaths.length === 0) {
    const entryCount = atk?.summary.entrypointsCount ?? 0;
    const sinkCount = atk?.summary.criticalSinksCount ?? 0;
    return `Nenhum fluxo Taint confirmado (Source → Propagator → Sink) neste software (${entryCount} entrypoints e ${sinkCount} sinks mapeados).`;
  }

  const topPaths = atk.confirmedPaths.slice(0, 4).map(
    (p, idx) =>
      `${idx + 1}. **[${p.severity}]** \`${p.ruleId}\` (${p.cwe || 'CWE-N/A'}): \`${p.entrypointFile}:${p.entrypointLine}\` (${p.entrypointLabel}) → \`${p.sinkFile}:${p.sinkLine}\` (${p.sinkLabel})`
  );

  return [
    `**Fluxos Taint Confirmados:** ${atk.summary.confirmedPathsCount} caminho(s) ativo(s) (${atk.summary.entrypointsCount} entrypoints · ${atk.summary.criticalSinksCount} sinks críticos)`,
    ...topPaths,
    '',
    'Aplique sanitização/parametrização imediatamente antes de cada Sink listado ou peça o patch detalhado ao Ollama em 2º plano.',
  ].join('\n');
}

function buildTakeoverReply(dissection: ForensicDissectionReport | null): string {
  const section = dissection?.supplyChainDestinations;
  if (!section || section.items.length === 0) {
    return 'Nenhuma referência externa (imagem Docker, script remoto, repositório Git ou pacote) foi identificada nesta execução.';
  }

  const risky = section.items.filter(
    (item) =>
      item.registrationState === 'UNREGISTERED_FREE_FOR_TAKEOVER' || !item.hasIntegrityDigest
  );
  const sample = (risky.length > 0 ? risky : section.items).slice(0, 5);

  const lines = sample.map(
    (item) =>
      `- **[${item.registrationState}]** \`${item.kind}\` → \`${item.normalizedTarget}\` em \`${item.filePath}:${item.lineNumber}\` (digest \`@sha256\`: ${item.hasIntegrityDigest ? 'sim' : 'NÃO'})`
  );

  return [
    `**Auditoria de Endereços Livres & Supply Chain Takeover:**`,
    `- **Destinos totais:** ${section.summary.totalDestinations} · **Livres p/ sequestro:** ${section.summary.unregisteredFreeForTakeoverCount} · **Sem digest imutável:** ${section.summary.missingIntegrityDigestCount}`,
    ...lines,
  ].join('\n');
}

function buildScaReply(dissection: ForensicDissectionReport | null): string {
  const sca = dissection?.scaReachability;
  if (!sca || sca.summary.totalCves === 0) {
    return 'Nenhuma vulnerabilidade SCA/CVE foi associada a dependências nesta execução.';
  }

  const topItems = sca.items.slice(0, 5).map(
    (c) =>
      `- **[${c.reachability}]** \`${c.cveId}\` em \`${c.packageName}@${c.installedVersion}\` (${c.severity}${c.cisaKev ? ' · CISA KEV' : ''})${c.fixedVersion ? ` → atualizar para \`${c.fixedVersion}\`` : ''}`
  );

  return [
    `**Reachability de Dependências (SCA):** ${sca.summary.totalCves} CVE(s) mapeada(s)`,
    `- **Alcançáveis diretas:** ${sca.summary.directReachableCount} · **Importadas:** ${sca.summary.importedCount} · **Transitivas não alcançadas:** ${sca.summary.transitiveUnreachedCount} · **CISA KEV:** ${sca.summary.kevConfirmedCount}`,
    ...topItems,
  ].join('\n');
}

function buildHotspotsReply(
  findings: NormalizedFinding[],
  hotspotsCount: number
): string {
  const hotspots = findings.filter(
    (f) => f.issueKind === 'SECURITY_HOTSPOT' || f.hotspotReviewStatus !== undefined
  );
  const pending = hotspots.filter((h) => !h.hotspotReviewStatus || h.hotspotReviewStatus === 'TO_REVIEW');
  if (hotspots.length === 0 && hotspotsCount === 0) {
    return 'Não há Security Hotspots pendentes de revisão humana nesta execução.';
  }

  const sample = (pending.length > 0 ? pending : hotspots).slice(0, 5).map(
    (h) =>
      `- **[${h.hotspotReviewStatus || 'TO_REVIEW'}]** \`${h.ruleId || h.originalRuleId}\` em \`${h.filePath}:${h.lineNumber || 1}\` — ${h.title}`
  );

  return [
    `**Fila de Triagem de Security Hotspots:** ${hotspots.length || hotspotsCount} total (${pending.length} aguardando revisão \`TO_REVIEW\`)`,
    ...sample,
    '',
    'Revise cada ponto sensível no painel **Raio-X Forense** classificando como `SAFE`, `FIXED` ou `ACKNOWLEDGED`.',
  ].join('\n');
}

function resolveDeepActionMode(normalizedMsg: string): OllamaActionMode {
  if (normalizedMsg.includes('teste') || normalizedMsg.includes('tp/tn')) return 'tests';
  if (
    normalizedMsg.includes('gerar script') ||
    normalizedMsg.includes('ai studio') ||
    normalizedMsg.includes('cursor') ||
    normalizedMsg.includes('claude code')
  ) {
    return 'agent_script';
  }
  if (
    normalizedMsg.includes('diff') ||
    normalizedMsg.includes('codefix') ||
    normalizedMsg.includes('reescrev') ||
    normalizedMsg.includes('refator')
  ) {
    return 'codefix';
  }
  return 'free_chat';
}

function buildDeepRequestReply(
  scoreCard: SoftwareScoreCard | null,
  findings: NormalizedFinding[],
  actionMode: OllamaActionMode,
  focusedFinding: NormalizedFinding | null
): string {
  const targets = focusedFinding
    ? [focusedFinding]
    : sortFindingsByPriority(findings, scoreCard).slice(0, 3);

  const modeLabel: Record<OllamaActionMode, string> = {
    codefix: 'AI CodeFix (Patch Diff)',
    tests: 'Geração de Testes TP/TN',
    agent_script: 'Script Estruturado p/ Agente',
    taint: 'Explicação de Fluxo Taint',
    hotspots: 'Triagem de Hotspots',
    plan: 'Plano Executivo de Remediação',
    takeover: 'Mitigação de Endereços Livres / Takeover',
    free_chat: 'Análise Profunda Assistida',
  };

  const targetLines = targets.map(
    (f) => `- [${f.severity}] \`${f.ruleId || f.originalRuleId}\` em \`${f.filePath}:${f.lineNumber || 1}\` — ${f.title}`
  );

  return [
    `**Solicitação Profunda Identificada (${modeLabel[actionMode]})**`,
    'Preparei o escopo exato para o **Ollama processar em 2º plano** sem travar nossa conversa:',
    ...(targetLines.length > 0 ? targetLines : ['- Escopo geral da execução atual.']),
    '',
    'Você pode continuar perguntando aqui enquanto o modelo local gera o código/script em segundo plano.',
  ].join('\n');
}

function getSuggestedFollowUps(intent: ForensicChatIntent): string[] {
  switch (intent) {
    case 'priorities':
      return [
        'Gerar diff CodeFix para o achado mais crítico',
        'Quais são os fluxos Taint confirmados?',
        'Tem algum endereço livre ou risco de takeover?',
      ];
    case 'findings_filter':
      return [
        'O que devo corrigir primeiro?',
        'Gerar teste unitário TP/TN para os achados críticos',
        'Como está o Quality Gate no resumo geral?',
      ];
    case 'taint':
      return [
        'Gerar diff CodeFix para sanitizar o fluxo Taint',
        'Quais são os achados críticos?',
        'O que devo corrigir primeiro?',
      ];
    case 'takeover':
      return [
        'Gerar script para fixar digests @sha256',
        'O que devo corrigir primeiro?',
        'Quais CVEs SCA são alcançáveis diretamente?',
      ];
    case 'sca':
      return [
        'O que devo corrigir primeiro?',
        'Tem algum endereço livre ou risco de takeover?',
        'Quais Security Hotspots precisam de triagem?',
      ];
    case 'hotspots':
      return [
        'O que devo corrigir primeiro?',
        'Quais são os achados críticos?',
        'Quais são os fluxos Taint confirmados?',
      ];
    case 'deep_request':
      return [
        'Qual é o resumo geral do Quality Gate?',
        'Quais são os achados críticos?',
        'Tem algum endereço livre ou risco de takeover?',
      ];
    case 'overview':
    default:
      return [
        'O que devo corrigir primeiro?',
        'Quais são os achados críticos?',
        'Tem algum endereço livre ou risco de takeover?',
      ];
  }
}

export function generateInstantChatbotReply(
  input: ForensicChatbotInput
): ForensicChatbotOutput {
  const { message, run, softwareId, findingId, dissection, hotspotsCount } = input;
  const normalizedMsg = normalizePortugueseText(message);
  const intent = detectForensicChatIntent(normalizedMsg);

  if (!run) {
    return {
      reply:
        'Nenhuma execução de benchmarking (`BenchmarkRun`) está carregada no momento. Execute primeiro uma análise no **Dashboard** ou **Benchmark Wizard** para que eu possa priorizar achados, fluxos Taint, SCA e endereços livres.',
      intent: 'overview',
      suggestedFollowUps: [
        'Como funciona o modelo MQR e Quality Gate?',
        'O que o Raio-X Forense analisa?',
        'Como baixar um modelo local no Ollama?',
      ],
      shouldOfferDeepOllama: false,
      recommendedActionMode: 'free_chat',
      deepOllamaPrompt: String(message || '').trim() || 'Resumo geral da arquitetura de auditoria WinHood.',
      nonNormativeBadge: CHATBOT_NON_NORMATIVE_BADGE,
      readOnlyEnforced: true,
    };
  }

  const { scoreCard, findings } = resolveSoftwareContext(run, softwareId);
  const focusedFinding = findingId
    ? findings.find((f) => f.id === findingId) || run.findings.find((f) => f.id === findingId) || null
    : null;

  const isAskingAboutFocusedFinding =
    focusedFinding !== null && includesAnyKeyword(normalizedMsg, FINDING_FOCUS_PHRASES);

  if (isAskingAboutFocusedFinding && focusedFinding) {
    const mode = intent === 'deep_request' ? resolveDeepActionMode(normalizedMsg) : 'codefix';
    return {
      reply: formatFocusedFindingReply(focusedFinding),
      intent,
      suggestedFollowUps: [
        'Gerar diff CodeFix para esse achado',
        'Gerar teste unitário TP/TN para esse achado',
        'O que devo corrigir primeiro?',
      ],
      shouldOfferDeepOllama: intent === 'deep_request',
      recommendedActionMode: mode,
      deepOllamaPrompt: `Analise o achado ${focusedFinding.ruleId || focusedFinding.originalRuleId} em ${focusedFinding.filePath}:${focusedFinding.lineNumber}: ${message}`,
      nonNormativeBadge: CHATBOT_NON_NORMATIVE_BADGE,
      readOnlyEnforced: true,
    };
  }

  if (intent === 'deep_request') {
    const recommendedActionMode = resolveDeepActionMode(normalizedMsg);
    return {
      reply: buildDeepRequestReply(scoreCard, findings, recommendedActionMode, focusedFinding),
      intent,
      suggestedFollowUps: getSuggestedFollowUps(intent),
      shouldOfferDeepOllama: true,
      recommendedActionMode,
      deepOllamaPrompt: String(message || '').trim(),
      nonNormativeBadge: CHATBOT_NON_NORMATIVE_BADGE,
      readOnlyEnforced: true,
    };
  }

  const replyMap: Record<Exclude<ForensicChatIntent, 'deep_request'>, () => { text: string; action: OllamaActionMode }> = {
    overview: () => ({
      text: buildOverviewReply(run, scoreCard, findings, dissection, hotspotsCount),
      action: 'plan',
    }),
    priorities: () => ({
      text: buildPrioritiesReply(scoreCard, findings),
      action: 'codefix',
    }),
    findings_filter: () => ({
      text: buildFindingsFilterReply(findings, normalizedMsg),
      action: 'codefix',
    }),
    taint: () => ({
      text: buildTaintReply(dissection),
      action: 'taint',
    }),
    takeover: () => ({
      text: buildTakeoverReply(dissection),
      action: 'takeover',
    }),
    sca: () => ({
      text: buildScaReply(dissection),
      action: 'plan',
    }),
    hotspots: () => ({
      text: buildHotspotsReply(findings, hotspotsCount),
      action: 'hotspots',
    }),
  };

  const built = replyMap[intent]();
  return {
    reply: built.text,
    intent,
    suggestedFollowUps: getSuggestedFollowUps(intent),
    shouldOfferDeepOllama: false,
    recommendedActionMode: built.action,
    deepOllamaPrompt: String(message || '').trim() || `Aprofundar análise no modo ${built.action}.`,
    nonNormativeBadge: CHATBOT_NON_NORMATIVE_BADGE,
    readOnlyEnforced: true,
  };
}
