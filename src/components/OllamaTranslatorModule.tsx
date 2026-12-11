import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  GitBranch,
  HardDriveDownload,
  Layers,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
  X,
} from 'lucide-react';
import type { BenchmarkRun, NormalizedFinding } from '../types/benchmark';
import type {
  ForensicConfirmedTaintPath,
  ForensicDissectionReport,
} from '../types/forensic';
import { csrfFetch as fetch } from '../utils/csrfFetch';
import { WinHoodConversationalAssistantPanel } from './ai/WinHoodConversationalAssistantPanel';

type OllamaActionMode =
  | 'free_chat'
  | 'codefix'
  | 'taint'
  | 'hotspots'
  | 'tests'
  | 'plan'
  | 'agent_script'
  | 'takeover';

type TargetAgentPlatform =
  | 'Google AI Studio'
  | 'Cursor / Windsurf'
  | 'Claude Code / Codex';

type VisualizerTab = 'taint_svg' | 'risk_charts' | 'agent_script';

type ChatConversationMode = 'chatbot_fast' | 'ollama_direct';

interface BackgroundJobTracker {
  jobId: string;
  status: 'queued' | 'running' | 'completed' | 'error';
  model: string;
  actionMode: OllamaActionMode;
  promptSummary: string;
}

interface ChatbotApiResponse {
  reply: string;
  intent: string;
  suggestedFollowUps: string[];
  shouldOfferDeepOllama: boolean;
  recommendedActionMode: OllamaActionMode;
  deepOllamaPrompt: string;
  nonNormativeBadge: string;
  readOnlyEnforced: true;
}

interface OllamaJobPollResponse {
  id: string;
  status: 'queued' | 'running' | 'completed' | 'error';
  model: string;
  actionMode: OllamaActionMode;
  content: string | null;
  error: string | null;
  nonNormativeBadge?: string;
}

interface OllamaModelTag {
  name: string;
  sizeBytes?: number;
  modifiedAt?: string;
}

interface OllamaRecommendedModel {
  name: string;
  tier: 'Leve' | 'Recomendado' | 'Avançado';
  estimatedSizeGb: number;
  ramRecommendation: string;
  description: string;
}

interface OllamaPullProgressState {
  active: boolean;
  modelName: string;
  statusText: string;
  completedBytes: number;
  totalBytes: number;
  percent: number;
  error: string | null;
}

interface OllamaStatusPayload {
  reachable: boolean;
  baseUrl: string;
  models: Array<string | OllamaModelTag>;
  recommendedModels?: OllamaRecommendedModel[];
  defaultModel: string;
  readOnlyEnforced: true;
  nonNormativeBadge: string;
  reason?: string;
}

const FALLBACK_RECOMMENDED_MODELS: ReadonlyArray<OllamaRecommendedModel> = [
  {
    name: 'qwen2.5-coder:3b',
    tier: 'Leve',
    estimatedSizeGb: 2.0,
    ramRecommendation: '8 GB RAM',
    description: 'Leve (~2 GB) — ideal para PCs com 8 GB de RAM.',
  },
  {
    name: 'qwen2.5-coder:7b',
    tier: 'Recomendado',
    estimatedSizeGb: 4.7,
    ramRecommendation: '16 GB RAM',
    description: 'Recomendado (~4.7 GB) — equilíbrio entre precisão e RAM.',
  },
  {
    name: 'qwen2.5-coder:14b',
    tier: 'Avançado',
    estimatedSizeGb: 9.0,
    ramRecommendation: '24+ GB RAM/VRAM',
    description: 'Avançado (~9 GB) — ideal para 24+ GB RAM/VRAM.',
  },
  {
    name: 'deepseek-coder-v2:16b',
    tier: 'Avançado',
    estimatedSizeGb: 8.9,
    ramRecommendation: '24+ GB RAM/VRAM',
    description: 'Avançado (~8.9 GB) — forte em análise de código.',
  },
];

interface ChatMessageItem {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  actionMode: OllamaActionMode;
  timestampIso: string;
  modelName?: string;
  nonNormativeBadge?: string;
  isStreaming?: boolean;
  sourceKind?: 'chatbot' | 'ollama_stream' | 'ollama_background';
  suggestedFollowUps?: string[];
  deepOllamaPrompt?: string;
  recommendedActionMode?: OllamaActionMode;
}

interface ForensicDissectionApiResponse {
  runId: string;
  projectId: string;
  softwareId?: string;
  report?: ForensicDissectionReport | null;
  reportsBySoftware?: Record<string, ForensicDissectionReport>;
}

export function resolveActiveForensicReport(
  dissectionData: ForensicDissectionApiResponse | null,
  run: BenchmarkRun | null,
  softwareId: string
): ForensicDissectionReport | null {
  const bySw = dissectionData?.reportsBySoftware;
  if (bySw) {
    if (softwareId && bySw[softwareId]) return bySw[softwareId];
    const first = Object.values(bySw)[0];
    if (first) return first;
  }
  if (dissectionData?.report && (!softwareId || dissectionData.report.softwareId === softwareId)) {
    return dissectionData.report;
  }
  const runBySw = run?.forensicDissectionsBySoftware;
  if (runBySw && softwareId && runBySw[softwareId]) {
    return runBySw[softwareId];
  }
  return run?.forensicDissection || dissectionData?.report || null;
}

interface OllamaTranslatorModuleProps {
  latestRun: BenchmarkRun | null;
  recentRuns: BenchmarkRun[];
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

interface ActionShortcutDescriptor {
  mode: OllamaActionMode;
  label: string;
  defaultPrompt: string;
  accentTone: string;
}

const NON_NORMATIVE_BADGE_TEXT = 'Sugestão Assistida por IA Local (não normativa)';

const ACTION_SHORTCUTS: ReadonlyArray<ActionShortcutDescriptor> = [
  {
    mode: 'codefix',
    label: '1. AI CodeFix (Diff)',
    defaultPrompt:
      'Gere um patch unificado (diff) seguro e mínimo para corrigir o achado selecionado preservando a tipagem e os contratos existentes.',
    accentTone: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-[#31d6c4]',
  },
  {
    mode: 'taint',
    label: '2. Explicar Taint',
    defaultPrompt:
      'Explique passo a passo o fluxo Taint (Source → Propagator → Sink) confirmado e indique exatamente onde inserir sanitização ou parametrização.',
    accentTone: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300',
  },
  {
    mode: 'hotspots',
    label: '3. Triagem Hotspots',
    defaultPrompt:
      'Faça uma recomendação consultiva de triagem para os Security Hotspots pendentes (SAFE, FIXED ou ACKNOWLEDGED) com critérios objetivos de verificação.',
    accentTone: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  {
    mode: 'tests',
    label: '4. Gerar Teste TP/TN',
    defaultPrompt:
      'Escreva um teste automatizado determinístico contendo 1 caso True Positive (TP) e 1 caso True Negative (TN) para provar a correção sem regressão.',
    accentTone: 'border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300',
  },
  {
    mode: 'plan',
    label: '5. Plano & Resumo',
    defaultPrompt:
      'Elabore um plano executivo e técnico de remediação priorizado por esforço × impacto, separando bloqueadores imediatos de dívida técnica.',
    accentTone: 'border-purple-500/40 bg-purple-500/10 text-purple-700 dark:text-purple-300',
  },
  {
    mode: 'agent_script',
    label: '6. Script p/ Agente',
    defaultPrompt:
      'Gere um Script de Alteração estruturado em Markdown pronto para colar no agente selecionado, com arquivos exatos, correções e comandos de validação.',
    accentTone: 'border-teal-500/40 bg-teal-500/10 text-teal-700 dark:text-teal-300',
  },
  {
    mode: 'takeover',
    label: '7. Endereços Livres / Takeover',
    defaultPrompt:
      'Analise as referências externas (imagens Docker sem @sha256:, scripts curl|sh, repositórios GitHub e domínios livres) e indique o pin criptográfico exato.',
    accentTone: 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  },
];

function buildDeterministicAgentScriptMarkdown(params: {
  run: BenchmarkRun | null;
  report: ForensicDissectionReport | null;
  findings: NormalizedFinding[];
  targetAgent: TargetAgentPlatform;
}): string {
  const { run, report, findings, targetAgent } = params;
  if (!run || !report) {
    return `# Script de Remediação (${targetAgent})\n\nExecute uma avaliação BenchmarkRun primeiro para gerar o script determinístico.`;
  }

  const topFindings = findings.slice(0, 8);
  const freeTargets = (report.supplyChainDestinations?.items || []).filter(
    (ref) =>
      ref.registrationState === 'UNREGISTERED_FREE_FOR_TAKEOVER' ||
      !ref.hasIntegrityDigest
  );

  const agentPreamble =
    targetAgent === 'Google AI Studio'
      ? 'Atue estritamente sobre os arquivos listados abaixo sem introduzir mocks, preservando todos os testes existentes.'
      : targetAgent === 'Cursor / Windsurf'
        ? 'Apply minimal surgical edits to the target files below and run the verification suite before completing.'
        : 'Execute the following file-scoped security & quality remediations and validate with the CLI commands at the end.';

  const findingBlocks = topFindings
    .map(
      (f, idx) =>
        `### ${idx + 1}. [${f.severity}] \`${f.ruleId || f.originalRuleId || f.category}\` — \`${f.filePath}:${f.lineNumber || 1}\`\n` +
        `- **Título:** ${f.title}\n` +
        `- **CWE:** ${f.cwe || 'N/A'}\n` +
        `- **Ação Requerida:** ${f.remediation || f.description}`
    )
    .join('\n\n');

  const takeoverBlock =
    freeTargets.length > 0
      ? `\n## Fixação de Supply Chain & Endereços Livres (${freeTargets.length})\n` +
        freeTargets
          .slice(0, 5)
          .map(
            (ref) =>
              `- \`${ref.filePath}:${ref.lineNumber}\` (\`${ref.kind}\` → \`${ref.normalizedTarget}\` [${ref.registrationState}]): ${ref.remediation}`
          )
          .join('\n')
      : '';

  return [
    `# Script de Remediação Estruturado — ${targetAgent}`,
    `> **Gerado pelo WinHood Benchmarking v5.0.0** · **Não Normativo · Somente Leitura**`,
    `> **Run ID:** \`${run.id}\` · **Software:** \`${report.softwareName}\` · **Custódia SHA-256:** \`${(report.custodyDigest?.forensicReportSha256 || 'N/A').slice(0, 20)}...\``,
    '',
    '## Diretriz para o Agente',
    agentPreamble,
    '',
    `## Correções Prioritárias (${topFindings.length} achados selecionados)`,
    findingBlocks || '- Nenhum achado crítico pendente neste software.',
    takeoverBlock,
    '',
    '## Protocolo Obrigatório de Validação',
    '```bash',
    'npm run typecheck',
    'npm run lint',
    'npm test',
    '```',
  ].join('\n');
}

function formatBytesLabel(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 MB';
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  return `${Math.round(bytes / (1024 * 1024))} MB`;
}

const OllamaModelDownloadPanel: React.FC<{
  mode: 'onboarding' | 'manager';
  recommendedModels: ReadonlyArray<OllamaRecommendedModel>;
  installedModels: string[];
  selectedPullModel: string;
  pullState: OllamaPullProgressState;
  onSelectPullModel: (model: string) => void;
  onStartPull: (model: string) => void;
  onCancelPull: () => void;
  onCloseManager?: () => void;
}> = ({
  mode,
  recommendedModels,
  installedModels,
  selectedPullModel,
  pullState,
  onSelectPullModel,
  onStartPull,
  onCancelPull,
  onCloseManager,
}) => {
  const isOnboarding = mode === 'onboarding';
  const installedSet = useMemo(() => new Set(installedModels), [installedModels]);

  return (
    <div className="rounded-xl border border-[#31d6c4]/40 bg-[#31d6c4]/5 dark:bg-[#0b151c] p-4 space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex items-start gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-[#31d6c4]/15 border border-[#31d6c4]/40 flex items-center justify-center text-[#0e9f8e] dark:text-[#31d6c4] shrink-0">
            <HardDriveDownload className="w-4 h-4" />
          </div>
          <div>
            <h2 className="text-xs sm:text-sm font-bold text-slate-900 dark:text-slate-100">
              {isOnboarding
                ? 'Ollama local conectado, mas nenhum modelo de código está instalado ainda.'
                : 'Gerenciar Modelos Locais do Ollama'}
            </h2>
            <p className="text-[11px] text-slate-600 dark:text-slate-400">
              Escolha um modelo recomendado abaixo e clique para baixar direto pela interface — sem precisar usar o terminal.
            </p>
          </div>
        </div>

        {!isOnboarding && onCloseManager && (
          <button
            type="button"
            onClick={onCloseManager}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:border-[#31d6c4] cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
            <span>Fechar</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        {recommendedModels.map((item) => {
          const isInstalled = installedSet.has(item.name);
          const isSelected = selectedPullModel === item.name;
          return (
            <button
              key={item.name}
              type="button"
              disabled={pullState.active}
              onClick={() => onSelectPullModel(item.name)}
              className={`text-left rounded-lg border p-2.5 transition-colors cursor-pointer disabled:opacity-60 ${
                isSelected
                  ? 'border-[#31d6c4] bg-[#31d6c4]/15'
                  : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d121a] hover:border-[#31d6c4]/50'
              }`}
            >
              <div className="flex items-center justify-between gap-1 mb-1">
                <span className="font-mono font-bold text-[11px] text-slate-900 dark:text-slate-100 truncate">
                  {item.name}
                </span>
                {isInstalled ? (
                  <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="w-2.5 h-2.5" />
                    Instalado
                  </span>
                ) : (
                  <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-200/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                    {item.tier}
                  </span>
                )}
              </div>
              <div className="text-[10px] font-mono text-[#0e9f8e] dark:text-[#31d6c4] font-semibold">
                ~{item.estimatedSizeGb.toFixed(1)} GB · {item.ramRecommendation}
              </div>
              <p className="text-[10px] text-slate-500 dark:text-slate-400 mt-0.5 line-clamp-2">
                {item.description}
              </p>
            </button>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="text-[11px] font-mono text-slate-600 dark:text-slate-300">
          Selecionado: <strong>{selectedPullModel}</strong>
        </div>

        <div className="flex items-center gap-2">
          {pullState.active ? (
            <button
              type="button"
              onClick={onCancelPull}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold border border-rose-500/50 bg-rose-500/15 text-rose-700 dark:text-rose-300 hover:bg-rose-500/25 cursor-pointer"
            >
              <Square className="w-3.5 h-3.5" />
              <span>Cancelar</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => onStartPull(selectedPullModel)}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-bold bg-[#31d6c4] text-slate-950 hover:bg-[#28bfb0] cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{isOnboarding ? 'Baixar Modelo Agora' : 'Baixar Modelo'}</span>
            </button>
          )}
        </div>
      </div>

      {(pullState.active || pullState.error) && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#090d13] p-3 space-y-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
            <span className="text-slate-700 dark:text-slate-200">
              {pullState.error
                ? `Erro: ${pullState.error}`
                : `Baixando ${pullState.modelName} — ${pullState.statusText}`}
            </span>
            {!pullState.error && (
              <span className="font-bold text-[#0e9f8e] dark:text-[#31d6c4]">
                {pullState.percent}%
                {pullState.totalBytes > 0
                  ? ` (${formatBytesLabel(pullState.completedBytes)} / ${formatBytesLabel(pullState.totalBytes)})`
                  : ''}
              </span>
            )}
          </div>
          {!pullState.error && (
            <div className="w-full h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
              <div
                className="h-full bg-[#31d6c4] transition-all duration-200"
                style={{ width: `${Math.max(3, pullState.percent)}%` }}
              />
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const OllamaHeaderBar: React.FC<{
  availableRuns: BenchmarkRun[];
  selectedRunId: string;
  selectedSoftwareId: string;
  selectedRun: BenchmarkRun | null;
  ollamaStatus: OllamaStatusPayload | null;
  selectedModel: string;
  isStreaming: boolean;
  showModelManager: boolean;
  onToggleModelManager: () => void;
  onSelectRun: (runId: string) => void;
  onSelectSoftware: (softwareId: string) => void;
  onSelectModel: (model: string) => void;
  onRefreshStatus: () => void;
  onResetOrCancel: () => void;
}> = ({
  availableRuns,
  selectedRunId,
  selectedSoftwareId,
  selectedRun,
  ollamaStatus,
  selectedModel,
  isStreaming,
  showModelManager,
  onToggleModelManager,
  onSelectRun,
  onSelectSoftware,
  onSelectModel,
  onRefreshStatus,
  onResetOrCancel,
}) => {
  const modelOptions = useMemo(() => {
    const names = (ollamaStatus?.models || [])
      .map((m) => (typeof m === 'string' ? m : m.name))
      .filter(Boolean);
    const fallback = ollamaStatus?.defaultModel || 'qwen2.5-coder:7b';
    return names.includes(fallback) ? names : [fallback, ...names];
  }, [ollamaStatus]);

  const qualityGateStatus = useMemo(() => {
    const card = selectedRun?.scoreCards.find((e) => e.softwareId === selectedSoftwareId);
    if (!card) return selectedRun?.qualityGate?.status || 'N/A';
    return card.penaltyCapsTriggered.length > 0
      ? 'BLOCKED (Kill Switch)'
      : selectedRun?.qualityGate?.status || 'PASSED';
  }, [selectedRun, selectedSoftwareId]);

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d121a] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="w-9 h-9 rounded-lg bg-[#31d6c4]/15 border border-[#31d6c4]/40 flex items-center justify-center text-[#0e9f8e] dark:text-[#31d6c4]">
            <Bot className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-sm sm:text-base font-bold text-slate-900 dark:text-slate-100">
                Assistente Ollama — Tradutor Forense Local
              </h1>
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/40">
                <ShieldCheck className="w-3 h-3" />
                NÃO NORMATIVO · SOMENTE LEITURA
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Explicação de fluxos Taint, CodeFix diff, triagem consultiva de Hotspots, Endereços Livres e Script p/ Agentes sem alterar notas ou Quality Gates.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-mono font-bold border ${
              ollamaStatus?.reachable
                ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40'
                : 'bg-slate-200/70 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-300 dark:border-slate-700'
            }`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                ollamaStatus?.reachable ? 'bg-emerald-400' : 'bg-amber-400'
              }`}
            />
            {ollamaStatus?.reachable ? 'OLLAMA ONLINE' : 'OLLAMA OFFLINE (FAIL-OPEN)'}
          </span>

          <button
            type="button"
            onClick={onToggleModelManager}
            className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer ${
              showModelManager
                ? 'border-[#31d6c4] bg-[#31d6c4]/15 text-[#0e9f8e] dark:text-[#31d6c4]'
                : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-[#31d6c4]'
            }`}
            title="Baixar ou alternar entre modelos recomendados (3b, 7b, 14b, deepseek-coder-v2)"
          >
            <HardDriveDownload className="w-3.5 h-3.5 text-[#31d6c4]" />
            <span>Gerenciar Modelos</span>
          </button>

          <button
            type="button"
            onClick={onRefreshStatus}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-semibold border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-[#31d6c4] cursor-pointer"
            title="Reverificar conexão com servidor Ollama local"
          >
            <RefreshCw className="w-3.5 h-3.5 text-[#31d6c4]" />
            <span>Status</span>
          </button>

          <button
            type="button"
            onClick={onResetOrCancel}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer ${
              isStreaming
                ? 'border-rose-500/50 bg-rose-500/15 text-rose-600 dark:text-rose-300'
                : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-amber-400'
            }`}
          >
            <Square className="w-3.5 h-3.5" />
            <span>{isStreaming ? 'Cancelar Streaming' : 'Resetar Chat'}</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 pt-2 border-t border-slate-200/70 dark:border-slate-800/80 text-xs">
        <div>
          <label
            htmlFor="ollama-select-run"
            className="block text-[11px] font-mono text-slate-500 dark:text-slate-400 mb-1"
          >
            Execução (BenchmarkRun)
          </label>
          <select
            id="ollama-select-run"
            value={selectedRunId}
            onChange={(e) => onSelectRun(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#090d13] px-2.5 py-1.5 text-xs font-mono"
          >
            {availableRuns.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id.slice(0, 12)} · {new Date(r.completedAt || r.startedAt).toLocaleString()}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor="ollama-select-software"
            className="block text-[11px] font-mono text-slate-500 dark:text-slate-400 mb-1"
          >
            Software Auditado
          </label>
          <select
            id="ollama-select-software"
            value={selectedSoftwareId}
            onChange={(e) => onSelectSoftware(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#090d13] px-2.5 py-1.5 text-xs font-mono"
          >
            {(selectedRun?.scoreCards || []).map((ev) => (
              <option key={ev.softwareId} value={ev.softwareId}>
                {ev.softwareName} ({ev.groupedScores.overallScore.toFixed(2)} / 5.00)
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor="ollama-select-model"
            className="block text-[11px] font-mono text-slate-500 dark:text-slate-400 mb-1"
          >
            Modelo Ollama Local
          </label>
          <select
            id="ollama-select-model"
            value={selectedModel}
            onChange={(e) => onSelectModel(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#090d13] px-2.5 py-1.5 text-xs font-mono"
          >
            {modelOptions.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#090d13] px-3 py-1.5 flex flex-col justify-center">
          <span className="text-[10px] font-mono uppercase text-slate-400">
            Contexto & Quality Gate
          </span>
          <div className="font-mono font-bold text-xs text-slate-800 dark:text-slate-200 truncate">
            QG: {qualityGateStatus} · Base: {ollamaStatus?.baseUrl || 'ollama:11434 (local)'}
          </div>
        </div>
      </div>

      {ollamaStatus && !ollamaStatus.reachable && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 text-amber-500" />
            <span>
              <strong>Modo Fail-Open Ativo:</strong> Ollama local não detectado em{' '}
              <code className="font-mono">{ollamaStatus.baseUrl}</code>. O Fluxograma Taint SVG, os Gráficos de Risco e o Gerador Determinístico de Script p/ Agente continuam 100% funcionais offline.
            </span>
          </div>
          <code className="text-[11px] font-mono bg-slate-950/30 px-2 py-0.5 rounded">
            docker compose up -d
          </code>
        </div>
      )}
    </div>
  );
};

const OllamaTaintFlowSvgTab: React.FC<{
  flows: ForensicConfirmedTaintPath[];
}> = ({ flows }) => {
  const [selectedFlowIndex, setSelectedFlowIndex] = useState<number>(0);
  const [selectedStepRole, setSelectedStepRole] = useState<'SOURCE' | 'PROPAGATOR' | 'SINK'>('SOURCE');

  const activeFlow = flows[selectedFlowIndex] || flows[0] || null;
  if (!activeFlow) {
    return (
      <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400 font-mono">
        Nenhum fluxo Taint confirmado (Source → Propagator → Sink) para este software.
      </div>
    );
  }

  const activeNodeDetail =
    selectedStepRole === 'SOURCE'
      ? {
          role: 'SOURCE (Entrada Não Confiável)',
          filePath: activeFlow.entrypointFile,
          line: activeFlow.entrypointLine,
          expression: activeFlow.entrypointLabel,
        }
      : selectedStepRole === 'PROPAGATOR'
        ? {
            role: 'PROPAGATOR (Transformação / Variável Contaminada)',
            filePath: activeFlow.steps[1]?.filePath || activeFlow.entrypointFile,
            line: activeFlow.steps[1]?.lineNumber || activeFlow.entrypointLine,
            expression:
              activeFlow.steps[1]?.codeSnippet ||
              `${activeFlow.entrypointLabel} -> ${activeFlow.sinkLabel}`,
          }
        : {
            role: 'SINK (Execução / Operação Sensível)',
            filePath: activeFlow.sinkFile,
            line: activeFlow.sinkLine,
            expression: activeFlow.snippet || activeFlow.sinkLabel,
          };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label
          htmlFor="ollama-taint-flow-select"
          className="text-xs font-bold text-slate-700 dark:text-slate-200"
        >
          Fluxos Confirmados ({flows.length})
        </label>
        <select
          id="ollama-taint-flow-select"
          value={selectedFlowIndex}
          onChange={(e) => setSelectedFlowIndex(Number(e.target.value))}
          className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#090d13] px-2 py-1 text-xs font-mono"
        >
          {flows.map((fl, idx) => (
            <option key={fl.id} value={idx}>
              #{idx + 1} [{fl.ruleId}] {fl.entrypointFile}:{fl.entrypointLine}→{fl.sinkLine}
            </option>
          ))}
        </select>
      </div>

      {/* Interactive SVG Diagram: Source -> Propagator -> Sink */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 p-3 overflow-x-auto">
        <svg
          viewBox="0 0 620 130"
          className="w-full h-32 select-none"
          role="img"
          aria-label="Fluxograma Taint Interativo Source Propagator Sink"
        >
          <defs>
            <marker
              id="taint-arrow"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#31d6c4" />
            </marker>
          </defs>

          <line
            x1="185"
            y1="65"
            x2="225"
            y2="65"
            stroke="#31d6c4"
            strokeWidth="2.5"
            markerEnd="url(#taint-arrow)"
          />
          <line
            x1="395"
            y1="65"
            x2="435"
            y2="65"
            stroke="#f43f5e"
            strokeWidth="2.5"
            markerEnd="url(#taint-arrow)"
          />

          {/* SOURCE Node */}
          <g
            role="button"
            tabIndex={0}
            aria-label={`Inspecionar nó SOURCE na linha ${activeFlow.entrypointLine}`}
            onClick={() => setSelectedStepRole('SOURCE')}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setSelectedStepRole('SOURCE');
              }
            }}
            className="cursor-pointer"
          >
            <rect
              x="15"
              y="22"
              width="170"
              height="86"
              rx="10"
              fill="#0f172a"
              stroke={selectedStepRole === 'SOURCE' ? '#31d6c4' : '#334155'}
              strokeWidth={selectedStepRole === 'SOURCE' ? '2.5' : '1.5'}
            />
            <text x="28" y="45" fill="#31d6c4" fontSize="11" fontFamily="monospace" fontWeight="bold">
              1. SOURCE (L{activeFlow.entrypointLine})
            </text>
            <text x="28" y="66" fill="#e2e8f0" fontSize="11" fontFamily="monospace">
              {activeFlow.entrypointLabel.slice(0, 20)}
            </text>
            <text x="28" y="88" fill="#94a3b8" fontSize="10" fontFamily="monospace">
              Clique p/ inspecionar
            </text>
          </g>

          {/* PROPAGATOR Node */}
          <g
            role="button"
            tabIndex={0}
            aria-label="Inspecionar nó PROPAGATOR de transformação contaminada"
            onClick={() => setSelectedStepRole('PROPAGATOR')}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setSelectedStepRole('PROPAGATOR');
              }
            }}
            className="cursor-pointer"
          >
            <rect
              x="225"
              y="22"
              width="170"
              height="86"
              rx="10"
              fill="#0f172a"
              stroke={selectedStepRole === 'PROPAGATOR' ? '#f59e0b' : '#334155'}
              strokeWidth={selectedStepRole === 'PROPAGATOR' ? '2.5' : '1.5'}
            />
            <text x="238" y="45" fill="#fbbf24" fontSize="11" fontFamily="monospace" fontWeight="bold">
              2. PROPAGATOR
            </text>
            <text x="238" y="66" fill="#e2e8f0" fontSize="11" fontFamily="monospace">
              {activeFlow.title.slice(0, 20)}
            </text>
            <text x="238" y="88" fill="#94a3b8" fontSize="10" fontFamily="monospace">
              {activeFlow.cwe || 'CWE'} · Sem Sanitização
            </text>
          </g>

          {/* SINK Node */}
          <g
            role="button"
            tabIndex={0}
            aria-label={`Inspecionar nó SINK na linha ${activeFlow.sinkLine}`}
            onClick={() => setSelectedStepRole('SINK')}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setSelectedStepRole('SINK');
              }
            }}
            className="cursor-pointer"
          >
            <rect
              x="435"
              y="22"
              width="170"
              height="86"
              rx="10"
              fill="#0f172a"
              stroke={selectedStepRole === 'SINK' ? '#f43f5e' : '#334155'}
              strokeWidth={selectedStepRole === 'SINK' ? '2.5' : '1.5'}
            />
            <text x="448" y="45" fill="#fb7185" fontSize="11" fontFamily="monospace" fontWeight="bold">
              3. SINK (L{activeFlow.sinkLine})
            </text>
            <text x="448" y="66" fill="#e2e8f0" fontSize="11" fontFamily="monospace">
              {activeFlow.sinkLabel.slice(0, 20)}
            </text>
            <text x="448" y="88" fill="#94a3b8" fontSize="10" fontFamily="monospace">
              Impacto: {activeFlow.severity}
            </text>
          </g>
        </svg>
      </div>

      {/* Node Selection Buttons for Keyboard Accessibility */}
      <div className="grid grid-cols-3 gap-2">
        {(['SOURCE', 'PROPAGATOR', 'SINK'] as const).map((role) => (
          <button
            key={role}
            type="button"
            onClick={() => setSelectedStepRole(role)}
            className={`px-2.5 py-1.5 rounded-lg text-xs font-mono font-bold border cursor-pointer ${
              selectedStepRole === role
                ? 'border-[#31d6c4] bg-[#31d6c4]/15 text-[#0e9f8e] dark:text-[#31d6c4]'
                : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400'
            }`}
          >
            Nó: {role}
          </button>
        ))}
      </div>

      {/* Inspected Node Details */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090d13] p-3 space-y-1.5 text-xs font-mono">
        <div className="flex items-center justify-between text-[#0e9f8e] dark:text-[#31d6c4] font-bold">
          <span>{activeNodeDetail.role}</span>
          <span>
            {activeNodeDetail.filePath}:{activeNodeDetail.line}
          </span>
        </div>
        <pre className="p-2 rounded bg-slate-900 text-slate-100 overflow-x-auto text-[11px]">
          {activeNodeDetail.expression}
        </pre>
      </div>
    </div>
  );
};

const OllamaRiskChartsSvgTab: React.FC<{
  report: ForensicDissectionReport | null;
  findings: NormalizedFinding[];
}> = ({ report, findings }) => {
  const fileRiskPoints = useMemo(() => {
    const byFile = new Map<string, { count: number; maxSeverityScore: number; effortMin: number }>();
    for (const f of findings) {
      const file = f.filePath || 'unknown';
      const current = byFile.get(file) || { count: 0, maxSeverityScore: 1, effortMin: 0 };
      const sevWeight =
        f.severity === 'CRITICAL' ? 4 : f.severity === 'HIGH' ? 3 : f.severity === 'MEDIUM' ? 2 : 1;
      current.count += 1;
      current.maxSeverityScore = Math.max(current.maxSeverityScore, sevWeight);
      current.effortMin += sevWeight * 15;
      byFile.set(file, current);
    }
    return Array.from(byFile.entries())
      .map(([filePath, stats]) => ({ filePath, ...stats }))
      .sort((a, b) => b.maxSeverityScore * b.count - a.maxSeverityScore * a.count)
      .slice(0, 6);
  }, [findings]);

  if (!report) {
    return (
      <div className="p-6 text-center text-xs text-slate-500 font-mono">
        Carregue uma execução para visualizar os gráficos de priorização e reachability.
      </div>
    );
  }

  const directCount = report.scaReachability.summary.directReachableCount;
  const importedCount = report.scaReachability.summary.importedCount;
  const transitiveCount = report.scaReachability.summary.transitiveUnreachedCount;
  const totalCves = Math.max(1, directCount + importedCount + transitiveCount);

  return (
    <div className="space-y-4 text-xs">
      {/* SVG 1: Effort x Impact Scatter / Bar Matrix by File */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090d13] p-3 space-y-2">
        <div className="font-bold text-slate-800 dark:text-slate-100 flex items-center justify-between">
          <span>Priorização Esforço × Impacto por Arquivo</span>
          <span className="font-mono text-[11px] text-[#31d6c4]">
            SQALE Rating {report.duplicationAndDebt.sqaleRating} ({report.duplicationAndDebt.sqaleDebtMinutes} min)
          </span>
        </div>

        <svg
          viewBox="0 0 540 175"
          className="w-full h-40"
          role="img"
          aria-label="Gráfico SVG de Esforço versus Impacto por Arquivo"
        >
          {fileRiskPoints.length === 0 ? (
            <text x="20" y="85" fill="#94a3b8" fontSize="12" fontFamily="monospace">
              Sem achados registrados por arquivo nesta execução.
            </text>
          ) : (
            fileRiskPoints.map((pt, idx) => {
              const y = 18 + idx * 25;
              const barWidth = Math.min(300, Math.max(24, pt.count * pt.maxSeverityScore * 22));
              const fill =
                pt.maxSeverityScore >= 4
                  ? '#f43f5e'
                  : pt.maxSeverityScore === 3
                    ? '#f59e0b'
                    : '#31d6c4';
              const shortFile =
                pt.filePath.length > 26 ? `…${pt.filePath.slice(-25)}` : pt.filePath;
              return (
                <g key={pt.filePath}>
                  <text x="8" y={y + 12} fill="#cbd5e1" fontSize="10" fontFamily="monospace">
                    {shortFile}
                  </text>
                  <rect x="185" y={y} width={barWidth} height="15" rx="4" fill={fill} />
                  <text
                    x={192 + barWidth}
                    y={y + 12}
                    fill="#94a3b8"
                    fontSize="10"
                    fontFamily="monospace"
                  >
                    {pt.count} issue(s) · ~{pt.effortMin}m
                  </text>
                </g>
              );
            })
          )}
        </svg>
      </div>

      {/* SVG 2: SCA Reachability Breakdown */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090d13] p-3 space-y-2">
        <div className="font-bold text-slate-800 dark:text-slate-100 flex items-center justify-between">
          <span>Reachability SCA (CVEs Alcançáveis vs. Transitivas)</span>
          <span className="font-mono text-[11px] text-rose-400">
            KEV: {report.scaReachability.summary.kevConfirmedCount}
          </span>
        </div>

        <svg
          viewBox="0 0 540 95"
          className="w-full h-24"
          role="img"
          aria-label="Gráfico SVG de Reachability de CVEs"
        >
          <text x="10" y="22" fill="#fb7185" fontSize="11" fontFamily="monospace">
            DIRECT_REACHABLE ({directCount})
          </text>
          <rect
            x="210"
            y="10"
            width={Math.max(8, Math.round((directCount / totalCves) * 300))}
            height="16"
            rx="4"
            fill="#f43f5e"
          />

          <text x="10" y="50" fill="#fbbf24" fontSize="11" fontFamily="monospace">
            IMPORTED_MODULE ({importedCount})
          </text>
          <rect
            x="210"
            y="38"
            width={Math.max(8, Math.round((importedCount / totalCves) * 300))}
            height="16"
            rx="4"
            fill="#f59e0b"
          />

          <text x="10" y="78" fill="#31d6c4" fontSize="11" fontFamily="monospace">
            TRANSITIVE_UNREACHED ({transitiveCount})
          </text>
          <rect
            x="210"
            y="66"
            width={Math.max(8, Math.round((transitiveCount / totalCves) * 300))}
            height="16"
            rx="4"
            fill="#31d6c4"
          />
        </svg>
      </div>
    </div>
  );
};

const OllamaAgentScriptTab: React.FC<{
  targetAgent: TargetAgentPlatform;
  scriptContent: string;
  onSelectAgent: (agent: TargetAgentPlatform) => void;
  onCopyScript: () => void;
  onDownloadMarkdown: () => void;
  onAskOllamaToRefine: () => void;
}> = ({
  targetAgent,
  scriptContent,
  onSelectAgent,
  onCopyScript,
  onDownloadMarkdown,
  onAskOllamaToRefine,
}) => {
  const agents: TargetAgentPlatform[] = [
    'Google AI Studio',
    'Cursor / Windsurf',
    'Claude Code / Codex',
  ];

  return (
    <div className="space-y-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {agents.map((ag) => (
            <button
              key={ag}
              type="button"
              onClick={() => onSelectAgent(ag)}
              className={`px-2.5 py-1 rounded-lg font-mono text-[11px] font-bold border cursor-pointer ${
                targetAgent === ag
                  ? 'border-[#31d6c4] bg-[#31d6c4]/15 text-[#0e9f8e] dark:text-[#31d6c4]'
                  : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300'
              }`}
            >
              {ag}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onAskOllamaToRefine}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg font-semibold bg-teal-500/15 text-teal-700 dark:text-[#31d6c4] border border-teal-500/40 hover:bg-teal-500/25 cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Gerar via Ollama</span>
          </button>
          <button
            type="button"
            onClick={onCopyScript}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg font-semibold border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-[#31d6c4] cursor-pointer"
          >
            <Copy className="w-3.5 h-3.5 text-[#31d6c4]" />
            <span>Copiar Script</span>
          </button>
          <button
            type="button"
            onClick={onDownloadMarkdown}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg font-semibold bg-[#31d6c4] text-slate-950 hover:bg-[#28bfb0] cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Baixar .md</span>
          </button>
        </div>
      </div>

      <pre className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 font-mono text-[11px] leading-relaxed overflow-x-auto max-h-[420px] overflow-y-auto df-hover-scroll whitespace-pre-wrap">
        {scriptContent}
      </pre>
    </div>
  );
};

async function consumeOllamaSseStream(
  body: ReadableStream<Uint8Array>,
  onToken: (fullText: string) => void
): Promise<string> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let accumulated = '';
  let buffer = '';

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop() || '';

    for (const line of lines) {
      if (!line.startsWith('data:')) continue;
      const rawJson = line.slice(5).trim();
      if (!rawJson) continue;
      const evt = JSON.parse(rawJson) as {
        type: string;
        token?: string;
        error?: string;
        fallbackMessage?: string;
        reason?: string;
      };
      if (evt.type === 'token' && evt.token) {
        accumulated += evt.token;
        onToken(accumulated);
      } else if (evt.type === 'error') {
        accumulated +=
          evt.fallbackMessage ||
          `\n[Aviso Fail-Open: ${evt.error || evt.reason || 'Ollama local offline'}]`;
        onToken(accumulated);
      }
    }
  }
  return accumulated;
}

async function consumeOllamaPullSseStream(
  body: ReadableStream<Uint8Array>,
  onEvent: (evt: {
    type: string;
    status?: string;
    completed?: number;
    total?: number;
    percent?: number;
    reason?: string;
  }) => void
): Promise<{ success: boolean; error: string | null }> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let errorMsg: string | null = null;

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop() || '';

    for (const line of lines) {
      if (!line.startsWith('data:')) continue;
      const rawJson = line.slice(5).trim();
      if (!rawJson) continue;
      const evt = JSON.parse(rawJson) as {
        type: string;
        status?: string;
        completed?: number;
        total?: number;
        percent?: number;
        reason?: string;
      };
      onEvent(evt);
      if (evt.type === 'error') {
        errorMsg = evt.reason || 'Falha durante download do modelo.';
      }
    }
  }
  return { success: errorMsg === null, error: errorMsg };
}

function getMessageSenderLabel(msg: ChatMessageItem, fallbackModel: string): string {
  if (msg.role === 'user') return `Analista · [${msg.actionMode}]`;
  if (msg.sourceKind === 'chatbot') return 'Chatbot Forense Instantâneo';
  if (msg.sourceKind === 'ollama_background') {
    return `Ollama Background · ${msg.modelName || fallbackModel}`;
  }
  return `Ollama (${msg.modelName || fallbackModel})`;
}

const OllamaChatMessageCard: React.FC<{
  msg: ChatMessageItem;
  selectedModel: string;
  isLatestAssistant: boolean;
  onSendFollowUp: (question: string) => void;
  onTriggerDeepOllama: (prompt: string, mode: OllamaActionMode) => void;
}> = ({
  msg,
  selectedModel,
  isLatestAssistant,
  onSendFollowUp,
  onTriggerDeepOllama,
}) => {
  const isChatbotMsg = msg.role === 'assistant' && msg.sourceKind === 'chatbot';
  const isBackgroundMsg = msg.role === 'assistant' && msg.sourceKind === 'ollama_background';
  const followUps = isLatestAssistant && msg.suggestedFollowUps ? msg.suggestedFollowUps : [];

  return (
    <div className="space-y-2">
      <div
        className={`rounded-xl border p-3.5 text-xs space-y-2 ${
          msg.role === 'user'
            ? 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090d13] ml-6'
            : isBackgroundMsg
              ? 'border-indigo-400/40 bg-indigo-500/5 mr-2'
              : 'border-[#31d6c4]/30 bg-[#31d6c4]/5 mr-2'
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono font-bold text-[11px] text-slate-700 dark:text-slate-200">
            {getMessageSenderLabel(msg, selectedModel)}
          </span>

          {msg.role === 'assistant' && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30">
              <ShieldAlert className="w-3 h-3" />
              {msg.nonNormativeBadge || NON_NORMATIVE_BADGE_TEXT}
            </span>
          )}
        </div>

        <div className="whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-slate-800 dark:text-slate-200">
          {msg.content || (msg.isStreaming ? 'Gerando tradução forense local...' : '')}
        </div>

        {isChatbotMsg && (
          <div className="pt-1 flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                onTriggerDeepOllama(
                  msg.deepOllamaPrompt || msg.content,
                  msg.recommendedActionMode || msg.actionMode
                );
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-mono font-semibold border border-[#31d6c4]/50 bg-[#31d6c4]/10 text-[#0e9f8e] dark:text-[#31d6c4] hover:bg-[#31d6c4]/20 cursor-pointer"
            >
              <Sparkles className="w-3 h-3" />
              <span>Aprofundar com Ollama (2º plano)</span>
            </button>
          </div>
        )}
      </div>

      {followUps.length > 0 && (
        <div className="flex flex-wrap gap-1.5 pl-1" aria-label="Sugestões de próximas perguntas">
          {followUps.map((chip) => (
            <button
              key={chip}
              type="button"
              onClick={() => {
                onSendFollowUp(chip);
              }}
              className="px-2.5 py-1 rounded-full text-[11px] font-medium border border-slate-300 dark:border-slate-700 bg-slate-100/80 dark:bg-slate-800/70 text-slate-700 dark:text-slate-200 hover:border-[#31d6c4] hover:text-[#0e9f8e] dark:hover:text-[#31d6c4] transition-colors cursor-pointer"
            >
              {chip}
            </button>
          ))}
        </div>
      )}
    </div>
  );
};

const OllamaChatColumn: React.FC<{
  softwareFindings: NormalizedFinding[];
  selectedFindingId: string;
  conversationMode: ChatConversationMode;
  isStreaming: boolean;
  runningBackgroundJobs: BackgroundJobTracker[];
  messages: ChatMessageItem[];
  selectedModel: string;
  promptInput: string;
  activeActionMode: OllamaActionMode;
  onChangeConversationMode: (mode: ChatConversationMode) => void;
  onSelectFinding: (id: string) => void;
  onPromptInputChange: (val: string) => void;
  onSendPrompt: (text: string, mode: OllamaActionMode) => void;
  onTriggerDeepOllama: (text: string, mode: OllamaActionMode) => void;
}> = ({
  softwareFindings,
  selectedFindingId,
  conversationMode,
  isStreaming,
  runningBackgroundJobs,
  messages,
  selectedModel,
  promptInput,
  activeActionMode,
  onChangeConversationMode,
  onSelectFinding,
  onPromptInputChange,
  onSendPrompt,
  onTriggerDeepOllama,
}) => {
  const inputBlocked = conversationMode === 'ollama_direct' && isStreaming;
  const lastAssistantId = useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i -= 1) {
      if (messages[i]?.role === 'assistant') return messages[i]!.id;
    }
    return null;
  }, [messages]);

  return (
    <section
      aria-label="Chat Forense Local com Atalhos"
      className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d121a] flex flex-col h-[640px] overflow-hidden"
    >
      <div className="p-3 border-b border-slate-200 dark:border-slate-800 space-y-2 shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-bold text-slate-800 dark:text-slate-100 flex items-center gap-1.5">
            <Terminal className="w-3.5 h-3.5 text-[#31d6c4]" />
            <span>Chatbot Forense + Ollama Local</span>
          </span>

          <div className="flex flex-wrap items-center gap-1.5">
            <div
              role="group"
              aria-label="Modo de conversa do assistente"
              className="inline-flex rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-[#090d13] p-0.5"
            >
              <button
                type="button"
                onClick={() => onChangeConversationMode('chatbot_fast')}
                className={`px-2 py-1 rounded-md text-[11px] font-semibold transition-colors cursor-pointer ${
                  conversationMode === 'chatbot_fast'
                    ? 'bg-[#31d6c4] text-slate-950'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                Chatbot + Ollama (Rápido)
              </button>
              <button
                type="button"
                onClick={() => onChangeConversationMode('ollama_direct')}
                className={`px-2 py-1 rounded-md text-[11px] font-semibold transition-colors cursor-pointer ${
                  conversationMode === 'ollama_direct'
                    ? 'bg-[#31d6c4] text-slate-950'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                Ollama Direto (Streaming)
              </button>
            </div>

            <div className="flex items-center gap-1.5">
              <label
                htmlFor="ollama-finding-focus"
                className="text-[11px] font-mono text-slate-500 dark:text-slate-400"
              >
                Foco:
              </label>
              <select
                id="ollama-finding-focus"
                value={selectedFindingId}
                onChange={(e) => onSelectFinding(e.target.value)}
                className="max-w-[200px] rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#090d13] px-2 py-1 text-[11px] font-mono"
              >
                <option value="">Todos os achados ({softwareFindings.length})</option>
                {softwareFindings.slice(0, 40).map((f) => (
                  <option key={f.id} value={f.id}>
                    [{f.severity}] {f.ruleId || f.originalRuleId || f.category} · {f.filePath}:{f.lineNumber || 1}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {ACTION_SHORTCUTS.map((sc) => (
            <button
              key={sc.mode}
              type="button"
              disabled={inputBlocked}
              onClick={() => {
                onSendPrompt(sc.defaultPrompt, sc.mode);
              }}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-bold border transition-colors cursor-pointer disabled:opacity-50 ${sc.accentTone}`}
            >
              {sc.label}
            </button>
          ))}
        </div>

        {runningBackgroundJobs.length > 0 && (
          <div
            role="status"
            aria-live="polite"
            className="rounded-lg border border-indigo-400/40 bg-indigo-500/10 px-3 py-1.5 text-[11px] text-indigo-800 dark:text-indigo-200 flex flex-wrap items-center justify-between gap-2"
          >
            <span className="flex items-center gap-1.5 font-medium">
              <RefreshCw className="w-3.5 h-3.5 animate-spin text-[#31d6c4]" />
              <span>
                Ollama processando em 2º plano (CodeFix / Análise Profunda)... Você pode continuar conversando normalmente.
              </span>
            </span>
            <span className="font-mono text-[10px] font-bold px-1.5 py-0.5 rounded bg-indigo-500/20">
              {runningBackgroundJobs.length} job(s) · {runningBackgroundJobs[0]?.model}
            </span>
          </div>
        )}
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto df-hover-scroll p-4 space-y-3">
        {messages.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center p-6 space-y-3 text-xs text-slate-500 dark:text-slate-400">
            <Sparkles className="w-8 h-8 text-[#31d6c4]" />
            <div className="font-bold text-slate-800 dark:text-slate-200">
              Chatbot Forense Instantâneo + Ollama em 2º Plano (Somente Leitura)
            </div>
            <p className="max-w-md">
              Converse livremente sobre o resultado do benchmarking com resposta imediata (&lt; 20ms) ou acione o Ollama em segundo plano para diffs, testes TP/TN e scripts. Todo código permanece isolado em{' '}
              <code className="font-mono">&lt;UNTRUSTED_CODE_SNIPPET&gt;</code>.
            </p>
            <div className="flex flex-wrap justify-center gap-1.5 pt-1">
              {[
                'Resumo geral do Quality Gate',
                'O que devo corrigir primeiro?',
                'Tem algum endereço livre ou risco de takeover?',
              ].map((starter) => (
                <button
                  key={starter}
                  type="button"
                  onClick={() => {
                    onSendPrompt(starter, 'free_chat');
                  }}
                  className="px-2.5 py-1 rounded-full text-[11px] font-medium border border-[#31d6c4]/40 bg-[#31d6c4]/10 text-[#0e9f8e] dark:text-[#31d6c4] hover:bg-[#31d6c4]/20 cursor-pointer"
                >
                  {starter}
                </button>
              ))}
            </div>
          </div>
        ) : (
          messages.map((msg) => (
            <OllamaChatMessageCard
              key={msg.id}
              msg={msg}
              selectedModel={selectedModel}
              isLatestAssistant={msg.id === lastAssistantId}
              onSendFollowUp={(q) => onSendPrompt(q, 'free_chat')}
              onTriggerDeepOllama={onTriggerDeepOllama}
            />
          ))
        )}
      </div>

      <div className="p-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-[#090d13] shrink-0 space-y-2">
        <label htmlFor="ollama-chat-textarea" className="sr-only">
          Pergunta para o Assistente Ollama
        </label>
        <div className="flex items-end gap-2">
          <textarea
            id="ollama-chat-textarea"
            rows={2}
            value={promptInput}
            onChange={(e) => onPromptInputChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                onSendPrompt(promptInput, activeActionMode);
              }
            }}
            placeholder={
              conversationMode === 'chatbot_fast'
                ? 'Pergunte sobre notas, prioridades, Taint, SCA ou peça CodeFix em 2º plano (Enter envia)...'
                : 'Envie diretamente para o Ollama em streaming SSE (Enter envia, Shift+Enter quebra linha)...'
            }
            className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0d121a] px-3 py-2 text-xs font-mono focus:outline-none focus:border-[#31d6c4]"
          />
          <button
            type="button"
            disabled={inputBlocked || !promptInput.trim()}
            onClick={() => {
              onSendPrompt(promptInput, 'free_chat');
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-lg text-xs font-bold bg-[#31d6c4] text-slate-950 hover:bg-[#28bfb0] disabled:opacity-50 cursor-pointer shrink-0"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Enviar</span>
          </button>
        </div>
      </div>
    </section>
  );
};

function resolveModelDownloadPanelState(
  ollamaStatus: OllamaStatusPayload | null,
  installedCount: number,
  showModelManager: boolean
): { visible: boolean; mode: 'onboarding' | 'manager'; closable: boolean } {
  const needsInitialModel = Boolean(ollamaStatus?.reachable && installedCount === 0);
  return {
    visible: needsInitialModel || showModelManager,
    mode: needsInitialModel ? 'onboarding' : 'manager',
    closable: !needsInitialModel,
  };
}

export const OllamaTranslatorModule: React.FC<OllamaTranslatorModuleProps> = ({
  latestRun,
  recentRuns,
  onNotify,
}) => {
  const availableRuns = useMemo(() => {
    const map = new Map<string, BenchmarkRun>();
    if (latestRun) map.set(latestRun.id, latestRun);
    for (const r of recentRuns) map.set(r.id, r);
    return Array.from(map.values());
  }, [latestRun, recentRuns]);

  const [selectedRunId, setSelectedRunId] = useState<string>(latestRun?.id || '');
  const selectedRun = useMemo(
    () => availableRuns.find((r) => r.id === selectedRunId) || latestRun || null,
    [availableRuns, selectedRunId, latestRun]
  );

  const [selectedSoftwareId, setSelectedSoftwareId] = useState<string>(
    selectedRun?.scoreCards[0]?.softwareId || ''
  );
  const [selectedFindingId, setSelectedFindingId] = useState<string>('');
  const [ollamaStatus, setOllamaStatus] = useState<OllamaStatusPayload | null>(null);
  const [selectedModel, setSelectedModel] = useState<string>('qwen2.5-coder:7b');
  const [dissectionData, setDissectionData] = useState<ForensicDissectionApiResponse | null>(null);

  const [activeRightTab, setActiveRightTab] = useState<VisualizerTab>('taint_svg');
  const [targetAgent, setTargetAgent] = useState<TargetAgentPlatform>('Google AI Studio');
  const [customAgentScript, setCustomAgentScript] = useState<string | null>(null);

  const [assistantExperience, setAssistantExperience] = useState<'conversational_v2' | 'legacy_jobs'>('conversational_v2');
  const [externalPromptTrigger, setExternalPromptTrigger] = useState<{ id: number; text: string } | null>(null);
  const [conversationMode, setConversationMode] = useState<ChatConversationMode>('ollama_direct');
  const [backgroundJobs, setBackgroundJobs] = useState<BackgroundJobTracker[]>([]);
  const [messages, setMessages] = useState<ChatMessageItem[]>([]);
  const [promptInput, setPromptInput] = useState<string>('');
  const [activeActionMode, setActiveActionMode] = useState<OllamaActionMode>('free_chat');
  const [isStreaming, setIsStreaming] = useState<boolean>(false);
  const abortControllerRef = useRef<AbortController | null>(null);

  const [showModelManager, setShowModelManager] = useState<boolean>(false);
  const [selectedPullModel, setSelectedPullModel] = useState<string>('qwen2.5-coder:7b');
  const [pullState, setPullState] = useState<OllamaPullProgressState>({
    active: false,
    modelName: '',
    statusText: '',
    completedBytes: 0,
    totalBytes: 0,
    percent: 0,
    error: null,
  });
  const pullAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (selectedRun && !selectedRun.scoreCards.some((e) => e.softwareId === selectedSoftwareId)) {
      setSelectedSoftwareId(selectedRun.scoreCards[0]?.softwareId || '');
    }
  }, [selectedRun, selectedSoftwareId]);

  const loadOllamaStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/ollama/status', { cache: 'no-store' });
      if (!res.ok) return;
      const data = (await res.json()) as OllamaStatusPayload;
      setOllamaStatus(data);
      if (data.defaultModel) {
        setSelectedModel((prev) => prev || data.defaultModel);
      }
    } catch {
      // Fail-open offline handling
    }
  }, []);

  const installedModels = useMemo(
    () =>
      (ollamaStatus?.models || [])
        .map((m) => (typeof m === 'string' ? m : m.name))
        .filter(Boolean),
    [ollamaStatus]
  );

  const recommendedModels = useMemo(
    () =>
      ollamaStatus?.recommendedModels && ollamaStatus.recommendedModels.length > 0
        ? ollamaStatus.recommendedModels
        : FALLBACK_RECOMMENDED_MODELS,
    [ollamaStatus]
  );

  const handleStartModelPull = useCallback(
    async (modelName: string) => {
      pullAbortRef.current?.abort();
      const controller = new AbortController();
      pullAbortRef.current = controller;

      setPullState({
        active: true,
        modelName,
        statusText: 'pulling manifest',
        completedBytes: 0,
        totalBytes: 0,
        percent: 0,
        error: null,
      });

      try {
        const res = await fetch('/api/ollama/models/pull', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ model: modelName }),
          signal: controller.signal,
        });

        if (!res.ok || !res.body) {
          const errBody = (await res.json().catch(() => ({}))) as { reason?: string; error?: string };
          const reason = errBody.reason || errBody.error || `HTTP ${res.status}`;
          setPullState((prev) => ({ ...prev, active: false, error: reason }));
          onNotify(`Erro ao iniciar download do modelo: ${reason}`, 'error');
          return;
        }

        const outcome = await consumeOllamaPullSseStream(res.body, (evt) => {
          if (evt.type === 'progress' || evt.type === 'done') {
            setPullState((prev) => ({
              ...prev,
              statusText: evt.status || prev.statusText,
              completedBytes: typeof evt.completed === 'number' ? evt.completed : prev.completedBytes,
              totalBytes: typeof evt.total === 'number' ? evt.total : prev.totalBytes,
              percent: typeof evt.percent === 'number' ? evt.percent : prev.percent,
            }));
          } else if (evt.type === 'error') {
            setPullState((prev) => ({
              ...prev,
              active: false,
              error: evt.reason || 'Erro durante o download.',
            }));
          }
        });

        if (outcome.success) {
          setPullState({
            active: false,
            modelName,
            statusText: 'success',
            completedBytes: 0,
            totalBytes: 0,
            percent: 100,
            error: null,
          });
          setSelectedModel(modelName);
          setShowModelManager(false);
          await loadOllamaStatus();
          onNotify(`Modelo ${modelName} instalado e pronto para uso no Assistente Ollama!`, 'success');
        } else {
          onNotify(`Download interrompido: ${outcome.error || 'erro desconhecido'}`, 'error');
        }
      } catch (err) {
        const aborted = controller.signal.aborted;
        const msg = aborted
          ? 'Download cancelado pelo usuário.'
          : err instanceof Error
            ? err.message
            : 'Falha ao baixar modelo';
        setPullState((prev) => ({ ...prev, active: false, error: aborted ? null : msg }));
        onNotify(msg, aborted ? 'success' : 'error');
      }
    },
    [loadOllamaStatus, onNotify]
  );

  const handleCancelModelPull = useCallback(() => {
    pullAbortRef.current?.abort();
  }, []);

  const loadForensicDissection = useCallback(async (runId: string, softwareId?: string) => {
    if (!runId) return;
    try {
      const query = softwareId ? `?softwareId=${encodeURIComponent(softwareId)}` : '';
      const res = await fetch(`/api/runs/${encodeURIComponent(runId)}/forensic-dissection${query}`, {
        cache: 'no-store',
      });
      if (!res.ok) return;
      const payload = (await res.json()) as ForensicDissectionApiResponse;
      setDissectionData(payload);
    } catch {
      // Ignore network error
    }
  }, []);

  useEffect(() => {
    void loadOllamaStatus();
  }, [loadOllamaStatus]);

  useEffect(() => {
    if (selectedRun?.id) {
      void loadForensicDissection(selectedRun.id, selectedSoftwareId || undefined);
    }
  }, [selectedRun?.id, selectedSoftwareId, loadForensicDissection]);

  const activeReport: ForensicDissectionReport | null = useMemo(
    () => resolveActiveForensicReport(dissectionData, selectedRun, selectedSoftwareId),
    [dissectionData, selectedRun, selectedSoftwareId]
  );

  const softwareFindings = useMemo(() => {
    if (!selectedRun) return [];
    return selectedRun.findings.filter(
      (f) => !selectedSoftwareId || f.softwareId === selectedSoftwareId
    );
  }, [selectedRun, selectedSoftwareId]);

  const deterministicAgentScript = useMemo(
    () =>
      buildDeterministicAgentScriptMarkdown({
        run: selectedRun,
        report: activeReport,
        findings: softwareFindings,
        targetAgent,
      }),
    [selectedRun, activeReport, softwareFindings, targetAgent]
  );

  const displayedAgentScript = customAgentScript || deterministicAgentScript;

  const updateAssistantMessage = useCallback(
    (assistantId: string, content: string, streamingState: boolean) => {
      setMessages((prev) =>
        prev.map((m) =>
          m.id === assistantId ? { ...m, content, isStreaming: streamingState } : m
        )
      );
    },
    []
  );

  const enqueueBackgroundOllamaJob = useCallback(
    async (promptText: string, mode: OllamaActionMode) => {
      const trimmed = promptText.trim();
      if (!trimmed) return;
      try {
        const res = await fetch('/api/ollama/jobs', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            runId: selectedRun?.id,
            softwareId: selectedSoftwareId,
            findingId: selectedFindingId || undefined,
            model: selectedModel,
            actionMode: mode,
            targetAgent,
            message: trimmed,
            prompt: trimmed,
          }),
        });
        if (!res.ok) {
          const errJson = (await res.json().catch(() => ({}))) as { reason?: string; error?: string };
          onNotify(
            `Não foi possível enfileirar análise em 2º plano: ${errJson.reason || errJson.error || `HTTP ${res.status}`}`,
            'error'
          );
          return;
        }
        const created = (await res.json()) as {
          jobId: string;
          status: 'queued' | 'running';
          model: string;
          actionMode: OllamaActionMode;
        };
        setBackgroundJobs((prev) => [
          ...prev,
          {
            jobId: created.jobId,
            status: created.status,
            model: created.model,
            actionMode: created.actionMode,
            promptSummary: trimmed.slice(0, 100),
          },
        ]);
        onNotify(
          `Ollama iniciado em 2º plano (${created.model} · ${mode}). Continue conversando normalmente.`,
          'success'
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Falha de rede';
        onNotify(`Falha ao iniciar job em 2º plano: ${msg}`, 'error');
      }
    },
    [selectedRun?.id, selectedSoftwareId, selectedFindingId, selectedModel, targetAgent, onNotify]
  );

  const runningBackgroundJobs = useMemo(
    () => backgroundJobs.filter((j) => j.status === 'running' || j.status === 'queued'),
    [backgroundJobs]
  );

  useEffect(() => {
    setBackgroundJobs([]);
  }, [selectedRun?.id]);

  useEffect(() => {
    if (runningBackgroundJobs.length === 0) return;
    let cancelled = false;

    const pollActiveJobs = async () => {
      for (const job of runningBackgroundJobs) {
        if (cancelled) return;
        try {
          const res = await fetch(`/api/ollama/jobs/${encodeURIComponent(job.jobId)}`, {
            cache: 'no-store',
          });
          if (!res.ok || cancelled) continue;
          const payload = (await res.json()) as OllamaJobPollResponse;
          if (payload.status === 'completed' || payload.status === 'error') {
            setBackgroundJobs((prev) =>
              prev.map((item) =>
                item.jobId === job.jobId ? { ...item, status: payload.status } : item
              )
            );
            const nowIso = new Date().toISOString();
            const contentText =
              payload.status === 'completed'
                ? payload.content || 'Análise em segundo plano concluída.'
                : `Ollama em 2º plano indisponível (${payload.error || 'offline'}). O Chatbot Forense Instantâneo e o Script determinístico permanecem 100% operacionais.`;
            setMessages((prev) => [
              ...prev,
              {
                id: `bg-${job.jobId}`,
                role: 'assistant',
                content: contentText,
                actionMode: payload.actionMode,
                timestampIso: nowIso,
                modelName: payload.model,
                nonNormativeBadge: payload.nonNormativeBadge || NON_NORMATIVE_BADGE_TEXT,
                sourceKind: 'ollama_background',
              },
            ]);
            if (payload.status === 'completed' && payload.actionMode === 'agent_script' && contentText.length > 20) {
              setCustomAgentScript(contentText);
              setActiveRightTab('agent_script');
            }
            onNotify(
              payload.status === 'completed'
                ? `Análise profunda do Ollama (${payload.model}) concluída em 2º plano!`
                : `Job em 2º plano finalizado em modo Fail-Open (${payload.error || 'Ollama offline'}).`,
              payload.status === 'completed' ? 'success' : 'error'
            );
          }
        } catch {
          // Keep polling on transient network error
        }
      }
    };

    const intervalId = setInterval(() => {
      void pollActiveJobs();
    }, 2500);

    return () => {
      cancelled = true;
      clearInterval(intervalId);
    };
  }, [runningBackgroundJobs, onNotify]);

  const sendPromptViaInstantChatbot = useCallback(
    async (promptText: string, mode: OllamaActionMode) => {
      const trimmed = promptText.trim();
      if (!trimmed) return;
      const nowIso = new Date().toISOString();
      const userId = `usr-${Date.now()}`;
      setMessages((prev) => [
        ...prev,
        { id: userId, role: 'user', content: trimmed, actionMode: mode, timestampIso: nowIso },
      ]);
      setPromptInput('');
      setActiveActionMode(mode);

      try {
        const res = await fetch('/api/ollama/chatbot', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            runId: selectedRun?.id,
            softwareId: selectedSoftwareId,
            findingId: selectedFindingId || undefined,
            message: trimmed,
          }),
        });
        if (!res.ok) {
          onNotify(`Erro ao consultar Chatbot Forense (HTTP ${res.status}).`, 'error');
          return;
        }
        const data = (await res.json()) as ChatbotApiResponse;
        setMessages((prev) => [
          ...prev,
          {
            id: `bot-${Date.now() + 1}`,
            role: 'assistant',
            content: data.reply,
            actionMode: data.recommendedActionMode || mode,
            timestampIso: new Date().toISOString(),
            nonNormativeBadge: data.nonNormativeBadge || NON_NORMATIVE_BADGE_TEXT,
            sourceKind: 'chatbot',
            suggestedFollowUps: data.suggestedFollowUps,
            deepOllamaPrompt: data.deepOllamaPrompt || trimmed,
            recommendedActionMode: data.recommendedActionMode || mode,
          },
        ]);

        if (data.shouldOfferDeepOllama || mode !== 'free_chat') {
          void enqueueBackgroundOllamaJob(
            data.deepOllamaPrompt || trimmed,
            mode !== 'free_chat' ? mode : data.recommendedActionMode || 'codefix'
          );
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Falha de comunicação local';
        onNotify(`Falha no Chatbot Forense: ${msg}`, 'error');
      }
    },
    [selectedRun?.id, selectedSoftwareId, selectedFindingId, enqueueBackgroundOllamaJob, onNotify]
  );

  const sendPromptToOllama = useCallback(
    async (promptText: string, mode: OllamaActionMode) => {
      const trimmed = promptText.trim();
      if (!trimmed) return;
      abortControllerRef.current?.abort();

      const nowIso = new Date().toISOString();
      const assistantId = `ast-${Date.now() + 1}`;
      setMessages((prev) => [
        ...prev,
        { id: `usr-${Date.now()}`, role: 'user', content: trimmed, actionMode: mode, timestampIso: nowIso },
        {
          id: assistantId,
          role: 'assistant',
          content: '',
          actionMode: mode,
          timestampIso: nowIso,
          modelName: selectedModel,
          nonNormativeBadge: NON_NORMATIVE_BADGE_TEXT,
          isStreaming: true,
          sourceKind: 'ollama_stream',
        },
      ]);
      setPromptInput('');
      setActiveActionMode(mode);
      setIsStreaming(true);

      const controller = new AbortController();
      abortControllerRef.current = controller;

      try {
        const res = await fetch('/api/ollama/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            runId: selectedRun?.id,
            softwareId: selectedSoftwareId,
            findingId: selectedFindingId || undefined,
            model: selectedModel,
            actionMode: mode,
            targetAgent,
            message: trimmed,
            prompt: trimmed,
          }),
          signal: controller.signal,
        });

        if (!res.ok || !res.body) {
          const errJson = (await res.json().catch(() => ({}))) as { error?: string };
          updateAssistantMessage(
            assistantId,
            errJson.error ||
              'Servidor Ollama local indisponível (Fail-Open). Utilize o Script p/ Agente determinístico ao lado.',
            false
          );
          return;
        }

        const accumulated = await consumeOllamaSseStream(res.body, (partial) =>
          updateAssistantMessage(assistantId, partial, true)
        );
        updateAssistantMessage(
          assistantId,
          accumulated ||
            'Resposta concluída sem tokens adicionais. Confira o Script p/ Agente determinístico ao lado.',
          false
        );
        if (mode === 'agent_script' && accumulated.trim().length > 20) {
          setCustomAgentScript(accumulated);
          setActiveRightTab('agent_script');
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        updateAssistantMessage(
          assistantId,
          `Streaming interrompido ou Ollama offline (${msg}). O modo determinístico permanece ativo.`,
          false
        );
      } finally {
        setIsStreaming(false);
      }
    },
    [
      selectedRun?.id,
      selectedSoftwareId,
      selectedFindingId,
      selectedModel,
      targetAgent,
      updateAssistantMessage,
    ]
  );

  const handleDispatchPrompt = useCallback(
    (promptText: string, mode: OllamaActionMode) => {
      if (conversationMode === 'chatbot_fast') {
        void sendPromptViaInstantChatbot(promptText, mode);
        return;
      }
      void sendPromptToOllama(promptText, mode);
    },
    [conversationMode, sendPromptViaInstantChatbot, sendPromptToOllama]
  );

  const handleResetOrCancel = useCallback(() => {
    if (isStreaming && abortControllerRef.current) {
      abortControllerRef.current.abort();
      setIsStreaming(false);
      onNotify('Streaming do Ollama cancelado pelo usuário.', 'success');
      return;
    }
    setMessages([]);
    setBackgroundJobs([]);
    setCustomAgentScript(null);
    onNotify('Histórico local do Assistente Ollama reiniciado.', 'success');
  }, [isStreaming, onNotify]);

  const handleCopyScript = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(displayedAgentScript);
      onNotify(`Script para ${targetAgent} copiado para a área de transferência!`, 'success');
    } catch {
      onNotify('Não foi possível copiar automaticamente.', 'error');
    }
  }, [displayedAgentScript, targetAgent, onNotify]);

  const handleDownloadMarkdown = useCallback(() => {
    const blob = new Blob([displayedAgentScript], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `winhood-agent-script-${selectedRun?.id.slice(0, 8) || 'local'}.md`;
    a.click();
    URL.revokeObjectURL(url);
    onNotify('Arquivo .md do Script p/ Agente baixado.', 'success');
  }, [displayedAgentScript, selectedRun?.id, onNotify]);

  const downloadPanel = resolveModelDownloadPanelState(
    ollamaStatus,
    installedModels.length,
    showModelManager
  );

  return (
    <div className="space-y-4">
      <OllamaHeaderBar
        availableRuns={availableRuns}
        selectedRunId={selectedRun?.id || ''}
        selectedSoftwareId={selectedSoftwareId}
        selectedRun={selectedRun}
        ollamaStatus={ollamaStatus}
        selectedModel={selectedModel}
        isStreaming={isStreaming}
        showModelManager={showModelManager}
        onToggleModelManager={() => setShowModelManager((prev) => !prev)}
        onSelectRun={(id) => setSelectedRunId(id)}
        onSelectSoftware={(id) => setSelectedSoftwareId(id)}
        onSelectModel={(m) => setSelectedModel(m)}
        onRefreshStatus={() => {
          void loadOllamaStatus();
        }}
        onResetOrCancel={handleResetOrCancel}
      />

      {downloadPanel.visible && (
        <OllamaModelDownloadPanel
          mode={downloadPanel.mode}
          recommendedModels={recommendedModels}
          installedModels={installedModels}
          selectedPullModel={selectedPullModel}
          pullState={pullState}
          onSelectPullModel={setSelectedPullModel}
          onStartPull={(m) => {
            void handleStartModelPull(m);
          }}
          onCancelPull={handleCancelModelPull}
          onCloseManager={downloadPanel.closable ? () => setShowModelManager(false) : undefined}
        />
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 px-1">
        <div className="text-xs text-slate-600 dark:text-slate-400">
          <span className="font-semibold text-slate-800 dark:text-slate-200">
            WinHood AI Assistant (Multi-Provedor + Memória SQLite)
          </span>{' '}
          — suporte a Ollama Local, OpenAI GPT e DeepSeek com ferramentas somente leitura.
        </div>
        <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d121a] p-0.5 text-[11px]">
          <button
            type="button"
            onClick={() => setAssistantExperience('conversational_v2')}
            className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer transition ${
              assistantExperience === 'conversational_v2'
                ? 'bg-[#0e9f8e] text-white dark:bg-[#31d6c4] dark:text-slate-950'
                : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            Assistente Conversacional
          </button>
          <button
            type="button"
            onClick={() => setAssistantExperience('legacy_jobs')}
            className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer transition ${
              assistantExperience === 'legacy_jobs'
                ? 'bg-slate-800 text-white dark:bg-slate-200 dark:text-slate-950'
                : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            Ações Forenses & Jobs Clássicos
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {assistantExperience === 'conversational_v2' ? (
          <WinHoodConversationalAssistantPanel
            selectedRun={selectedRun}
            selectedSoftwareId={selectedSoftwareId}
            softwareFindings={softwareFindings}
            selectedFindingId={selectedFindingId}
            onSelectFinding={setSelectedFindingId}
            onNotify={(msg, type) => onNotify(msg, type === 'error' ? 'error' : 'success')}
            externalPromptTrigger={externalPromptTrigger}
          />
        ) : (
          <OllamaChatColumn
            softwareFindings={softwareFindings}
            selectedFindingId={selectedFindingId}
            conversationMode={conversationMode}
            isStreaming={isStreaming}
            runningBackgroundJobs={runningBackgroundJobs}
            messages={messages}
            selectedModel={selectedModel}
            promptInput={promptInput}
            activeActionMode={activeActionMode}
            onChangeConversationMode={setConversationMode}
            onSelectFinding={setSelectedFindingId}
            onPromptInputChange={setPromptInput}
            onSendPrompt={handleDispatchPrompt}
            onTriggerDeepOllama={(text, mode) => {
              void enqueueBackgroundOllamaJob(text, mode);
            }}
          />
        )}

        <OllamaRightVisualizerColumn
          activeRightTab={activeRightTab}
          activeReport={activeReport}
          softwareFindings={softwareFindings}
          targetAgent={targetAgent}
          displayedAgentScript={displayedAgentScript}
          onChangeTab={setActiveRightTab}
          onSelectAgent={(ag) => {
            setTargetAgent(ag);
            setCustomAgentScript(null);
          }}
          onCopyScript={() => {
            void handleCopyScript();
          }}
          onDownloadMarkdown={handleDownloadMarkdown}
          onAskOllamaToRefine={() => {
            const promptText = `Gere um Script de Alteração estruturado em Markdown otimizado para ${targetAgent}, cobrindo os achados mais críticos e endereços livres desta execução.`;
            if (assistantExperience === 'conversational_v2') {
              setExternalPromptTrigger({ id: Date.now(), text: promptText });
            } else {
              handleDispatchPrompt(promptText, 'agent_script');
            }
          }}
        />
      </div>
    </div>
  );
};

const OllamaRightVisualizerColumn: React.FC<{
  activeRightTab: VisualizerTab;
  activeReport: ForensicDissectionReport | null;
  softwareFindings: NormalizedFinding[];
  targetAgent: TargetAgentPlatform;
  displayedAgentScript: string;
  onChangeTab: (tab: VisualizerTab) => void;
  onSelectAgent: (ag: TargetAgentPlatform) => void;
  onCopyScript: () => void;
  onDownloadMarkdown: () => void;
  onAskOllamaToRefine: () => void;
}> = ({
  activeRightTab,
  activeReport,
  softwareFindings,
  targetAgent,
  displayedAgentScript,
  onChangeTab,
  onSelectAgent,
  onCopyScript,
  onDownloadMarkdown,
  onAskOllamaToRefine,
}) => (
  <section
    aria-label="Visualizador Forense e Estúdio de Scripts"
    className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d121a] flex flex-col h-[640px] overflow-hidden"
  >
    <div className="p-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-1.5 shrink-0">
      <button
        type="button"
        onClick={() => onChangeTab('taint_svg')}
        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer ${
          activeRightTab === 'taint_svg'
            ? 'border-[#31d6c4] bg-[#31d6c4]/15 text-[#0e9f8e] dark:text-[#31d6c4]'
            : 'border-transparent text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
        }`}
      >
        <GitBranch className="w-3.5 h-3.5" />
        <span>Fluxograma Taint</span>
      </button>

      <button
        type="button"
        onClick={() => onChangeTab('risk_charts')}
        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer ${
          activeRightTab === 'risk_charts'
            ? 'border-[#31d6c4] bg-[#31d6c4]/15 text-[#0e9f8e] dark:text-[#31d6c4]'
            : 'border-transparent text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
        }`}
      >
        <Layers className="w-3.5 h-3.5" />
        <span>Gráficos de Risco</span>
      </button>

      <button
        type="button"
        onClick={() => onChangeTab('agent_script')}
        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer ${
          activeRightTab === 'agent_script'
            ? 'border-[#31d6c4] bg-[#31d6c4]/15 text-[#0e9f8e] dark:text-[#31d6c4]'
            : 'border-transparent text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
        }`}
      >
        <FileCode2 className="w-3.5 h-3.5" />
        <span>Script p/ Agente</span>
      </button>
    </div>

    <div className="flex-1 min-h-0 overflow-y-auto df-hover-scroll p-4">
      {activeRightTab === 'taint_svg' && (
        <OllamaTaintFlowSvgTab flows={activeReport?.attackSurface?.confirmedPaths || []} />
      )}

      {activeRightTab === 'risk_charts' && (
        <OllamaRiskChartsSvgTab report={activeReport} findings={softwareFindings} />
      )}

      {activeRightTab === 'agent_script' && (
        <OllamaAgentScriptTab
          targetAgent={targetAgent}
          scriptContent={displayedAgentScript}
          onSelectAgent={onSelectAgent}
          onCopyScript={onCopyScript}
          onDownloadMarkdown={onDownloadMarkdown}
          onAskOllamaToRefine={onAskOllamaToRefine}
        />
      )}
    </div>
  </section>
);
