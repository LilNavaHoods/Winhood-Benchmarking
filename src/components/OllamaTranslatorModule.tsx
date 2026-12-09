import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Copy,
  Download,
  FileCode2,
  GitBranch,
  Layers,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
} from 'lucide-react';
import type { BenchmarkRun, NormalizedFinding } from '../types/benchmark';
import type {
  ForensicConfirmedTaintPath,
  ForensicDissectionReport,
} from '../types/forensic';
import { csrfFetch as fetch } from '../utils/csrfFetch';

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

interface OllamaModelTag {
  name: string;
  sizeBytes?: number;
  modifiedAt?: string;
}

interface OllamaStatusPayload {
  reachable: boolean;
  baseUrl: string;
  models: Array<string | OllamaModelTag>;
  defaultModel: string;
  readOnlyEnforced: true;
  nonNormativeBadge: string;
  reason?: string;
}

interface ChatMessageItem {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  actionMode: OllamaActionMode;
  timestampIso: string;
  modelName?: string;
  nonNormativeBadge?: string;
  isStreaming?: boolean;
}

interface ForensicDissectionApiResponse {
  runId: string;
  projectId: string;
  reportsBySoftware: Record<string, ForensicDissectionReport>;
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
    `> **Run ID:** \`${run.id}\` · **Software:** \`${report.softwareName}\` · **Custódia SHA-256:** \`${report.custodyDigest.forensicReportSha256.slice(0, 20)}...\``,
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

const OllamaHeaderBar: React.FC<{
  availableRuns: BenchmarkRun[];
  selectedRunId: string;
  selectedSoftwareId: string;
  selectedRun: BenchmarkRun | null;
  ollamaStatus: OllamaStatusPayload | null;
  selectedModel: string;
  isStreaming: boolean;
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
            QG: {qualityGateStatus} · Base: {ollamaStatus?.baseUrl || 'http://127.0.0.1:11434'}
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
            docker compose --profile ai up -d ollama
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
            onClick={() => setSelectedStepRole('SOURCE')}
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
            onClick={() => setSelectedStepRole('PROPAGATOR')}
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
            onClick={() => setSelectedStepRole('SINK')}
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

const OllamaChatColumn: React.FC<{
  softwareFindings: NormalizedFinding[];
  selectedFindingId: string;
  isStreaming: boolean;
  messages: ChatMessageItem[];
  selectedModel: string;
  promptInput: string;
  activeActionMode: OllamaActionMode;
  onSelectFinding: (id: string) => void;
  onPromptInputChange: (val: string) => void;
  onSendPrompt: (text: string, mode: OllamaActionMode) => void;
}> = ({
  softwareFindings,
  selectedFindingId,
  isStreaming,
  messages,
  selectedModel,
  promptInput,
  activeActionMode,
  onSelectFinding,
  onPromptInputChange,
  onSendPrompt,
}) => (
  <section
    aria-label="Chat Forense Local com Atalhos"
    className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d121a] flex flex-col h-[640px] overflow-hidden"
  >
    <div className="p-3 border-b border-slate-200 dark:border-slate-800 space-y-2 shrink-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-bold text-slate-800 dark:text-slate-100 flex items-center gap-1.5">
          <Terminal className="w-3.5 h-3.5 text-[#31d6c4]" />
          <span>6 Usos Práticos + Auditoria de Endereços Livres</span>
        </span>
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
            className="max-w-[230px] rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#090d13] px-2 py-1 text-[11px] font-mono"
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

      <div className="flex flex-wrap gap-1.5">
        {ACTION_SHORTCUTS.map((sc) => (
          <button
            key={sc.mode}
            type="button"
            disabled={isStreaming}
            onClick={() => onSendPrompt(sc.defaultPrompt, sc.mode)}
            className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-bold border transition-colors cursor-pointer ${sc.accentTone}`}
          >
            {sc.label}
          </button>
        ))}
      </div>
    </div>

    <div className="flex-1 min-h-0 overflow-y-auto df-hover-scroll p-4 space-y-3">
      {messages.length === 0 ? (
        <div className="h-full flex flex-col items-center justify-center text-center p-6 space-y-2 text-xs text-slate-500 dark:text-slate-400">
          <Sparkles className="w-8 h-8 text-[#31d6c4]" />
          <div className="font-bold text-slate-800 dark:text-slate-200">
            Tradutor Forense Local Pronto (Somente Leitura)
          </div>
          <p className="max-w-md">
            Clique em qualquer um dos atalhos acima (1 a 7) ou digite uma pergunta abaixo. Todo código do repositório analisado é isolado em blocos{' '}
            <code className="font-mono">&lt;UNTRUSTED_CODE_SNIPPET&gt;</code> contra prompt injection.
          </p>
        </div>
      ) : (
        messages.map((msg) => (
          <div
            key={msg.id}
            className={`rounded-xl border p-3.5 text-xs space-y-2 ${
              msg.role === 'user'
                ? 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090d13] ml-6'
                : 'border-[#31d6c4]/30 bg-[#31d6c4]/5 mr-2'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono font-bold text-[11px] text-slate-700 dark:text-slate-200">
                {msg.role === 'user'
                  ? `Analista · [${msg.actionMode}]`
                  : `Ollama (${msg.modelName || selectedModel})`}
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
          </div>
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
          placeholder="Pergunte sobre um fluxo Taint, peça um patch diff ou teste TP/TN (Enter envia, Shift+Enter quebra linha)..."
          className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0d121a] px-3 py-2 text-xs font-mono focus:outline-none focus:border-[#31d6c4]"
        />
        <button
          type="button"
          disabled={isStreaming || !promptInput.trim()}
          onClick={() => onSendPrompt(promptInput, 'free_chat')}
          className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-lg text-xs font-bold bg-[#31d6c4] text-slate-950 hover:bg-[#28bfb0] disabled:opacity-50 cursor-pointer shrink-0"
        >
          <Send className="w-3.5 h-3.5" />
          <span>Enviar</span>
        </button>
      </div>
    </div>
  </section>
);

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

  const [messages, setMessages] = useState<ChatMessageItem[]>([]);
  const [promptInput, setPromptInput] = useState<string>('');
  const [activeActionMode, setActiveActionMode] = useState<OllamaActionMode>('free_chat');
  const [isStreaming, setIsStreaming] = useState<boolean>(false);
  const abortControllerRef = useRef<AbortController | null>(null);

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

  const loadForensicDissection = useCallback(async (runId: string) => {
    if (!runId) return;
    try {
      const res = await fetch(`/api/runs/${encodeURIComponent(runId)}/forensic-dissection`, {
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
      void loadForensicDissection(selectedRun.id);
    }
  }, [selectedRun?.id, loadForensicDissection]);

  const activeReport: ForensicDissectionReport | null = useMemo(() => {
    if (!dissectionData) return null;
    return (
      dissectionData.reportsBySoftware[selectedSoftwareId] ||
      Object.values(dissectionData.reportsBySoftware)[0] ||
      null
    );
  }, [dissectionData, selectedSoftwareId]);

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

  const handleResetOrCancel = useCallback(() => {
    if (isStreaming && abortControllerRef.current) {
      abortControllerRef.current.abort();
      setIsStreaming(false);
      onNotify('Streaming do Ollama cancelado pelo usuário.', 'success');
      return;
    }
    setMessages([]);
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
        onSelectRun={(id) => setSelectedRunId(id)}
        onSelectSoftware={(id) => setSelectedSoftwareId(id)}
        onSelectModel={(m) => setSelectedModel(m)}
        onRefreshStatus={() => void loadOllamaStatus()}
        onResetOrCancel={handleResetOrCancel}
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        <OllamaChatColumn
          softwareFindings={softwareFindings}
          selectedFindingId={selectedFindingId}
          isStreaming={isStreaming}
          messages={messages}
          selectedModel={selectedModel}
          promptInput={promptInput}
          activeActionMode={activeActionMode}
          onSelectFinding={setSelectedFindingId}
          onPromptInputChange={setPromptInput}
          onSendPrompt={(text, mode) => void sendPromptToOllama(text, mode)}
        />

        <section
          aria-label="Visualizador Forense e Estúdio de Scripts"
          className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d121a] flex flex-col h-[640px] overflow-hidden"
        >
          <div className="p-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => setActiveRightTab('taint_svg')}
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
              onClick={() => setActiveRightTab('risk_charts')}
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
              onClick={() => setActiveRightTab('agent_script')}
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
              <OllamaTaintFlowSvgTab
                flows={activeReport?.attackSurface.confirmedPaths || []}
              />
            )}

            {activeRightTab === 'risk_charts' && (
              <OllamaRiskChartsSvgTab
                report={activeReport}
                findings={softwareFindings}
              />
            )}

            {activeRightTab === 'agent_script' && (
              <OllamaAgentScriptTab
                targetAgent={targetAgent}
                scriptContent={displayedAgentScript}
                onSelectAgent={(ag) => {
                  setTargetAgent(ag);
                  setCustomAgentScript(null);
                }}
                onCopyScript={() => void handleCopyScript()}
                onDownloadMarkdown={handleDownloadMarkdown}
                onAskOllamaToRefine={() =>
                  void sendPromptToOllama(
                    `Gere um Script de Alteração estruturado em Markdown otimizado para ${targetAgent}, cobrindo os achados mais críticos e endereços livres desta execução.`,
                    'agent_script'
                  )
                }
              />
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
