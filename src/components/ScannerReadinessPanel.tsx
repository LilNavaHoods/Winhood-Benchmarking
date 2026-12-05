import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Database,
  RefreshCw,
  Server,
  ShieldAlert,
  Terminal,
  Wrench,
} from 'lucide-react';
import { csrfFetch } from '../utils/csrfFetch';

export interface ScannerCapabilitySummaryItem {
  toolId: string;
  displayName: string;
  category?: string;
  packagedInDockerWorker?: boolean;
  pinnedVersion?: string;
  installed: boolean;
  version: string | null;
  finalState: string;
  reason?: string;
  remediationHint?: string;
}

export interface ScannerCapabilitiesPayload {
  workerConfigured?: boolean;
  workerReachable: boolean;
  workerError?: string | null;
  probedAt?: string | null;
  capabilities: ScannerCapabilitySummaryItem[];
}

export interface EnvironmentHealthPayload {
  status?: string;
  version?: string;
  accessMode?: string;
  runtimeMode?: string;
  totpEnabled?: boolean;
}

export interface ScannerReadinessPanelProps {
  onNavigate: (tab: string) => void;
  hasEvaluations: boolean;
  initialCapabilities?: ScannerCapabilitiesPayload | null;
  initialHealth?: EnvironmentHealthPayload | null;
}

export interface ReadinessSummaryMetrics {
  packagedTotal: number;
  operationalCount: number;
  dbUnavailableCount: number;
  rulesUnavailableCount: number;
  blockedOrMissingCount: number;
  overallTone: 'OPERATIONAL' | 'PARTIAL' | 'OFFLINE';
  overallLabel: string;
}

export function computeReadinessSummary(
  capabilitiesPayload: ScannerCapabilitiesPayload | null
): ReadinessSummaryMetrics {
  if (!capabilitiesPayload || !capabilitiesPayload.workerReachable) {
    const allItems = capabilitiesPayload?.capabilities ?? [];
    const packaged = allItems.filter((c) => c.packagedInDockerWorker !== false);
    return {
      packagedTotal: packaged.length || 8,
      operationalCount: 0,
      dbUnavailableCount: 0,
      rulesUnavailableCount: 0,
      blockedOrMissingCount: packaged.length || 8,
      overallTone: 'OFFLINE',
      overallLabel: 'Worker Isolado Indisponível (Modo Motor Nativo)',
    };
  }

  const packaged = capabilitiesPayload.capabilities.filter(
    (c) => c.packagedInDockerWorker !== false
  );
  const items = packaged.length > 0 ? packaged : capabilitiesPayload.capabilities;

  let operationalCount = 0;
  let dbUnavailableCount = 0;
  let rulesUnavailableCount = 0;
  let blockedOrMissingCount = 0;

  for (const item of items) {
    if (item.finalState === 'OPERATIONAL') {
      operationalCount += 1;
    } else if (item.finalState === 'DATABASE_UNAVAILABLE') {
      dbUnavailableCount += 1;
    } else if (item.finalState === 'RULES_UNAVAILABLE') {
      rulesUnavailableCount += 1;
    } else {
      blockedOrMissingCount += 1;
    }
  }

  if (items.length > 0 && operationalCount === items.length) {
    return {
      packagedTotal: items.length,
      operationalCount,
      dbUnavailableCount,
      rulesUnavailableCount,
      blockedOrMissingCount,
      overallTone: 'OPERATIONAL',
      overallLabel: `Todos os ${operationalCount}/${items.length} Scanners Operacionais`,
    };
  }

  return {
    packagedTotal: items.length,
    operationalCount,
    dbUnavailableCount,
    rulesUnavailableCount,
    blockedOrMissingCount,
    overallTone: 'PARTIAL',
    overallLabel: `${operationalCount}/${items.length} Scanners Operacionais (Atenção Requerida)`,
  };
}

export function getCapabilityBadgeStyle(finalState: string): string {
  if (finalState === 'OPERATIONAL') {
    return 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30';
  }
  if (finalState === 'DATABASE_UNAVAILABLE' || finalState === 'RULES_UNAVAILABLE') {
    return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
  }
  return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
}

const ScannerReadinessCards: React.FC<{
  health: EnvironmentHealthPayload | null;
  capabilities: ScannerCapabilitiesPayload | null;
  summary: ReturnType<typeof computeReadinessSummary>;
  hasEvaluations: boolean;
  onNavigate: ScannerReadinessPanelProps['onNavigate'];
}> = ({ health, capabilities, summary, hasEvaluations, onNavigate }) => {
  const dbStatusLabel = !capabilities?.workerReachable
    ? 'Worker Offline'
    : summary.dbUnavailableCount === 0
      ? 'Bases Validadas (SHA-256)'
      : `${summary.dbUnavailableCount} Base(s) Pendente(s)`;

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#090d14] p-3">
        <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
          <span>Backend &amp; Acesso Local</span>
          <CheckCircle2 className="w-4 h-4 text-emerald-500" />
        </div>
        <div className="mt-1 font-mono font-bold text-slate-900 dark:text-slate-100">
          {health?.status || 'ONLINE'} · {health?.accessMode || 'UNRESTRICTED_LOCAL'}
        </div>
        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
          Motor nativo MQR/SAST/Taint/SBOM pronto sem login obrigatório
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#090d14] p-3">
        <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
          <span>Scanners Operacionais</span>
          {summary.operationalCount > 0 ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-500" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-amber-500" />
          )}
        </div>
        <div className="mt-1 font-mono font-bold text-slate-900 dark:text-slate-100">
          {summary.operationalCount} / {summary.packagedTotal} ferramentas
        </div>
        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
          Ruff · Bandit · Semgrep · Gitleaks · ESLint · Syft · Grype · OSV
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#090d14] p-3">
        <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
          <span>Bases Offline SCA (Grype/OSV)</span>
          {summary.dbUnavailableCount === 0 && capabilities?.workerReachable ? (
            <Database className="w-4 h-4 text-emerald-500" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-amber-500" />
          )}
        </div>
        <div className="mt-1 font-mono font-bold text-slate-900 dark:text-slate-100">
          {dbStatusLabel}
        </div>
        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
          {summary.dbUnavailableCount > 0
            ? 'Execute ./scripts/docker-update-scanner-dbs.sh'
            : 'Montagem somente leitura (:ro) sem internet no worker'}
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#090d14] p-3">
        <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
          <span>Próximo Passo Recomendado</span>
          <Terminal className="w-4 h-4 text-[#31d6c4]" />
        </div>
        <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
          {hasEvaluations ? 'Auditar Achados & Relatórios' : '1. Criar Projeto -> 2. Executar Wizard'}
        </div>
        <div className="mt-1.5 flex items-center gap-2">
          <button
            type="button"
            onClick={() => onNavigate(hasEvaluations ? 'findings' : 'projects')}
            className="text-[11px] font-semibold text-[#0e9f8e] dark:text-[#31d6c4] hover:underline cursor-pointer"
          >
            {hasEvaluations ? 'Abrir Achados' : 'Abrir Projetos'}
          </button>
          <span className="text-slate-400">·</span>
          <button
            type="button"
            onClick={() => onNavigate('wizard')}
            className="text-[11px] font-semibold text-[#0e9f8e] dark:text-[#31d6c4] hover:underline cursor-pointer"
          >
            Iniciar Benchmark
          </button>
        </div>
      </div>
    </div>
  );
};

const ScannerRemediationBanner: React.FC<{
  workerReachable: boolean;
  nonOperational: ScannerCapabilitySummaryItem[];
}> = ({ workerReachable, nonOperational }) => (
  <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs space-y-1.5">
    <div className="font-semibold text-amber-800 dark:text-amber-200 flex items-center gap-1.5">
      <AlertTriangle className="w-4 h-4 shrink-0" />
      <span>
        {!workerReachable
          ? 'Scanner Worker Docker não está conectado — o Motor Nativo MQR/SAST/Taint/SBOM continua operando localmente.'
          : `${nonOperational.length} scanner(s) do worker requerem atenção para operação completa:`}
      </span>
    </div>
    {!workerReachable ? (
      <p className="text-slate-700 dark:text-slate-300 font-mono text-[11px]">
        Para habilitar todos os 8 scanners isolados via Docker-First, execute{' '}
        <code>bash ./scripts/docker-up.sh</code> (Linux/macOS) ou{' '}
        <code>.\scripts\docker-up.ps1</code> (Windows Docker Desktop).
      </p>
    ) : (
      <ul className="space-y-1 text-slate-700 dark:text-slate-300">
        {nonOperational.map((item) => (
          <li key={item.toolId} className="flex flex-wrap items-center gap-2">
            <span className="font-mono font-semibold">{item.displayName}</span>
            <span
              className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${getCapabilityBadgeStyle(item.finalState)}`}
            >
              {item.finalState}
            </span>
            {item.remediationHint && (
              <span className="text-[11px] text-slate-600 dark:text-slate-400">
                — {item.remediationHint}
              </span>
            )}
          </li>
        ))}
      </ul>
    )}
  </div>
);

const ScannerCatalogTable: React.FC<{ items: ScannerCapabilitySummaryItem[] }> = ({ items }) => (
  <div className="overflow-x-auto border-t border-slate-200 dark:border-slate-800 pt-3">
    <table className="w-full text-left text-xs">
      <thead>
        <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
          <th className="py-2 pr-3 font-semibold">Scanner</th>
          <th className="py-2 pr-3 font-semibold">Categoria</th>
          <th className="py-2 pr-3 font-semibold">Versão</th>
          <th className="py-2 pr-3 font-semibold">Estado Real</th>
          <th className="py-2 font-semibold">Diagnóstico / Remediação</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
        {items.map((cap) => (
          <tr key={cap.toolId}>
            <td className="py-2 pr-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
              {cap.displayName}
            </td>
            <td className="py-2 pr-3 font-mono text-slate-600 dark:text-slate-400">
              {cap.category || 'SCANNER'}
            </td>
            <td className="py-2 pr-3 font-mono text-slate-600 dark:text-slate-400">
              {cap.version || cap.pinnedVersion || 'N/A'}
            </td>
            <td className="py-2 pr-3">
              <span
                className={`inline-block px-2 py-0.5 rounded border font-mono text-[10px] font-semibold ${getCapabilityBadgeStyle(cap.finalState)}`}
              >
                {cap.finalState}
              </span>
            </td>
            <td className="py-2 text-slate-600 dark:text-slate-400">
              {cap.finalState === 'OPERATIONAL'
                ? 'Autoteste positivo e negativo validado no worker isolado.'
                : cap.remediationHint || cap.reason || 'Aguardando configuração do worker.'}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

const TONE_BORDER_CLASS: Record<'OPERATIONAL' | 'PARTIAL' | 'OFFLINE', string> = {
  OPERATIONAL: 'border-emerald-500/30',
  PARTIAL: 'border-amber-500/40',
  OFFLINE: 'border-slate-300 dark:border-slate-700',
};

const OVERALL_BADGE_CLASS: Record<'OPERATIONAL' | 'PARTIAL' | 'OFFLINE', string> = {
  OPERATIONAL: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
  PARTIAL: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
  OFFLINE: 'bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30',
};

const ScannerReadinessHeader: React.FC<{
  loading: boolean;
  expanded: boolean;
  summary: ReturnType<typeof computeReadinessSummary>;
  onProbe: () => void;
  onToggleExpand: () => void;
  onNavigateTools: () => void;
}> = ({ loading, expanded, summary, onProbe, onToggleExpand, onNavigateTools }) => (
  <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-2">
        <Server className="w-4 h-4 text-[#31d6c4]" />
        <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
          Prontidão Operacional — Ambiente Local-Web &amp; Scanner Worker
        </h2>
        <span
          data-testid="readiness-overall-badge"
          className={`px-2 py-0.5 rounded border text-[11px] font-mono font-semibold ${OVERALL_BADGE_CLASS[summary.overallTone]}`}
        >
          {loading ? 'Verificando...' : summary.overallLabel}
        </span>
      </div>
      <p className="text-xs text-slate-600 dark:text-slate-400">
        Status real verificado por autoteste dos binários e integridade SHA-256 das bases offline. Nunca reporta sucesso falso quando o worker ou as bases SCA estão ausentes.
      </p>
    </div>

    <div className="flex flex-wrap items-center gap-2">
      <button
        type="button"
        onClick={onProbe}
        disabled={loading}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer disabled:opacity-60"
      >
        <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
        Reverificar Worker
      </button>
      <button
        type="button"
        onClick={onToggleExpand}
        aria-expanded={expanded}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
      >
        {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        {expanded ? 'Ocultar Detalhes dos Scanners' : 'Ver Detalhes dos Scanners'}
      </button>
      <button
        type="button"
        onClick={onNavigateTools}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border border-[#31d6c4]/40 text-[#0e9f8e] dark:text-[#31d6c4] hover:bg-[#31d6c4]/10 transition-colors cursor-pointer"
      >
        <Wrench className="w-3.5 h-3.5" />
        Gerenciar Scanners
      </button>
    </div>
  </div>
);

export const ScannerReadinessPanel: React.FC<ScannerReadinessPanelProps> = ({
  onNavigate,
  hasEvaluations,
  initialCapabilities = null,
  initialHealth = null,
}) => {
  const [capabilities, setCapabilities] = useState<ScannerCapabilitiesPayload | null>(
    initialCapabilities
  );
  const [health, setHealth] = useState<EnvironmentHealthPayload | null>(initialHealth);
  const [loading, setLoading] = useState<boolean>(!initialCapabilities);
  const [expanded, setExpanded] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const probeReadiness = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [healthRes, capRes] = await Promise.all([
        csrfFetch('/api/health'),
        csrfFetch('/api/scanner-worker/capabilities'),
      ]);
      if (healthRes.ok) {
        setHealth((await healthRes.json()) as EnvironmentHealthPayload);
      }
      if (capRes.ok) {
        setCapabilities((await capRes.json()) as ScannerCapabilitiesPayload);
      } else {
        setLoadError(`Falha ao consultar scanner worker (HTTP ${capRes.status}).`);
      }
    } catch {
      setLoadError('Não foi possível consultar a prontidão do backend/worker neste momento.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!initialCapabilities) {
      void probeReadiness();
    }
  }, [initialCapabilities, probeReadiness]);

  const summary = computeReadinessSummary(capabilities);
  const items = capabilities?.capabilities ?? [];
  const nonOperational = items.filter(
    (c) => c.finalState !== 'OPERATIONAL' && c.packagedInDockerWorker !== false
  );
  const showRemediationBanner =
    !loading && (!capabilities?.workerReachable || nonOperational.length > 0);

  return (
    <section
      aria-label="Prontidão do Ambiente e Scanners Isolados"
      data-testid="scanner-readiness-panel"
      className={`rounded-xl border ${TONE_BORDER_CLASS[summary.overallTone]} bg-white dark:bg-[#0f141c] p-5 space-y-4`}
    >
      <ScannerReadinessHeader
        loading={loading}
        expanded={expanded}
        summary={summary}
        onProbe={() => void probeReadiness()}
        onToggleExpand={() => setExpanded((prev) => !prev)}
        onNavigateTools={() => onNavigate('tools')}
      />

      <ScannerReadinessCards
        health={health}
        capabilities={capabilities}
        summary={summary}
        hasEvaluations={hasEvaluations}
        onNavigate={onNavigate}
      />

      {loadError && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300"
        >
          {loadError}
        </div>
      )}

      {showRemediationBanner && (
        <ScannerRemediationBanner
          workerReachable={Boolean(capabilities?.workerReachable)}
          nonOperational={nonOperational}
        />
      )}

      {expanded && <ScannerCatalogTable items={items} />}
    </section>
  );
};
