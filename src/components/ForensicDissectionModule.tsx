import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  FileCode2,
  GitBranch,
  Layers,
  Microscope,
  PackageSearch,
  RefreshCw,
  ShieldCheck,
  ShieldQuestion,
} from 'lucide-react';
import type { BenchmarkRun } from '../types/benchmark';
import type {
  ForensicDissectionReport,
  ForensicDissectionSummary,
  ScaReachabilityClassification,
  SqaleRatingLetter,
  SupplyChainDestinationReference,
  SupplyChainRegistrationState,
} from '../types/forensic';
import type { HotspotReviewStatus } from '../analyzers/types';
import { csrfFetch } from '../utils/csrfFetch';

type ForensicSubTab =
  | 'attack_surface'
  | 'architecture'
  | 'duplication_debt'
  | 'sca_reachability'
  | 'supply_chain_takeover'
  | 'hotspots';

type ScaReachabilityFilter = 'ALL' | ScaReachabilityClassification;
type HotspotStatusFilter = 'ALL' | HotspotReviewStatus;

interface ForensicApiResponse {
  runId: string;
  projectId: string;
  projectName: string;
  softwareId: string;
  availableSoftwares: Array<{
    softwareId: string;
    softwareName: string;
    forensicReportSha256: string;
  }>;
  summary: ForensicDissectionSummary;
  report: ForensicDissectionReport;
}

interface ProjectHotspotItem {
  fingerprint: string;
  ruleId: string;
  title: string;
  description: string;
  severity: string;
  filePath: string;
  lineNumber: number;
  softwareId: string | null;
  softwareName: string | null;
  runId: string | null;
  status: HotspotReviewStatus;
  comment: string;
  reviewer: string | null;
  reviewedAt: string | null;
  reviewId: string | null;
  carriedOver: boolean;
}

interface ProjectHotspotsSummary {
  totalHotspots: number;
  reviewedHotspots: number;
  toReviewCount: number;
  acknowledgedCount: number;
  fixedCount: number;
  safeCount: number;
  securityReviewPercent: number;
  securityReviewRating: 'A' | 'B' | 'C' | 'D' | 'E';
}

interface ProjectHotspotsApiResponse {
  projectId: string;
  hotspots: ProjectHotspotItem[];
  summary: ProjectHotspotsSummary;
}

export interface ForensicDissectionModuleProps {
  latestRun: BenchmarkRun | null;
  recentRuns: BenchmarkRun[];
  onRefreshWorkspace?: () => Promise<void> | void;
  onNotify?: (message: string, type?: 'success' | 'error') => void;
}

const RATING_TEXT_CLASS: Record<SqaleRatingLetter, string> = {
  A: 'text-emerald-700 dark:text-emerald-400',
  B: 'text-teal-700 dark:text-teal-400',
  C: 'text-amber-700 dark:text-amber-400',
  D: 'text-orange-700 dark:text-orange-400',
  E: 'text-rose-700 dark:text-rose-400',
};

const REACHABILITY_META: Record<
  ScaReachabilityClassification,
  { label: string; textClass: string }
> = {
  DIRECT_REACHABLE: {
    label: 'DIRECT_REACHABLE',
    textClass: 'text-rose-700 dark:text-rose-400 font-semibold',
  },
  IMPORTED: {
    label: 'IMPORTED',
    textClass: 'text-amber-700 dark:text-amber-400 font-semibold',
  },
  TRANSITIVE_UNREACHED: {
    label: 'TRANSITIVE_UNREACHED',
    textClass: 'text-slate-600 dark:text-slate-400',
  },
};

const HOTSPOT_STATUS_LABEL: Record<HotspotReviewStatus, string> = {
  TO_REVIEW: 'A revisar',
  ACKNOWLEDGED: 'Confirmado (Acknowledged)',
  FIXED: 'Corrigido (Fixed)',
  SAFE: 'Seguro (Safe)',
};

const SUB_TABS: Array<{
  id: ForensicSubTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'attack_surface', label: 'Superfície de Ataque', icon: AlertTriangle },
  { id: 'architecture', label: 'Arquitetura & Ciclos', icon: GitBranch },
  { id: 'duplication_debt', label: 'Clones & Dívida SQALE', icon: Layers },
  { id: 'sca_reachability', label: 'Reachability SCA', icon: PackageSearch },
  { id: 'supply_chain_takeover', label: 'Endereços Livres & Takeover', icon: ShieldCheck },
  { id: 'hotspots', label: 'Security Hotspots', icon: ShieldQuestion },
];

function AttackSurfacePanel({ report }: { report: ForensicDissectionReport }) {
  const { entrypoints, criticalSinks, confirmedPaths } = report.attackSurface;

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Caminhos Confirmados (Source → Propagator → Sink)
          </h3>
          <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {confirmedPaths.length} fluxo(s) confirmado(s)
          </span>
        </div>

        {confirmedPaths.length === 0 ? (
          <p className="text-xs text-slate-600 dark:text-slate-400 py-3">
            Nenhum fluxo taint confirmado entre entrypoints e sinks críticos foi detectado neste snapshot.
          </p>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {confirmedPaths.map((pathItem) => (
              <div key={pathItem.id} className="py-4 first:pt-1 last:pb-1 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {pathItem.title}
                  </div>
                  <div className="text-xs font-mono text-slate-600 dark:text-slate-400">
                    <span className="font-semibold text-rose-700 dark:text-rose-400">
                      {pathItem.severity}
                    </span>
                    {' · '}
                    {pathItem.ruleId}
                    {pathItem.cwe ? ` · ${pathItem.cwe}` : ''}
                  </div>
                </div>
                <div className="text-xs font-mono text-slate-600 dark:text-slate-400">
                  {pathItem.entrypointFile
                    ? `Entrypoint: ${pathItem.entrypointFile}:${pathItem.entrypointLine ?? 1} → `
                    : ''}
                  Sink: {pathItem.sinkFile}:{pathItem.sinkLine}
                </div>
                {pathItem.steps.length > 0 && (
                  <ol className="space-y-1.5 pl-4 list-decimal text-xs">
                    {pathItem.steps.map((step) => (
                      <li
                        key={`${pathItem.id}-step-${step.stepOrder}`}
                        className="text-slate-700 dark:text-slate-300"
                      >
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          [{step.nodeType}]
                        </span>{' '}
                        <span className="font-mono text-slate-600 dark:text-slate-400">
                          {step.filePath}:{step.lineNumber}
                        </span>{' '}
                        {step.symbolName ? `(${step.symbolName})` : ''}
                        {step.codeSnippet && (
                          <code className="block mt-1 px-2.5 py-1.5 rounded bg-slate-100 dark:bg-slate-900 font-mono text-[11px] text-slate-800 dark:text-slate-200 overflow-x-auto">
                            {step.codeSnippet}
                          </code>
                        )}
                      </li>
                    ))}
                  </ol>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-3">
          <div className="flex items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Entrypoints Expostos
            </h3>
            <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
              {entrypoints.length} total
            </span>
          </div>
          {entrypoints.length === 0 ? (
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Nenhum entrypoint HTTP, GraphQL, CLI, WebSocket ou Upload mapeado.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-3 font-semibold">Tipo</th>
                    <th className="py-2 pr-3 font-semibold">Rota / Handler</th>
                    <th className="py-2 font-semibold">Localização</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                  {entrypoints.slice(0, 60).map((ep) => (
                    <tr key={ep.id}>
                      <td className="py-2 pr-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {ep.kind}
                        {ep.methodOrChannel ? ` · ${ep.methodOrChannel}` : ''}
                      </td>
                      <td className="py-2 pr-3 font-mono text-slate-900 dark:text-slate-100 break-all">
                        {ep.routeOrSymbol}
                      </td>
                      <td className="py-2 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {ep.filePath}:{ep.lineNumber}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-3">
          <div className="flex items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Sinks Críticos
            </h3>
            <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
              {criticalSinks.length} total
            </span>
          </div>
          {criticalSinks.length === 0 ? (
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Nenhum sink crítico (SQL, Shell, FS dinâmico, SSRF, Desserialização, Crypto, LLM) encontrado.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-3 font-semibold">Categoria</th>
                    <th className="py-2 pr-3 font-semibold">Invocação</th>
                    <th className="py-2 font-semibold">Localização</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                  {criticalSinks.slice(0, 60).map((sink) => (
                    <tr key={sink.id}>
                      <td className="py-2 pr-3 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {sink.kind}
                      </td>
                      <td className="py-2 pr-3 font-mono text-slate-900 dark:text-slate-100 break-all">
                        {sink.callee}
                      </td>
                      <td className="py-2 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {sink.filePath}:{sink.lineNumber}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function ArchitecturePanel({ report }: { report: ForensicDissectionReport }) {
  const { circularDependencies, godFiles, nodes, summary } = report.architectureGraph;
  const topModules = useMemo(
    () =>
      [...nodes]
        .sort(
          (a, b) =>
            b.fanIn + b.fanOut - (a.fanIn + a.fanOut) ||
            b.cognitiveComplexity - a.cognitiveComplexity ||
            a.filePath.localeCompare(b.filePath)
        )
        .slice(0, 30),
    [nodes]
  );

  const maxFanIn = useMemo(
    () => nodes.reduce((acc, n) => Math.max(acc, n.fanIn), 0),
    [nodes]
  );
  const maxFanOut = useMemo(
    () => nodes.reduce((acc, n) => Math.max(acc, n.fanOut), 0),
    [nodes]
  );

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-3">
          <div className="flex items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Dependências Circulares (Tarjan SCC)
            </h3>
            <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
              {circularDependencies.length} ciclo(s)
            </span>
          </div>
          {circularDependencies.length === 0 ? (
            <p className="text-xs text-emerald-700 dark:text-emerald-400">
              Nenhuma dependência circular detectada no grafo de imports internos ({summary.totalEdges} arestas analisadas).
            </p>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {circularDependencies.map((cycle) => (
                <li key={cycle.cycleId} className="py-2.5 space-y-1">
                  <div className="font-mono font-semibold text-rose-700 dark:text-rose-400">
                    {cycle.cycleId} · {cycle.length} módulo(s)
                  </div>
                  <div className="font-mono text-slate-700 dark:text-slate-300 break-all">
                    {cycle.nodes.join(' → ')}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-3">
          <div className="flex items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              God Files & Hotspots de Complexidade Cognitiva
            </h3>
            <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
              {godFiles.length} hotspot(s)
            </span>
          </div>
          {godFiles.length === 0 ? (
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Nenhum arquivo excedeu os limiares forenses de God File (LOC ≥ 450, funções ≥ 15, complexidade cognitiva ≥ 20 ou fan-out ≥ 12).
            </p>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {godFiles.map((gf) => (
                <li key={gf.filePath} className="py-2.5 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                      {gf.filePath}
                    </span>
                    <span className="font-mono tabular-nums text-amber-700 dark:text-amber-400 shrink-0">
                      Cog {gf.cognitiveComplexity} · {gf.loc} LOC
                    </span>
                  </div>
                  <div className="text-slate-600 dark:text-slate-400">
                    {gf.hotspotReasons.join(' · ')}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Módulos por Acoplamento e Instabilidade (fanIn · fanOut · I = fanOut / (fanIn + fanOut))
          </h3>
          <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            Instabilidade média: {summary.avgInstability.toFixed(2)} · Máx. Fan-In: {maxFanIn} · Máx. Fan-Out: {maxFanOut}
          </span>
        </div>
        {topModules.length === 0 ? (
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Nenhum módulo fonte analisável encontrado.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-3 font-semibold">Arquivo</th>
                  <th className="py-2 pr-3 font-semibold">Linguagem</th>
                  <th className="py-2 pr-3 font-semibold text-right">Fan-In</th>
                  <th className="py-2 pr-3 font-semibold text-right">Fan-Out</th>
                  <th className="py-2 pr-3 font-semibold text-right">Instabilidade</th>
                  <th className="py-2 pr-3 font-semibold text-right">LOC</th>
                  <th className="py-2 font-semibold text-right">Complexidade Cognitiva</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                {topModules.map((mod) => (
                  <tr key={mod.filePath}>
                    <td className="py-2 pr-3 font-mono text-slate-900 dark:text-slate-100 break-all">
                      {mod.filePath}
                    </td>
                    <td className="py-2 pr-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {mod.language}
                    </td>
                    <td className="py-2 pr-3 font-mono tabular-nums text-right text-slate-800 dark:text-slate-200">
                      {mod.fanIn}
                    </td>
                    <td className="py-2 pr-3 font-mono tabular-nums text-right text-slate-800 dark:text-slate-200">
                      {mod.fanOut}
                    </td>
                    <td className="py-2 pr-3 font-mono tabular-nums text-right text-slate-800 dark:text-slate-200">
                      {mod.instability.toFixed(2)}
                    </td>
                    <td className="py-2 pr-3 font-mono tabular-nums text-right text-slate-600 dark:text-slate-400">
                      {mod.loc}
                    </td>
                    <td className="py-2 font-mono tabular-nums text-right text-slate-800 dark:text-slate-200">
                      {mod.cognitiveComplexity}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function DuplicationAndDebtPanel({ report }: { report: ForensicDissectionReport }) {
  const debt = report.duplicationAndDebt;

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5">
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Rating SQALE
            </div>
            <div className={`mt-1 text-2xl font-mono font-bold tabular-nums ${RATING_TEXT_CLASS[debt.sqaleRating]}`}>
              {debt.sqaleRating}
            </div>
            <div className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
              Ratio: {debt.sqaleDebtRatio.toFixed(2)}%
            </div>
          </div>

          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Dívida Técnica
            </div>
            <div className="mt-1 text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {debt.sqaleDebtMinutes} min
            </div>
            <div className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
              Custo dev: {debt.totalLoc * 30} min
            </div>
          </div>

          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Densidade de Clones
            </div>
            <div className="mt-1 text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {debt.duplicatedLinesDensity.toFixed(2)}%
            </div>
            <div className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
              {debt.duplicatedLines} linhas · {debt.duplicatedBlocksCount} bloco(s)
            </div>
          </div>

          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Densidade de Comentários
            </div>
            <div className="mt-1 text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {debt.commentLinesDensity.toFixed(2)}%
            </div>
            <div className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
              {debt.commentLines} coment. / {debt.totalLoc} LOC
            </div>
          </div>

          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Cobertura Combinada
            </div>
            <div className="mt-1 text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {debt.combinedCoverage.status === 'MEASURED' &&
              debt.combinedCoverage.combinedCoveragePercent !== null
                ? `${debt.combinedCoverage.combinedCoveragePercent.toFixed(2)}%`
                : 'N/A'}
            </div>
            <div className="text-xs font-mono text-slate-600 dark:text-slate-400">
              {debt.combinedCoverage.status}
            </div>
          </div>
        </div>
      </section>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Blocos Duplicados Calibrados (Arquivo A ↔ Arquivo B)
          </h3>
          <span className="text-xs font-mono text-slate-600 dark:text-slate-400">
            Geral: ≥100 tokens / ≥10 linhas · Java: ≥10 statements
          </span>
        </div>

        {debt.duplicatedBlocks.length === 0 ? (
          <p className="text-xs text-emerald-700 dark:text-emerald-400">
            Nenhum bloco duplicado acima dos limiares calibrados foi encontrado neste snapshot.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-3 font-semibold">Arquivo A</th>
                  <th className="py-2 pr-3 font-semibold">Arquivo B</th>
                  <th className="py-2 pr-3 font-semibold">Modo</th>
                  <th className="py-2 pr-3 font-semibold text-right">Tokens / Linhas</th>
                  <th className="py-2 font-semibold">Trecho</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                {debt.duplicatedBlocks.map((block) => (
                  <tr key={block.blockId}>
                    <td className="py-2.5 pr-3 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {block.fileA}:{block.startLineA}-{block.endLineA}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {block.fileB}:{block.startLineB}-{block.endLineB}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {block.language} · {block.calibrationMode}
                    </td>
                    <td className="py-2.5 pr-3 font-mono tabular-nums text-right text-slate-800 dark:text-slate-200 whitespace-nowrap">
                      {block.tokenCount} tok · {block.lineCount} ln
                    </td>
                    <td className="py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-400 max-w-md truncate">
                      {block.preview}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function ScaReachabilityPanel({ report }: { report: ForensicDissectionReport }) {
  const [filter, setFilter] = useState<ScaReachabilityFilter>('ALL');
  const sca = report.scaReachability;

  const filteredItems = useMemo(() => {
    if (filter === 'ALL') return sca.items;
    return sca.items.filter((item) => item.reachability === filter);
  }, [sca.items, filter]);

  const filterButtons: Array<{ id: ScaReachabilityFilter; label: string; count: number }> = [
    { id: 'ALL', label: 'Todos', count: sca.summary.totalCves },
    { id: 'DIRECT_REACHABLE', label: 'DIRECT_REACHABLE', count: sca.summary.directReachableCount },
    { id: 'IMPORTED', label: 'IMPORTED', count: sca.summary.importedCount },
    {
      id: 'TRANSITIVE_UNREACHED',
      label: 'TRANSITIVE_UNREACHED',
      count: sca.summary.transitiveUnreachedCount,
    },
  ];

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filtrar CVEs por reachability">
          {filterButtons.map((btn) => {
            const active = filter === btn.id;
            return (
              <button
                key={btn.id}
                type="button"
                onClick={() => setFilter(btn.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white dark:bg-[#31d6c4] dark:text-slate-950 font-semibold'
                    : 'bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800/80 dark:text-slate-300 dark:hover:bg-slate-800'
                }`}
              >
                {btn.label} ({btn.count})
              </button>
            );
          })}
        </div>

        <div className="text-xs font-mono text-slate-600 dark:text-slate-400">
          Catálogo CISA KEV: <span className="font-semibold text-slate-900 dark:text-slate-100">{sca.kevCatalogStatus}</span>
          {sca.kevCatalogStatus === 'LOADED' ? ` (${sca.summary.kevConfirmedCount} hit(s))` : ''}
        </div>
      </div>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5">
        {filteredItems.length === 0 ? (
          <p className="text-xs text-slate-600 dark:text-slate-400 py-3">
            Nenhuma CVE correspondente ao filtro selecionado foi identificada neste snapshot.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-3 font-semibold">CVE</th>
                  <th className="py-2 pr-3 font-semibold">Pacote</th>
                  <th className="py-2 pr-3 font-semibold">Reachability</th>
                  <th className="py-2 pr-3 font-semibold">Severidade / CVSS / EPSS</th>
                  <th className="py-2 pr-3 font-semibold">Evidência AST</th>
                  <th className="py-2 font-semibold">CISA KEV</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                {filteredItems.map((item) => {
                  const reachMeta = REACHABILITY_META[item.reachability];
                  return (
                    <tr key={`${item.cveId}-${item.packageName}-${item.installedVersion}`}>
                      <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {item.cveId}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-800 dark:text-slate-200 whitespace-nowrap">
                        {item.packageName}@{item.installedVersion}
                        {item.fixedVersion ? (
                          <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                            Fix: {item.fixedVersion}
                          </span>
                        ) : null}
                      </td>
                      <td className={`py-2.5 pr-3 font-mono whitespace-nowrap ${reachMeta.textClass}`}>
                        {reachMeta.label}
                      </td>
                      <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {item.severity}
                        {item.cvssScore !== null ? ` · CVSS ${item.cvssScore.toFixed(1)}` : ''}
                        {item.epssScore !== null ? ` · EPSS ${(item.epssScore * 100).toFixed(1)}%` : ''}
                      </td>
                      <td className="py-2.5 pr-3 text-slate-600 dark:text-slate-400">
                        <div>{item.importedInFiles.length} arquivo(s) · {item.callSites.length} chamada(s)</div>
                        {item.callSites[0] && (
                          <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                            {item.callSites[0].filePath}:{item.callSites[0].lineNumber} ({item.callSites[0].callee})
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {item.cisaKev === true
                          ? 'KEV_CONFIRMED'
                          : item.cisaKev === false
                            ? 'NOT_IN_KEV'
                            : item.kevStatus}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function HotspotReviewRow({
  item,
  draftStatus,
  draftComment,
  isSaving,
  onStatusChange,
  onCommentChange,
  onSave,
}: {
  item: ProjectHotspotItem;
  draftStatus: HotspotReviewStatus;
  draftComment: string;
  isSaving: boolean;
  onStatusChange: (status: HotspotReviewStatus) => void;
  onCommentChange: (comment: string) => void;
  onSave: () => void;
}) {
  return (
    <div className="p-4 space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-0.5">
          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            {item.title}
          </div>
          <div className="text-xs font-mono text-slate-600 dark:text-slate-400">
            {item.ruleId} · {item.filePath}:{item.lineNumber} · {HOTSPOT_STATUS_LABEL[item.status]}
          </div>
        </div>
        <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
          FP {item.fingerprint.slice(0, 12)}
        </span>
      </div>

      {item.description && (
        <p className="text-xs text-slate-600 dark:text-slate-400">{item.description}</p>
      )}

      <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-center">
        <label
          htmlFor={`hotspot-status-${item.fingerprint}`}
          className="md:col-span-3 flex flex-col gap-1"
        >
          <span className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
            Decisão de Revisão
          </span>
          <select
            id={`hotspot-status-${item.fingerprint}`}
            aria-label={`Decisão de revisão para ${item.ruleId}`}
            value={draftStatus}
            onChange={(e) => onStatusChange(e.target.value as HotspotReviewStatus)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#080b10] text-xs text-slate-900 dark:text-slate-100"
          >
            <option value="TO_REVIEW">TO_REVIEW (Pendente)</option>
            <option value="SAFE">SAFE (Controlado / Seguro)</option>
            <option value="FIXED">FIXED (Corrigido)</option>
            <option value="ACKNOWLEDGED">ACKNOWLEDGED (Risco Reconhecido)</option>
          </select>
        </label>

        <label
          htmlFor={`hotspot-comment-${item.fingerprint}`}
          className="md:col-span-7 flex flex-col gap-1"
        >
          <span className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
            Justificativa de Auditoria (obrigatória ao revisar)
          </span>
          <input
            id={`hotspot-comment-${item.fingerprint}`}
            type="text"
            value={draftComment}
            placeholder="Ex.: Entrada validada por allowlist estrita no middleware..."
            onChange={(e) => onCommentChange(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#080b10] text-xs text-slate-900 dark:text-slate-100"
          />
        </label>

        <div className="md:col-span-2 flex items-end pt-4">
          <button
            type="button"
            disabled={isSaving}
            onClick={onSave}
            className="w-full px-3 py-1.5 rounded-lg bg-[#0f766e] hover:bg-[#115e59] dark:bg-[#31d6c4] dark:hover:bg-[#25bfa9] text-white dark:text-slate-950 font-semibold text-xs transition-colors disabled:opacity-50 cursor-pointer"
          >
            {isSaving ? 'Salvando...' : 'Salvar Revisão'}
          </button>
        </div>
      </div>
    </div>
  );
}

function SecurityHotspotsReviewPanel({
  projectId,
  onRefreshWorkspace,
  onNotify,
}: {
  projectId: string;
  onRefreshWorkspace?: () => Promise<void> | void;
  onNotify?: (message: string, type?: 'success' | 'error') => void;
}) {
  const [hotspots, setHotspots] = useState<ProjectHotspotItem[]>([]);
  const [summary, setSummary] = useState<ProjectHotspotsSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<HotspotStatusFilter>('ALL');
  const [draftStatusByFp, setDraftStatusByFp] = useState<Record<string, HotspotReviewStatus>>({});
  const [draftCommentByFp, setDraftCommentByFp] = useState<Record<string, string>>({});
  const [savingFp, setSavingFp] = useState<string | null>(null);

  const loadHotspots = useCallback(async () => {
    if (!projectId) return;
    setLoading(true);
    setError(null);
    try {
      const res = await csrfFetch(`/api/projects/${encodeURIComponent(projectId)}/hotspots`);
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      const data = (await res.json()) as ProjectHotspotsApiResponse;
      setHotspots(data.hotspots || []);
      setSummary(data.summary || null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha ao carregar fila de Security Hotspots.');
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void loadHotspots();
  }, [loadHotspots]);

  const filteredHotspots = useMemo(() => {
    if (statusFilter === 'ALL') return hotspots;
    return hotspots.filter((item) => item.status === statusFilter);
  }, [hotspots, statusFilter]);

  const handleSaveReview = async (item: ProjectHotspotItem) => {
    const nextStatus = draftStatusByFp[item.fingerprint] || item.status;
    const comment = (draftCommentByFp[item.fingerprint] ?? item.comment ?? '').trim();
    if (nextStatus !== 'TO_REVIEW' && comment.length < 3) {
      onNotify?.('Informe um comentário de auditoria (mínimo 3 caracteres) para concluir a revisão.', 'error');
      return;
    }

    setSavingFp(item.fingerprint);
    try {
      const res = await csrfFetch(
        `/api/projects/${encodeURIComponent(projectId)}/hotspots/${encodeURIComponent(item.fingerprint)}/review`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            status: nextStatus,
            comment,
            ruleId: item.ruleId,
          }),
        }
      );
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      const payload = (await res.json()) as { summary?: ProjectHotspotsSummary };
      if (payload.summary) setSummary(payload.summary);
      await loadHotspots();
      await onRefreshWorkspace?.();
      onNotify?.(`Security Hotspot ${item.ruleId} atualizado para ${nextStatus}.`, 'success');
    } catch (err) {
      onNotify?.(
        err instanceof Error ? err.message : 'Erro ao salvar revisão do Security Hotspot.',
        'error'
      );
    } finally {
      setSavingFp(null);
    }
  };

  if (!projectId) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 text-xs text-slate-600 dark:text-slate-400">
        Selecione uma execução vinculada a um projeto para revisar Security Hotspots.
      </div>
    );
  }

  const totalCount = summary?.totalHotspots ?? hotspots.length;
  const filterOptions: Array<{ id: HotspotStatusFilter; label: string }> = [
    { id: 'ALL', label: `Todos (${totalCount})` },
    { id: 'TO_REVIEW', label: `A revisar (${summary?.toReviewCount ?? 0})` },
    { id: 'SAFE', label: `Safe (${summary?.safeCount ?? 0})` },
    { id: 'FIXED', label: `Fixed (${summary?.fixedCount ?? 0})` },
    { id: 'ACKNOWLEDGED', label: `Acknowledged (${summary?.acknowledgedCount ?? 0})` },
  ];

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-6">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Security Review Rating
            </div>
            <div
              className={`text-2xl font-mono font-bold tabular-nums ${
                summary ? RATING_TEXT_CLASS[summary.securityReviewRating] : 'text-slate-900 dark:text-slate-100'
              }`}
            >
              {summary ? `${summary.securityReviewRating} (${summary.securityReviewPercent.toFixed(0)}%)` : '—'}
            </div>
          </div>
          <div className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {summary?.reviewedHotspots ?? 0} revisado(s) de {totalCount} hotspot(s)
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filtrar Security Hotspots por status">
          {filterOptions.map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setStatusFilter(opt.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
                statusFilter === opt.id
                  ? 'bg-slate-900 text-white dark:bg-[#31d6c4] dark:text-slate-950 font-semibold'
                  : 'bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800/80 dark:text-slate-300 dark:hover:bg-slate-800'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/30 p-4 text-xs text-rose-800 dark:text-rose-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-6 text-xs text-slate-600 dark:text-slate-400">
          Carregando fila de revisão de Security Hotspots...
        </div>
      ) : filteredHotspots.length === 0 ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-6 text-xs text-slate-600 dark:text-slate-400">
          Nenhum Security Hotspot encontrado para o filtro atual.
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] divide-y divide-slate-200 dark:divide-slate-800">
          {filteredHotspots.map((item) => (
            <HotspotReviewRow
              key={item.fingerprint}
              item={item}
              draftStatus={draftStatusByFp[item.fingerprint] || item.status}
              draftComment={draftCommentByFp[item.fingerprint] ?? item.comment ?? ''}
              isSaving={savingFp === item.fingerprint}
              onStatusChange={(status) =>
                setDraftStatusByFp((prev) => ({ ...prev, [item.fingerprint]: status }))
              }
              onCommentChange={(comment) =>
                setDraftCommentByFp((prev) => ({ ...prev, [item.fingerprint]: comment }))
              }
              onSave={() => {
                void handleSaveReview(item);
              }}
            />
          ))}
        </div>
      )}
    </div>
  );
}

const REGISTRATION_STATE_META: Record<
  SupplyChainRegistrationState,
  { label: string; badgeClass: string }
> = {
  UNREGISTERED_FREE_FOR_TAKEOVER: {
    label: 'LIVRE / RISCO DE SEQUESTRO',
    badgeClass:
      'bg-rose-500/15 text-rose-700 dark:text-rose-300 border border-rose-500/40 font-semibold',
  },
  REGISTERED_ACTIVE: {
    label: 'REGISTRADO',
    badgeClass:
      'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/40',
  },
  VERIFICATION_SKIPPED_OFFLINE: {
    label: 'OFFLINE (NÃO VERIFICADO)',
    badgeClass:
      'bg-slate-500/15 text-slate-700 dark:text-slate-300 border border-slate-500/30',
  },
  VERIFICATION_INCONCLUSIVE: {
    label: 'INCONCLUSIVO',
    badgeClass:
      'bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/40',
  },
};

function SupplyChainDestinationsPanel({
  report,
  onVerifyExternalDestinations,
  verifyingDestinations,
}: {
  report: ForensicDissectionReport;
  onVerifyExternalDestinations: () => void;
  verifyingDestinations: boolean;
}) {
  const section = report.supplyChainDestinations;
  const items: SupplyChainDestinationReference[] = section?.items || [];
  const summary = section?.summary || {
    totalDestinations: 0,
    unregisteredFreeForTakeoverCount: 0,
    registeredActiveCount: 0,
    verificationSkippedOfflineCount: 0,
    verificationInconclusiveCount: 0,
    missingIntegrityDigestCount: 0,
  };

  return (
    <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Detecção de Endereços Livres & Sequestro de Destinos (Dangling Reference / RepoJacking / Image Takeover)
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Camada 1 (100% offline) extrai imagens Docker, scripts remotos (curl|sh, irm|iex), repositórios Git e pacotes. A Camada 2 (Opt-In) verifica DNS/Registries em modo somente leitura com guarda anti-SSRF.
          </p>
        </div>

        <button
          type="button"
          disabled={verifyingDestinations}
          onClick={onVerifyExternalDestinations}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#0e9f8e] hover:bg-[#0c8778] text-white text-xs font-semibold transition-colors cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${verifyingDestinations ? 'animate-spin' : ''}`} />
          <span>
            {verifyingDestinations
              ? 'Sondando DNS & Registries...'
              : 'Verificar Endereços Livres (DNS/Registros)'}
          </span>
        </button>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
          <div className="text-slate-500">Destinos Extraídos</div>
          <div className="mt-1 text-lg font-bold text-slate-900 dark:text-slate-100">
            {summary.totalDestinations}
          </div>
        </div>
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/5 p-3">
          <div className="text-rose-600 dark:text-rose-400">Livres p/ Sequestro (BLOCKER)</div>
          <div className="mt-1 text-lg font-bold text-rose-700 dark:text-rose-300">
            {summary.unregisteredFreeForTakeoverCount}
          </div>
        </div>
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
          <div className="text-amber-600 dark:text-amber-400">Sem Digest @sha256 / Checksum</div>
          <div className="mt-1 text-lg font-bold text-amber-700 dark:text-amber-300">
            {summary.missingIntegrityDigestCount}
          </div>
        </div>
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
          <div className="text-emerald-600 dark:text-emerald-400">Registrados Confirmados</div>
          <div className="mt-1 text-lg font-bold text-emerald-700 dark:text-emerald-300">
            {summary.registeredActiveCount}
          </div>
        </div>
      </div>

      {items.length === 0 ? (
        <p className="text-xs text-slate-600 dark:text-slate-400 py-4">
          Nenhuma referência externa de imagem container, download remoto, repositório Git ou pacote de instalação foi encontrada nos arquivos inspecionados.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <th className="py-2.5 pr-3">Status do Destino</th>
                <th className="py-2.5 px-3">Categoria</th>
                <th className="py-2.5 px-3">Alvo Normalizado</th>
                <th className="py-2.5 px-3">Integridade</th>
                <th className="py-2.5 px-3">Arquivo : Linha</th>
                <th className="py-2.5 pl-3">Evidência & Remediação</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
              {items.map((item) => {
                const meta = REGISTRATION_STATE_META[item.registrationState];
                return (
                  <tr key={item.id} className="align-top">
                    <td className="py-3 pr-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[11px] ${meta.badgeClass}`}>
                        {meta.label}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-slate-700 dark:text-slate-300">{item.kind}</td>
                    <td className="py-3 px-3 text-slate-900 dark:text-slate-100 break-all">
                      <div>{item.normalizedTarget}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{item.snippet}</div>
                    </td>
                    <td className="py-3 px-3">
                      {item.hasIntegrityDigest ? (
                        <span className="text-emerald-600 dark:text-emerald-400">Fixado (SHA-256)</span>
                      ) : (
                        <span className="text-amber-600 dark:text-amber-400">Sem Digest (CWE-494)</span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {item.filePath}:{item.lineNumber}
                    </td>
                    <td className="py-3 pl-3 font-sans text-slate-600 dark:text-slate-300 space-y-1">
                      {item.verificationReason && (
                        <div className="text-[11px] font-medium text-slate-800 dark:text-slate-200">
                          {item.verificationReason}
                        </div>
                      )}
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {item.remediation}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function ForensicReportBody({
  report,
  projectId,
  activeTab,
  onSelectTab,
  onVerifyExternalDestinations,
  verifyingDestinations,
  onRefreshWorkspace,
  onNotify,
}: {
  report: ForensicDissectionReport;
  projectId: string;
  activeTab: ForensicSubTab;
  onSelectTab: (tab: ForensicSubTab) => void;
  onVerifyExternalDestinations: () => void;
  verifyingDestinations: boolean;
  onRefreshWorkspace?: () => Promise<void> | void;
  onNotify?: (message: string, type?: 'success' | 'error') => void;
}) {
  return (
    <>
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Superfície & Caminhos Taint
          </div>
          <div className="mt-1 text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {report.attackSurface.summary.confirmedPathsCount}
          </div>
          <div className="mt-1 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {report.attackSurface.summary.entrypointsCount} entrypoints · {report.attackSurface.summary.criticalSinksCount} sinks
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Arquitetura & Ciclos
          </div>
          <div className="mt-1 text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {report.architectureGraph.summary.circularDependenciesCount}
          </div>
          <div className="mt-1 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {report.architectureGraph.summary.godFilesCount} God Files · {report.architectureGraph.summary.totalModules} módulos
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Dívida SQALE & Clones
          </div>
          <div
            className={`mt-1 text-2xl font-mono font-bold tabular-nums ${RATING_TEXT_CLASS[report.duplicationAndDebt.sqaleRating]}`}
          >
            Nota {report.duplicationAndDebt.sqaleRating} ({report.duplicationAndDebt.sqaleDebtRatio.toFixed(1)}%)
          </div>
          <div className="mt-1 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {report.duplicationAndDebt.duplicatedLinesDensity.toFixed(1)}% clones · {report.duplicationAndDebt.sqaleDebtMinutes} min
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Reachability SCA
          </div>
          <div className="mt-1 text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {report.scaReachability.summary.directReachableCount} diretas
          </div>
          <div className="mt-1 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {report.scaReachability.summary.importedCount} importadas · {report.scaReachability.summary.transitiveUnreachedCount} transitivas
          </div>
        </div>
      </div>

      <div
        role="tablist"
        aria-label="Seções do Raio-X Forense"
        className="flex flex-wrap gap-1.5 border-b border-slate-200 dark:border-slate-800 pb-3"
      >
        {SUB_TABS.map((tab) => {
          const Icon = tab.icon;
          const isSelected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              role="tab"
              id={`forensic-tab-${tab.id}`}
              aria-selected={isSelected}
              aria-controls={`forensic-panel-${tab.id}`}
              type="button"
              onClick={() => onSelectTab(tab.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                isSelected
                  ? 'bg-[#31d6c4]/15 text-[#0e9f8e] dark:text-[#31d6c4] border border-[#31d6c4]/40'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      <div
        role="tabpanel"
        id={`forensic-panel-${activeTab}`}
        aria-labelledby={`forensic-tab-${activeTab}`}
      >
        {activeTab === 'attack_surface' && <AttackSurfacePanel report={report} />}
        {activeTab === 'architecture' && <ArchitecturePanel report={report} />}
        {activeTab === 'duplication_debt' && <DuplicationAndDebtPanel report={report} />}
        {activeTab === 'sca_reachability' && <ScaReachabilityPanel report={report} />}
        {activeTab === 'supply_chain_takeover' && (
          <SupplyChainDestinationsPanel
            report={report}
            onVerifyExternalDestinations={onVerifyExternalDestinations}
            verifyingDestinations={verifyingDestinations}
          />
        )}
        {activeTab === 'hotspots' && (
          <SecurityHotspotsReviewPanel
            projectId={projectId}
            onRefreshWorkspace={onRefreshWorkspace}
            onNotify={onNotify}
          />
        )}
      </div>
    </>
  );
}

export const ForensicDissectionModule: React.FC<ForensicDissectionModuleProps> = ({
  latestRun,
  recentRuns,
  onRefreshWorkspace,
  onNotify,
}) => {
  const runsList = useMemo(() => {
    if (recentRuns.length > 0) return recentRuns;
    return latestRun ? [latestRun] : [];
  }, [recentRuns, latestRun]);

  const [selectedRunId, setSelectedRunId] = useState<string>(runsList[0]?.id || '');
  const [selectedSoftwareId, setSelectedSoftwareId] = useState<string>('');
  const [activeTab, setActiveTab] = useState<ForensicSubTab>('attack_surface');
  const [payload, setPayload] = useState<ForensicApiResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [verifyingDestinations, setVerifyingDestinations] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  useEffect(() => {
    if (!selectedRunId && runsList[0]?.id) {
      setSelectedRunId(runsList[0].id);
    } else if (selectedRunId && runsList.length > 0 && !runsList.some((r) => r.id === selectedRunId)) {
      setSelectedRunId(runsList[0].id);
    }
  }, [runsList, selectedRunId]);

  const fetchDissection = useCallback(
    async (runId: string, softwareId?: string) => {
      if (!runId) {
        setPayload(null);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const query = softwareId ? `?softwareId=${encodeURIComponent(softwareId)}` : '';
        const res = await csrfFetch(`/api/runs/${encodeURIComponent(runId)}/forensic-dissection${query}`);
        if (!res.ok) {
          const body = (await res.json().catch(() => ({}))) as { error?: string };
          throw new Error(body.error || `HTTP ${res.status}`);
        }
        const data = (await res.json()) as ForensicApiResponse;
        setPayload(data);
        setSelectedSoftwareId(data.softwareId);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Falha ao carregar dissecação forense.');
        setPayload(null);
      } finally {
        setLoading(false);
      }
    },
    []
  );

  const handleVerifyExternalDestinations = useCallback(async () => {
    if (!selectedRunId) return;
    setVerifyingDestinations(true);
    setError(null);
    try {
      const res = await csrfFetch(
        `/api/runs/${encodeURIComponent(selectedRunId)}/verify-external-destinations`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ softwareId: selectedSoftwareId || undefined }),
        }
      );
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      const data = (await res.json()) as ForensicApiResponse;
      setPayload(data);
      const freeCount =
        data.report.supplyChainDestinations?.summary.unregisteredFreeForTakeoverCount ?? 0;
      onNotify?.(
        freeCount > 0
          ? `Atenção: ${freeCount} endereço(s) livre(s) para sequestro detectado(s)!`
          : 'Verificação de destinos concluída.',
        freeCount > 0 ? 'error' : 'success'
      );
      await onRefreshWorkspace?.();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha ao sondar destinos externos.';
      setError(msg);
      onNotify?.(msg, 'error');
    } finally {
      setVerifyingDestinations(false);
    }
  }, [selectedRunId, selectedSoftwareId, onNotify, onRefreshWorkspace]);

  useEffect(() => {
    if (selectedRunId) {
      void fetchDissection(selectedRunId);
    }
  }, [selectedRunId, fetchDissection]);

  const handleCopyCustodyHash = () => {
    const hash = payload?.report.custodyDigest.forensicReportSha256;
    if (!hash) return;
    void navigator.clipboard
      .writeText(hash)
      .then(() => {
        setCopiedHash(true);
        setTimeout(() => setCopiedHash(false), 2000);
        onNotify?.('Hash SHA-256 forense copiado.', 'success');
      })
      .catch(() => undefined);
  };

  if (runsList.length === 0) {
    return (
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-8 text-center space-y-2">
        <Microscope className="w-8 h-8 mx-auto text-slate-400" />
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Nenhuma execução disponível para Raio-X Forense
        </h2>
        <p className="text-xs text-slate-600 dark:text-slate-400 max-w-md mx-auto">
          Execute uma avaliação de benchmark ou carregue repositórios reais no workspace para gerar a dissecação forense completa (Superfície de Ataque, Grafo, Clones SQALE, Reachability SCA e Security Hotspots).
        </p>
      </section>
    );
  }

  const report = payload?.report || null;

  return (
    <div className="space-y-6">
      <header className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Microscope className="w-5 h-5 text-[#0e9f8e] dark:text-[#31d6c4]" />
              <span>Raio-X Forense</span>
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Dissecação determinística local-first: superfície de ataque, dependências circulares, clones calibrados, dívida SQALE, reachability de CVEs, endereços livres para takeover e fila de revisão de Security Hotspots.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label
              htmlFor="forensic-select-run"
              className="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400"
            >
              <span>Execução:</span>
              <select
                id="forensic-select-run"
                aria-label="Selecionar execução de benchmark"
                value={selectedRunId}
                onChange={(e) => {
                  setSelectedSoftwareId('');
                  setSelectedRunId(e.target.value);
                }}
                className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#080b10] text-xs font-mono text-slate-900 dark:text-slate-100"
              >
                {runsList.map((run) => (
                  <option key={run.id} value={run.id}>
                    {run.projectName} · {run.id.slice(0, 14)}
                  </option>
                ))}
              </select>
            </label>

            {payload && payload.availableSoftwares.length > 1 && (
              <label
                htmlFor="forensic-select-software"
                className="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400"
              >
                <span>Software:</span>
                <select
                  id="forensic-select-software"
                  aria-label="Selecionar software analisado"
                  value={selectedSoftwareId}
                  onChange={(e) => {
                    const nextSw = e.target.value;
                    setSelectedSoftwareId(nextSw);
                    void fetchDissection(selectedRunId, nextSw);
                  }}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#080b10] text-xs font-mono text-slate-900 dark:text-slate-100"
                >
                  {payload.availableSoftwares.map((sw) => (
                    <option key={sw.softwareId} value={sw.softwareId}>
                      {sw.softwareName}
                    </option>
                  ))}
                </select>
              </label>
            )}

            <button
              type="button"
              onClick={() => {
                void fetchDissection(selectedRunId, selectedSoftwareId || undefined);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-[#31d6c4] transition-colors cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Atualizar</span>
            </button>
          </div>
        </div>

        {report && (
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2 font-mono text-slate-600 dark:text-slate-400">
              <FileCode2 className="w-3.5 h-3.5 text-slate-500" />
              <span>{report.custodyDigest.filesCount} arquivo(s)</span>
              <span>·</span>
              <span>
                {(
                  report.custodyDigest.fileDigests.reduce((acc, f) => acc + f.bytes, 0) / 1024
                ).toFixed(1)}{' '}
                KiB
              </span>
              <span>·</span>
              <span>Custódia SHA-256: {report.custodyDigest.forensicReportSha256.slice(0, 20)}…</span>
            </div>
            <button
              type="button"
              onClick={handleCopyCustodyHash}
              className="inline-flex items-center gap-1 text-xs font-mono text-[#0e9f8e] dark:text-[#31d6c4] hover:underline cursor-pointer"
            >
              {copiedHash ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedHash ? 'Copiado' : 'Copiar SHA-256 completo'}</span>
            </button>
          </div>
        )}
      </header>

      {error && (
        <div className="rounded-xl border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/30 p-4 text-xs text-rose-800 dark:text-rose-200">
          {error}
        </div>
      )}

      {report && (
        <ForensicReportBody
          report={report}
          projectId={payload?.projectId || ''}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          onVerifyExternalDestinations={() => {
            void handleVerifyExternalDestinations();
          }}
          verifyingDestinations={verifyingDestinations}
          onRefreshWorkspace={onRefreshWorkspace}
          onNotify={onNotify}
        />
      )}

      {loading && !report && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-8 text-center text-xs text-slate-600 dark:text-slate-400 flex items-center justify-center gap-2">
          <ShieldCheck className="w-4 h-4 text-[#31d6c4]" />
          <span>Calculando dissecação forense determinística...</span>
        </div>
      )}
    </div>
  );
};
