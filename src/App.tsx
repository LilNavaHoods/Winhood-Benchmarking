/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import {
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Crosshair,
  Database,
  Download,
  FileText,
  FolderGit2,
  Github,
  KeyRound,
  LayoutDashboard,
  Lock,
  Microscope,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Sun,
  Server,
  Upload,
  Wrench,
  XCircle,
} from 'lucide-react';
import type {
  AuditLogEntry,
  BackendConnectivityState,
  BenchmarkProfileConfig,
  BenchmarkRun,
  Project,
  Software,
  ToolAdapterInfo,
} from './types/benchmark';
import type { OptionalTotpStatus, TotpSetupResponse, TotpVerifyResponse } from './shared/authTypes';
import { DashboardModule } from './components/DashboardModule';
import { HeaderQuickSearch } from './components/HeaderQuickSearch';
import { StepByStepJourneyBar, type AppNavSection } from './components/StepByStepJourneyBar';
import { ContextualScreenHelpBanner } from './components/ContextualScreenHelpBanner';
import { AnalysisProgressHeaderBanner } from './components/AnalysisProgressHeaderBanner';
import { WinHoodLogo } from './components/WinHoodLogo';
import { TotpUnlockModal } from './components/TotpUnlockModal';
import { ModuleErrorBoundary } from './components/ModuleErrorBoundary';
import {
  clearClientAuthTokens,
  csrfFetch as fetch,
  setGlobalCsrfToken,
  setGlobalSessionToken,
} from './utils/csrfFetch';
import {
  DEFAULT_SECURITY_SUITE_FILTERS,
  type SecuritySuiteFilterState,
} from './utils/securityFindingsFilter';

// Lazy-loaded modules (Seção 11.7 — Otimização do frontend: Code Splitting & Lazy Loading sob demanda)
const ProjectsAndSoftwaresModule = lazy(() =>
  import('./components/ProjectsAndSoftwaresModule').then((m) => ({
    default: m.ProjectsAndSoftwaresModule,
  }))
);
const BenchmarkWizardModule = lazy(() =>
  import('./components/BenchmarkWizardModule').then((m) => ({
    default: m.BenchmarkWizardModule,
  }))
);
const SecurityAssessmentSuiteModule = lazy(() =>
  import('./components/SecurityAssessmentSuiteModule').then((m) => ({
    default: m.SecurityAssessmentSuiteModule,
  }))
);
const ForensicDissectionModule = lazy(() =>
  import('./components/ForensicDissectionModule').then((m) => ({
    default: m.ForensicDissectionModule,
  }))
);
const OllamaTranslatorModule = lazy(() =>
  import('./components/OllamaTranslatorModule').then((m) => ({
    default: m.OllamaTranslatorModule,
  }))
);
const FindingsAndDevSecOpsModule = lazy(() =>
  import('./components/FindingsAndDevSecOpsModule').then((m) => ({
    default: m.FindingsAndDevSecOpsModule,
  }))
);
const ArchitectureQaPerfOsModule = lazy(() =>
  import('./components/ArchitectureQaPerfOsModule').then((m) => ({
    default: m.ArchitectureQaPerfOsModule,
  }))
);
const VeracityAdaptersReportsModule = lazy(() =>
  import('./components/VeracityAdaptersReportsModule').then((m) => ({
    default: m.VeracityAdaptersReportsModule,
  }))
);
const ToolsAndIntegrationsModule = lazy(() =>
  import('./components/ToolsAndIntegrationsModule').then((m) => ({
    default: m.ToolsAndIntegrationsModule,
  }))
);
const SonarDockerCloudHubModule = lazy(() =>
  import('./components/SonarDockerCloudHubModule').then((m) => ({
    default: m.SonarDockerCloudHubModule,
  }))
);
const UserGuideModule = lazy(() =>
  import('./components/UserGuideModule').then((m) => ({
    default: m.UserGuideModule,
  }))
);
const ProjectUploadModal = lazy(() =>
  import('./components/ProjectUploadModal').then((m) => ({
    default: m.ProjectUploadModal,
  }))
);
const GitHubSearchModal = lazy(() =>
  import('./components/GitHubSearchModal').then((m) => ({
    default: m.GitHubSearchModal,
  }))
);
const HardwareAndDisplayBenchmarkModule = lazy(() =>
  import('./components/HardwareAndDisplayBenchmarkModule').then((m) => ({
    default: m.HardwareAndDisplayBenchmarkModule,
  }))
);
const MarketResearchAndCompetitorsModule = lazy(() =>
  import('./components/MarketResearchAndCompetitorsModule').then((m) => ({
    default: m.MarketResearchAndCompetitorsModule,
  }))
);
const ReferenceIntelligenceModule = lazy(() =>
  import('./components/ReferenceIntelligenceModule').then((m) => ({
    default: m.ReferenceIntelligenceModule,
  }))
);
const GovernancePortfolioModule = lazy(() =>
  import('./components/GovernancePortfolioModule').then((m) => ({
    default: m.GovernancePortfolioModule,
  }))
);

type NavSection = AppNavSection;

export default function App() {
  const [activeNav, setActiveNav] = useState<NavSection>('dashboard');
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(false);
  const [guideChapterId, setGuideChapterId] = useState<string>('quickstart');
  const [darkMode, setDarkMode] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(true);

  const [totpStatus, setTotpStatus] = useState<OptionalTotpStatus>({
    enabled: false,
    unlocked: true,
    remainingRecoveryCodes: 0,
    configuredAt: null,
    serverTimeIso: '',
    totpPeriodSeconds: 30,
  });
  const [backendState, setBackendState] = useState<BackendConnectivityState>('STARTING');
  const [backendErrorDetail, setBackendErrorDetail] = useState<string | null>(null);
  const [isTotpModalOpen, setIsTotpModalOpen] = useState<boolean>(false);
  const [totpSetupPayload, setTotpSetupPayload] = useState<TotpSetupResponse | null>(null);
  const [totpConfirmSuccessCodes, setTotpConfirmSuccessCodes] = useState<string[] | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState<string>('');
  const [totpDisableCode, setTotpDisableCode] = useState<string>('');
  const [totpCopiedRecovery, setTotpCopiedRecovery] = useState<boolean>(false);
  const [totpBusy, setTotpBusy] = useState<boolean>(false);

  const [dashboardData, setDashboardData] = useState<{
    hasEvaluations: boolean;
    kpis: {
      totalProjects: number;
      totalSoftwares: number;
      totalRuns: number;
      runningAnalyses: number;
      completedAnalyses: number;
      failedAnalyses: number;
      vulnerabilitiesCount: number;
      codeQualityIssuesCount: number;
      avgPerformance: number | null;
      avgQuality: number | null;
    };
    latestRun: BenchmarkRun | null;
    recentRuns?: BenchmarkRun[];
    historicalRuns: Array<{
      id: string;
      projectName: string;
      profileName: string;
      completedAt: string;
      status: string;
      scores: Array<{
        softwareId: string;
        softwareName: string;
        overallScore: number;
        securityScore: number;
        qualityScore: number;
      }>;
    }>;
  } | null>(null);

  const [projects, setProjects] = useState<Project[]>([]);
  const [softwares, setSoftwares] = useState<Software[]>([]);
  const [profiles, setProfiles] = useState<BenchmarkProfileConfig[]>([]);
  const [adapters, setAdapters] = useState<ToolAdapterInfo[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [securitySuiteFilters, setSecuritySuiteFilters] = useState<SecuritySuiteFilterState>(
    DEFAULT_SECURITY_SUITE_FILTERS
  );

  const [isUploadModalOpen, setIsUploadModalOpen] = useState<boolean>(false);
  const [isGitHubModalOpen, setIsGitHubModalOpen] = useState<boolean>(false);

  const [notification, setNotification] = useState<{
    message: string;
    type: 'success' | 'error';
  } | null>(null);

  const notify = useCallback((message: string, type: 'success' | 'error' = 'success') => {
    setNotification({ message, type });
  }, []);

  useEffect(() => {
    if (!notification) return;
    const timer = setTimeout(() => setNotification(null), 5000);
    return () => clearTimeout(timer);
  }, [notification]);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [darkMode]);

  const [activeRunningRun, setActiveRunningRun] = useState<BenchmarkRun | null>(null);

  const checkTotpStatus = useCallback(async (isRecovery = false) => {
    if (isRecovery) {
      setBackendState('RECOVERING');
    }
    try {
      const res = await fetch('/api/totp/status', { cache: 'no-store' });
      if (res.status >= 500) {
        setBackendState('API_ERROR');
        setBackendErrorDetail(`Servidor backend respondeu com erro interno (HTTP ${res.status}).`);
        return null;
      }
      if (!res.ok) {
        setBackendState('API_ERROR');
        setBackendErrorDetail(`Resposta inesperada em /api/totp/status: HTTP ${res.status}`);
        return null;
      }
      const data = (await res.json()) as OptionalTotpStatus;
      setTotpStatus(data);
      setBackendErrorDetail(null);
      setBackendState('ONLINE');
      return data;
    } catch (err: unknown) {
      setBackendState('OFFLINE');
      setBackendErrorDetail(
        err instanceof Error && err.message
          ? err.message
          : 'Não foi possível estabelecer conexão HTTP com o servidor backend local.'
      );
      return null;
    }
  }, []);

  // Requisição consolidada única (/api/bootstrap) com acesso local irrestrito por padrão
  const fetchAllBackendState = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/bootstrap');
      if (res.status === 401) {
        setTotpStatus((prev) => ({ ...prev, enabled: true, unlocked: false }));
        setLoading(false);
        return;
      }
      if (!res.ok) {
        setBackendState('API_ERROR');
        setBackendErrorDetail(`Endpoint /api/bootstrap retornou HTTP ${res.status}.`);
        notify(`Erro da API ao carregar dados (HTTP ${res.status}).`, 'error');
        return;
      }
      const data = await res.json();
      setBackendState('ONLINE');
      setBackendErrorDetail(null);
      if (data.totp) {
        setTotpStatus(data.totp);
      }
      if (data.dashboard) {
        setDashboardData(data.dashboard);
        if (data.dashboard.latestRun?.status === 'RUNNING') {
          setActiveRunningRun(data.dashboard.latestRun);
        } else {
          setActiveRunningRun((prev) =>
            prev && data.dashboard.latestRun?.status !== 'RUNNING' ? null : prev
          );
        }
      }
      setProjects(data.projects || []);
      setSoftwares(data.softwares || []);
      setProfiles(data.profiles || []);
      setAdapters(data.adapters || []);
      setAuditLogs(data.auditLogs || []);
    } catch (err: unknown) {
      setBackendState('OFFLINE');
      setBackendErrorDetail(
        err instanceof Error && err.message
          ? err.message
          : 'Conexão recusada ou interrompida com o servidor backend.'
      );
      notify('Falha de conexão com o servidor backend (OFFLINE).', 'error');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    let active = true;
    void checkTotpStatus().then((status) => {
      if (!active) return;
      if (status && (!status.enabled || status.unlocked)) {
        void fetchAllBackendState();
      } else {
        setLoading(false);
      }
    });
    return () => {
      active = false;
    };
  }, [checkTotpStatus, fetchAllBackendState]);

  useEffect(() => {
    const onTotpRequired = () => {
      setTotpStatus((prev) => ({ ...prev, enabled: true, unlocked: false }));
    };
    window.addEventListener('winhood:totp-required', onTotpRequired);
    return () => window.removeEventListener('winhood:totp-required', onTotpRequired);
  }, []);

  const handleRunUpdated = useCallback((updatedRun: BenchmarkRun) => {
    setDashboardData((prev) => {
      if (!prev) return prev;
      const allFindings = updatedRun.findings || [];
      const activeFindings = allFindings.filter(
        (f) => f.validationStatus !== 'ACCEPTED' && f.validationStatus !== 'FALSE_POSITIVE_REVIEWED'
      );
      const vulnerabilitiesCount = activeFindings.filter((f) =>
        ['SAST', 'SCA', 'SECRETS', 'DAST', 'DATABASE'].includes(f.category)
      ).length;
      const codeQualityIssuesCount = activeFindings.filter((f) =>
        ['CODE_QUALITY', 'ARCHITECTURE'].includes(f.category)
      ).length;
      const avgQuality =
        updatedRun.scoreCards.length > 0
          ? Math.round(
              (updatedRun.scoreCards.reduce((acc, s) => acc + s.groupedScores.qualityScore, 0) /
                updatedRun.scoreCards.length) *
                100
            ) / 100
          : prev.kpis.avgQuality;
      return {
        ...prev,
        kpis: {
          ...prev.kpis,
          vulnerabilitiesCount,
          codeQualityIssuesCount,
          avgQuality,
        },
        latestRun: updatedRun,
        historicalRuns: prev.historicalRuns.map((hr) =>
          hr.id === updatedRun.id
            ? {
                ...hr,
                scores: updatedRun.scoreCards.map((sc) => ({
                  softwareId: sc.softwareId,
                  softwareName: sc.softwareName,
                  overallScore: sc.groupedScores.overallScore,
                  securityScore: sc.groupedScores.securityScore,
                  qualityScore: sc.groupedScores.qualityScore,
                })),
              }
            : hr
        ),
      };
    });
  }, []);

  // Polling leve para verificar se há alguma corrida com status RUNNING ativa
  useEffect(() => {
    if (totpStatus.enabled && !totpStatus.unlocked) return;
    const checkActiveProgress = async () => {
      try {
        const res = await fetch('/api/benchmark-runs/active-progress');
        if (res.ok) {
          const data = await res.json();
          if (data.hasActiveRunning && data.run) {
            setActiveRunningRun(data.run);
          } else if (activeRunningRun && !data.hasActiveRunning) {
            setActiveRunningRun(null);
            fetchAllBackendState();
          }
        }
      } catch {
        // Ignora erros momentâneos
      }
    };

    void checkActiveProgress();
    const interval = setInterval(() => {
      void checkActiveProgress();
    }, activeRunningRun ? 1200 : 3500);
    return () => clearInterval(interval);
  }, [totpStatus.enabled, totpStatus.unlocked, activeRunningRun, fetchAllBackendState]);

  const handleEmergencyCancelRun = async (runId: string) => {
    try {
      const res = await fetch(`/api/benchmark-runs/${runId}/emergency-stop`, {
        method: 'POST',
      });
      const data = await res.json();
      if (res.ok) {
        notify('Execução de benchmark interrompida e snapshot restaurado.', 'success');
        setActiveRunningRun(null);
        await fetchAllBackendState();
      } else {
        notify(data.error || 'Falha ao interromper execução.', 'error');
      }
    } catch {
      notify('Erro de comunicação ao interromper análise.', 'error');
    }
  };

  const handleOpenTotpModal = async () => {
    setTotpVerifyCode('');
    setTotpDisableCode('');
    setTotpConfirmSuccessCodes(null);
    setTotpCopiedRecovery(false);
    if (totpStatus.enabled) {
      setTotpSetupPayload(null);
      setIsTotpModalOpen(true);
      return;
    }
    setTotpBusy(true);
    try {
      const res = await fetch('/api/totp/setup', { method: 'POST', body: '{}' });
      const data = (await res.json()) as TotpSetupResponse & { error?: string; message?: string };
      if (!res.ok) {
        notify(data.message || data.error || 'Falha ao iniciar configuração TOTP 2FA.', 'error');
        return;
      }
      setTotpSetupPayload(data);
      setIsTotpModalOpen(true);
    } catch {
      notify('Erro ao iniciar configuração TOTP 2FA opcional.', 'error');
    } finally {
      setTotpBusy(false);
    }
  };

  const confirmTotpSetupCode = async (codeOverride?: string) => {
    const cleanCode = (codeOverride ?? totpVerifyCode).replace(/\D/g, '').slice(0, 6);
    if (cleanCode.length !== 6) {
      notify('Informe os 6 dígitos do aplicativo autenticador.', 'error');
      return;
    }
    setTotpBusy(true);
    try {
      const res = await fetch('/api/totp/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: cleanCode }),
      });
      const data = (await res.json()) as TotpVerifyResponse & { error?: string; message?: string };
      if (!res.ok || !data.ok) {
        notify(data.message || data.error || 'Código TOTP inválido.', 'error');
        return;
      }
      if (data.csrfToken) setGlobalCsrfToken(data.csrfToken, false);
      if (data.unlockToken) setGlobalSessionToken(data.unlockToken, false);
      await checkTotpStatus();
      if (totpSetupPayload?.recoveryCodes?.length) {
        setTotpConfirmSuccessCodes(totpSetupPayload.recoveryCodes);
      } else {
        setIsTotpModalOpen(false);
      }
      notify('Proteção opcional 2FA (TOTP RFC-6238) ativada com sucesso!', 'success');
    } catch {
      notify('Erro ao confirmar ativação do TOTP 2FA.', 'error');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleConfirmTotpSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    await confirmTotpSetupCode();
  };

  const handleLockTotpSession = async () => {
    setTotpBusy(true);
    try {
      const res = await fetch('/api/totp/lock', { method: 'POST', body: '{}' });
      if (res.ok) {
        clearClientAuthTokens();
        setIsTotpModalOpen(false);
        setTotpStatus((prev) => ({ ...prev, enabled: true, unlocked: false }));
        notify('Workspace local bloqueado. Informe seu código TOTP para desbloquear.', 'success');
      }
    } catch {
      notify('Erro ao bloquear sessão TOTP.', 'error');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDisableTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = totpDisableCode.trim();
    if (!trimmed) {
      notify('Informe o código TOTP de 6 dígitos ou código de recuperação para desativar.', 'error');
      return;
    }
    setTotpBusy(true);
    try {
      const res = await fetch('/api/totp/disable', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: trimmed }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        notify(data.message || data.error || 'Código TOTP ou código de recuperação inválido.', 'error');
        return;
      }
      clearClientAuthTokens();
      setIsTotpModalOpen(false);
      setTotpDisableCode('');
      await checkTotpStatus();
      notify('Proteção 2FA (TOTP) desativada. Acesso local livre restaurado.', 'success');
    } catch {
      notify('Erro ao desativar proteção TOTP 2FA.', 'error');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleSeedRealWorkspace = async () => {
    try {
      const res = await fetch('/api/system/seed-real-workspace', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: 'ui_one_click' }),
      });
      const text = await res.text();
      let data: { message?: string; error?: string } = {};
      try {
        data = text ? (JSON.parse(text) as { message?: string; error?: string }) : {};
      } catch {
        data = {};
      }
      if (!res.ok) {
        notify(
          data.message || data.error || `Falha ao inicializar exemplo A/B (HTTP ${res.status}).`,
          'error'
        );
        return;
      }
      notify(
        data.message ||
          'Repositórios reais (VaultCore Internal v2.5.0 vs KeeSafe Open v2.56.0) ingeridos, cifrados em AES-256-GCM e analisados!',
        'success'
      );
      await fetchAllBackendState();
      setActiveNav('dashboard');
    } catch (err: unknown) {
      notify(
        err instanceof Error && err.message
          ? `Erro ao inicializar workspace real: ${err.message}`
          : 'Erro ao inicializar workspace real.',
        'error'
      );
    }
  };

  const handleResetEmptyWorkspace = async () => {
    try {
      const res = await fetch('/api/system/reset-empty', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: 'ui_reset' }),
      });
      const text = await res.text();
      let data: { message?: string; error?: string } = {};
      try {
        data = text ? (JSON.parse(text) as { message?: string; error?: string }) : {};
      } catch {
        data = {};
      }
      if (!res.ok) {
        notify(data.message || data.error || 'Acesso negado.', 'error');
        return;
      }
      setSecuritySuiteFilters(DEFAULT_SECURITY_SUITE_FILTERS);
      notify('Estado inicial vazio ativado (0 avaliações no backend).', 'success');
      await fetchAllBackendState();
    } catch {
      notify('Erro ao limpar workspace.', 'error');
    }
  };

  const handleOpenGuideChapter = useCallback((chapterId = 'quickstart') => {
    setGuideChapterId(chapterId);
    setActiveNav('user_guide');
  }, []);

  const navGroups: Array<{
    groupLabel: string;
    items: Array<{
      id: NavSection;
      stepBadge?: string;
      label: string;
      icon: React.ComponentType<{ className?: string }>;
    }>;
  }> = [
    {
      groupLabel: 'VISÃO GERAL & ACERVO',
      items: [
        { id: 'dashboard', label: 'Dashboard Central', icon: LayoutDashboard },
        { id: 'projects', stepBadge: '1', label: 'Projetos & Softwares', icon: FolderGit2 },
        { id: 'wizard', stepBadge: '2', label: 'Nova Avaliação (Wizard)', icon: Sliders },
      ],
    },
    {
      groupLabel: 'AVALIAÇÃO & BENCHMARK',
      items: [
        { id: 'arch_qa_perf', stepBadge: '4C', label: 'Arquitetura, QA & Perf', icon: Cpu },
        {
          id: 'hardware_benchmark',
          stepBadge: '4D',
          label: 'Hardware, GPU & Monitores',
          icon: Monitor,
        },
        { id: 'market_discovery', label: 'Pesquisa de Mercado & Concorrentes', icon: Sparkles },
      ],
    },
    {
      groupLabel: 'ENGENHARIA & SEGURANÇA',
      items: [
        { id: 'findings', stepBadge: '4B', label: 'Qualidade & DevSecOps', icon: ShieldAlert },
        {
          id: 'security_suite',
          stepBadge: '4A',
          label: 'Suíte de Segurança & Resiliência',
          icon: Crosshair,
        },
        {
          id: 'forensic_xray',
          stepBadge: '4E',
          label: 'Raio-X Forense',
          icon: Microscope,
        },
        {
          id: 'ollama_assistant',
          stepBadge: '4F',
          label: 'Assistente Ollama',
          icon: Sparkles,
        },
        {
          id: 'sonar_hub',
          stepBadge: '3A',
          label: 'Sonar Hub: Docker & Cloud',
          icon: Server,
        },
      ],
    },
    {
      groupLabel: 'INTELIGÊNCIA & GOVERNANÇA',
      items: [
        { id: 'reference_intelligence', stepBadge: '5B', label: 'Inteligência & Golden', icon: Database },
        { id: 'governance', stepBadge: '5C', label: 'Governança, Gates & Portfólio', icon: Scale },
        { id: 'veracity', stepBadge: '5', label: 'Veracidade & Adaptadores', icon: ShieldCheck },
        { id: 'reports', stepBadge: '6', label: 'Relatórios & Auditoria', icon: FileText },
        {
          id: 'tools_integrations',
          stepBadge: '3B',
          label: 'Ferramentas e Integrações',
          icon: Wrench,
        },
        { id: 'user_guide', label: 'Guia de Utilização', icon: BookOpen },
      ],
    },
  ];

  const allNavItems = navGroups.flatMap((g) => g.items);
  const activeNavLabel =
    allNavItems.find((item) => item.id === activeNav)?.label || 'Dashboard Central';

  return (
    <div className="min-h-screen lg:h-screen lg:overflow-hidden flex flex-col lg:flex-row bg-slate-50 text-slate-900 dark:bg-[#080b10] dark:text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:px-3 focus:py-2 focus:rounded-lg focus:bg-[#31d6c4] focus:text-slate-950 focus:font-bold focus:text-xs"
      >
        Pular para o conteúdo principal
      </a>
      {/* Sidebar Navigation (WinHood Architecture - Collapsible w-64 / w-16) */}
      <aside
        className={`w-full ${
          sidebarCollapsed ? 'lg:w-16' : 'lg:w-64'
        } shrink-0 lg:h-screen lg:sticky lg:top-0 lg:overflow-hidden border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800/80 bg-white dark:bg-[#0c1017] flex flex-col justify-between transition-all duration-200`}
      >
        <div className="flex flex-col flex-1 min-h-0 overflow-hidden">
          {/* Brand Header */}
          <div
            className={`px-3.5 py-4 border-b border-slate-200 dark:border-slate-800/80 flex items-center ${
              sidebarCollapsed ? 'justify-center' : 'justify-between'
            }`}
          >
            <button
              type="button"
              onClick={() => setActiveNav('dashboard')}
              className="text-left flex items-center gap-2.5 cursor-pointer"
              title="WinHood Analyzer — Ir para o Dashboard Central"
            >
              <WinHoodLogo size={34} className="brand-mark shrink-0" />
              {!sidebarCollapsed && (
                <div className="flex flex-col leading-tight">
                  <span className="text-sm font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    WinHood Analyzer
                  </span>
                  <span className="text-[10px] font-mono text-[#31d6c4] tracking-wider">
                    SHA-256 VERACITY ENGINE
                  </span>
                </div>
              )}
            </button>

            {!sidebarCollapsed && (
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setDarkMode((d) => !d)}
                  aria-label={darkMode ? 'Ativar Tema Claro' : 'Ativar Tema Escuro'}
                  className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:border-[#31d6c4] transition-colors cursor-pointer"
                >
                  {darkMode ? (
                    <Sun className="w-4 h-4 text-[#31d6c4]" />
                  ) : (
                    <Moon className="w-4 h-4" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setSidebarCollapsed(true)}
                  aria-label="Recolher menu lateral"
                  title="Recolher menu lateral"
                  className="hidden lg:inline-flex p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-500 hover:text-[#31d6c4] hover:border-[#31d6c4] transition-colors cursor-pointer"
                >
                  <PanelLeftClose className="w-4 h-4" />
                </button>
              </div>
            )}
          </div>

          {sidebarCollapsed && (
            <div className="hidden lg:flex justify-center py-2 border-b border-slate-200 dark:border-slate-800/80">
              <button
                type="button"
                onClick={() => setSidebarCollapsed(false)}
                aria-label="Expandir menu lateral"
                title="Expandir menu lateral"
                className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-400 hover:text-[#31d6c4] hover:border-[#31d6c4] transition-colors cursor-pointer"
              >
                <PanelLeftOpen className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* Primary Navigation Links Grouped by Workflow Stage */}
          <nav aria-label="Navegação Principal" className="flex-1 min-h-0 overflow-y-auto df-hover-scroll p-2.5 space-y-4">
            {navGroups.map((group) => (
              <div key={group.groupLabel} className="space-y-1">
                {!sidebarCollapsed && (
                  <div className="px-2.5 text-[11px] font-mono font-bold uppercase tracking-wider text-slate-400 dark:text-slate-400">
                    {group.groupLabel}
                  </div>
                )}
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeNav === item.id;
                  const isGuide = item.id === 'user_guide';
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setActiveNav(item.id)}
                      aria-current={isActive ? 'page' : undefined}
                      title={
                        item.stepBadge ? `[P${item.stepBadge}] ${item.label}` : item.label
                      }
                      className={`w-full flex items-center ${
                        sidebarCollapsed ? 'justify-center px-2 py-2.5' : 'justify-between gap-2 px-3 py-2'
                      } rounded-lg text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                        isActive
                          ? 'bg-[#31d6c4]/15 text-[#0e9f8e] dark:text-[#31d6c4] border border-[#31d6c4]/40'
                          : isGuide
                            ? 'text-[#0e9f8e] dark:text-[#31d6c4] bg-[#31d6c4]/5 hover:bg-[#31d6c4]/15 border border-[#31d6c4]/20'
                            : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/50 hover:text-slate-900 dark:hover:text-slate-100 border border-transparent'
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Icon className="w-4 h-4 shrink-0" />
                        {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                      </div>
                      {!sidebarCollapsed && item.stepBadge && (
                        <span
                          className={`text-[11px] font-mono px-1.5 py-0.5 rounded shrink-0 ${
                            isActive
                              ? 'bg-[#31d6c4] text-slate-950 font-bold'
                              : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400'
                          }`}
                        >
                          P{item.stepBadge}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>
        </div>

        {/* Local-First Unrestricted Workspace & Optional TOTP 2FA Control in Sidebar Footer */}
        {!sidebarCollapsed && (
          <div className="p-4 border-t border-slate-200 dark:border-slate-800/80 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-slate-700 dark:text-slate-300 font-semibold min-w-0">
                <ShieldCheck className="w-4 h-4 text-[#31d6c4] shrink-0" />
                <span className="truncate">Acesso Local Livre</span>
              </div>
              {totpStatus.enabled && (
                <button
                  type="button"
                  onClick={() => void handleLockTotpSession()}
                  aria-label="Bloquear Workspace"
                  title="Bloquear Workspace agora"
                  className="p-1 rounded border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-amber-500 hover:border-amber-400 cursor-pointer shrink-0"
                >
                  <Lock className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            <div className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
              Sem login, cadastro, senha ou OAuth. Proteção 2FA opcional configurável abaixo.
            </div>

            <button
              type="button"
              onClick={() => void handleOpenTotpModal()}
              disabled={totpBusy}
              className={`w-full inline-flex items-center justify-center gap-1.5 text-[11px] font-semibold px-2.5 py-2 rounded-lg border transition-colors cursor-pointer ${
                totpStatus.enabled
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-[#31d6c4] hover:bg-emerald-500/20'
                  : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-[#31d6c4]'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5 text-[#31d6c4] shrink-0" />
              <span>
                {totpStatus.enabled
                  ? 'Proteção 2FA (TOTP Opcional) · Ativa'
                  : 'Proteção 2FA (TOTP Opcional)'}
              </span>
            </button>
          </div>
        )}
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0 lg:h-screen lg:overflow-hidden">
        {/* Top Bar Contract (SaaS Dashboard Breadcrumb + Quick Search + Actions) */}
        <header className="shrink-0 flex items-center justify-between gap-3 px-6 py-3 border-b border-slate-200 dark:border-slate-800/80 bg-white dark:bg-[#0c1017]">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
            <span className="hidden sm:inline">WinHood Platform</span>
            <span className="hidden sm:inline">/</span>
            <span className="text-slate-900 dark:text-slate-100 font-semibold">
              {activeNavLabel}
            </span>
          </div>

          {/* Quick Search for Projects, Softwares, and Runs */}
          <HeaderQuickSearch
            projects={projects}
            softwares={softwares}
            historicalRuns={dashboardData?.historicalRuns}
            onSelectProject={(_id) => setActiveNav('projects')}
            onSelectSoftware={(_id) => setActiveNav('projects')}
            onSelectRun={(_id) => setActiveNav('security_suite')}
            onOpenUpload={() => setIsUploadModalOpen(true)}
            onOpenGitHub={() => setIsGitHubModalOpen(true)}
            onOpenWizard={() => setActiveNav('wizard')}
          />

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => handleOpenGuideChapter('quickstart')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#31d6c4]/10 text-[#0e9f8e] dark:text-[#31d6c4] border border-[#31d6c4]/30 hover:bg-[#31d6c4]/20 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              title="Abrir Guia Completo de Utilização"
            >
              <BookOpen className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Guia de Utilização</span>
            </button>

            <button
              type="button"
              onClick={() => setIsUploadModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 hover:border-[#31d6c4] hover:text-[#31d6c4] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              title="Fazer upload de projeto ou pasta de código"
            >
              <Upload className="w-3.5 h-3.5 text-[#31d6c4]" />
              <span className="hidden md:inline">Upload</span>
            </button>

            <button
              type="button"
              onClick={() => setIsGitHubModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 hover:border-indigo-400 hover:text-indigo-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              title="Pesquisar e importar projetos do GitHub"
            >
              <Github className="w-3.5 h-3.5 text-indigo-400" />
              <span className="hidden md:inline">GitHub</span>
            </button>

            {/* Static Production Environment Indicator (Especificação 4 — 100% PRODUÇÃO) */}
            <div className="hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-[11px] font-mono font-bold text-emerald-600 dark:text-[#31d6c4] shrink-0">
              <span className="w-1.5 h-1.5 rounded-full bg-[#31d6c4]" />
              <span>PRODUÇÃO (Zero Fakes)</span>
            </div>

            <button
              type="button"
              onClick={() => setActiveNav('wizard')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#31d6c4] text-slate-950 hover:bg-[#28bfb0] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span className="hidden lg:inline">Nova Avaliação</span>
            </button>
          </div>
        </header>

        {/* Componente Visual de Progresso de Análise (Barra Global com ETA e Status em Andamento) */}
        <AnalysisProgressHeaderBanner
          activeRun={activeRunningRun}
          onCancelRun={handleEmergencyCancelRun}
          onRefresh={fetchAllBackendState}
        />

        {/* Visual Numbered Step-by-Step Journey Bar */}
        <StepByStepJourneyBar
          activeNav={activeNav}
          softwaresCount={softwares.length}
          hasEvaluations={Boolean(dashboardData?.hasEvaluations)}
          findingsCount={dashboardData?.latestRun?.findings.length || 0}
          evidenceCount={dashboardData?.latestRun?.evidenceChain.length || 0}
          onNavigate={(tab) => setActiveNav(tab)}
          onSeedRealWorkspace={handleSeedRealWorkspace}
          onOpenGuide={handleOpenGuideChapter}
        />

        {/* Notification Banner */}
        {notification && (
          <div
            role="status"
            className={`px-6 py-2.5 text-xs font-semibold flex items-center justify-between border-b ${
              notification.type === 'error'
                ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300 border-rose-500/30'
                : 'bg-[#31d6c4]/15 text-emerald-800 dark:text-[#31d6c4] border-[#31d6c4]/30'
            }`}
          >
            <div className="flex items-center gap-2">
              {notification.type === 'error' ? (
                <XCircle className="w-4 h-4 shrink-0" />
              ) : (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              )}
              <span>{notification.message}</span>
            </div>
            <button
              type="button"
              onClick={() => setNotification(null)}
              className="text-xs underline ml-4 cursor-pointer"
            >
              Fechar
            </button>
          </div>
        )}

        {/* Banner explícito de Conectividade do Backend (Seção 4.2 — Diferencia OFFLINE/API_ERROR de AUTH_REQUIRED) */}
        {(backendState === 'OFFLINE' ||
          backendState === 'API_ERROR' ||
          backendState === 'RECOVERING') && (
          <div
            role="alert"
            className="px-6 py-3 bg-amber-500/15 border-b border-amber-500/40 text-amber-800 dark:text-amber-300 text-xs flex flex-wrap items-center justify-between gap-3"
          >
            <div className="flex items-center gap-2.5">
              <ShieldAlert className="w-4 h-4 shrink-0 text-amber-500" />
              <div>
                <span className="font-bold font-mono mr-2">[{backendState}]</span>
                <span>
                  {backendState === 'OFFLINE'
                    ? 'Servidor backend indisponível no momento (distinto de falha de login/autenticação).'
                    : backendState === 'RECOVERING'
                      ? 'Reconectando ao servidor backend local...'
                      : 'O servidor backend respondeu com erro de API.'}{' '}
                  {backendErrorDetail ? `(${backendErrorDetail})` : ''}
                </span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                void checkTotpStatus(true).then((st) => {
                  if (st && (!st.enabled || st.unlocked)) {
                    void fetchAllBackendState();
                  }
                });
              }}
              className="px-3 py-1 rounded bg-amber-500 text-slate-950 font-bold hover:bg-amber-400 transition-colors cursor-pointer shrink-0"
            >
              Tentar Reconectar Backend
            </button>
          </div>
        )}

        {/* Active Module Viewport (Lazy-Loaded via Suspense + ModuleErrorBoundary) */}
        <main id="main-content" tabIndex={-1} className="flex-1 min-h-0 overflow-y-auto df-hover-scroll w-full focus:outline-none">
          <div className="max-w-[1440px] w-full mx-auto px-6 py-6 lg:px-8 lg:py-7 space-y-6">
          {/* Contextual Help Banner for the Active Screen */}
          <ContextualScreenHelpBanner
            activeNav={activeNav}
            onOpenGuideChapter={handleOpenGuideChapter}
          />

          <ModuleErrorBoundary resetKey={activeNav} moduleName={activeNavLabel}>
            {totpStatus.enabled && !totpStatus.unlocked ? (
              <div className="h-64 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f141c] p-6 text-xs text-slate-500 font-mono flex items-center justify-center">
                Workspace bloqueado pela proteção opcional 2FA (TOTP). Informe seu código para desbloquear...
              </div>
            ) : (
            <Suspense
              fallback={
                <div className="h-64 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f141c] animate-pulse p-6 text-xs text-slate-500 font-mono">
                  Carregando módulo sob demanda...
                </div>
              }
            >
            {activeNav === 'dashboard' && (
              <DashboardModule
                data={dashboardData}
                loading={loading}
                onNavigate={(tab) => setActiveNav(tab as NavSection)}
                onSeedRealWorkspace={handleSeedRealWorkspace}
                onResetEmptyWorkspace={handleResetEmptyWorkspace}
              />
            )}

            {activeNav === 'projects' && (
              <ProjectsAndSoftwaresModule
                projects={projects}
                softwares={softwares}
                onRefresh={fetchAllBackendState}
                onNotify={notify}
                onOpenUpload={() => setIsUploadModalOpen(true)}
                onOpenGitHub={() => setIsGitHubModalOpen(true)}
              />
            )}

            {activeNav === 'wizard' && (
              <BenchmarkWizardModule
                projects={projects}
                softwares={softwares}
                profiles={profiles}
                onRequestUpload={() => setIsUploadModalOpen(true)}
                onRunCompleted={async () => {
                  await fetchAllBackendState();
                  setActiveNav('dashboard');
                }}
                onNotify={notify}
              />
            )}

            {activeNav === 'market_discovery' && (
              <MarketResearchAndCompetitorsModule
                projects={projects}
                softwares={softwares}
                selectedProjectId={projects[0]?.id || ''}
                onRefreshWorkspace={fetchAllBackendState}
                onNavigate={(tab) => setActiveNav(tab as NavSection)}
                onNotify={notify}
              />
            )}

            {activeNav === 'sonar_hub' && (
              <SonarDockerCloudHubModule onNotify={notify} />
            )}

            {activeNav === 'tools_integrations' && (
              <ToolsAndIntegrationsModule
                softwares={softwares}
                onNotify={notify}
              />
            )}

            {activeNav === 'security_suite' && (
              <SecurityAssessmentSuiteModule
                latestRun={dashboardData?.latestRun || null}
                softwares={softwares}
                projects={projects}
                securitySuiteFilters={securitySuiteFilters}
                onSecuritySuiteFiltersChange={setSecuritySuiteFilters}
                onRunUpdated={handleRunUpdated}
                onRefresh={fetchAllBackendState}
                onNotify={notify}
              />
            )}

            {activeNav === 'forensic_xray' && (
              <ForensicDissectionModule
                latestRun={dashboardData?.latestRun || null}
                recentRuns={dashboardData?.recentRuns || []}
                onRefreshWorkspace={fetchAllBackendState}
                onNotify={notify}
              />
            )}

            {activeNav === 'ollama_assistant' && (
              <OllamaTranslatorModule
                latestRun={dashboardData?.latestRun || null}
                recentRuns={dashboardData?.recentRuns || []}
                onNotify={notify}
              />
            )}

            {activeNav === 'findings' && (
              <FindingsAndDevSecOpsModule
                latestRun={dashboardData?.latestRun || null}
                onRunUpdated={handleRunUpdated}
                onNotify={notify}
              />
            )}

            {activeNav === 'arch_qa_perf' && (
              <ArchitectureQaPerfOsModule latestRun={dashboardData?.latestRun || null} />
            )}

            {activeNav === 'hardware_benchmark' && (
              <HardwareAndDisplayBenchmarkModule
                runs={
                  dashboardData?.recentRuns?.length
                    ? dashboardData.recentRuns
                    : dashboardData?.latestRun
                      ? [dashboardData.latestRun]
                      : []
                }
                selectedRunId={dashboardData?.latestRun?.id}
                onRefreshData={() => {
                  void fetchAllBackendState();
                }}
              />
            )}

            {activeNav === 'veracity' && (
              <VeracityAdaptersReportsModule
                key="veracity-tab"
                latestRun={dashboardData?.latestRun || null}
                adapters={adapters}
                auditLogs={auditLogs}
                initialTab="veracity"
              />
            )}

            {activeNav === 'reference_intelligence' && (
              <ReferenceIntelligenceModule
                latestRun={dashboardData?.latestRun || null}
                softwares={softwares}
                onNotify={notify}
              />
            )}

            {activeNav === 'governance' && (
              <GovernancePortfolioModule
                latestRun={dashboardData?.latestRun || null}
                softwares={softwares}
                onNotify={notify}
              />
            )}

            {activeNav === 'reports' && (
              <VeracityAdaptersReportsModule
                key="reports-tab"
                latestRun={dashboardData?.latestRun || null}
                adapters={adapters}
                auditLogs={auditLogs}
                initialTab="reports"
              />
            )}

            {activeNav === 'user_guide' && (
              <UserGuideModule
                initialChapterId={guideChapterId}
                hasEvaluations={Boolean(dashboardData?.hasEvaluations)}
                softwaresCount={softwares.length}
                onNavigate={(tab) => setActiveNav(tab)}
                onSeedRealWorkspace={handleSeedRealWorkspace}
                onOpenUploadModal={() => setIsUploadModalOpen(true)}
                onOpenGitHubModal={() => setIsGitHubModalOpen(true)}
                onNotify={notify}
              />
            )}
            </Suspense>
            )}
          </ModuleErrorBoundary>
          </div>
        </main>
      </div>

      {/* Lazy-Loaded Modals */}
      {isUploadModalOpen && (
        <ModuleErrorBoundary moduleName="Modal de Upload">
          <Suspense fallback={null}>
            <ProjectUploadModal
              isOpen={isUploadModalOpen}
              onClose={() => setIsUploadModalOpen(false)}
              onSuccess={fetchAllBackendState}
              onNotify={notify}
            />
          </Suspense>
        </ModuleErrorBoundary>
      )}

      {isGitHubModalOpen && (
        <ModuleErrorBoundary moduleName="Modal GitHub">
          <Suspense fallback={null}>
            <GitHubSearchModal
              isOpen={isGitHubModalOpen}
              projects={projects}
              onClose={() => setIsGitHubModalOpen(false)}
              onSuccess={fetchAllBackendState}
              onNotify={notify}
            />
          </Suspense>
        </ModuleErrorBoundary>
      )}

      {/* Optional TOTP 2FA Management Modal (Setup / Recovery Codes / Lock / Disable) */}
      {isTotpModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="optional-totp-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0c1017] p-5 space-y-4 text-xs shadow-2xl">
            <div className="flex items-center justify-between">
              <h3
                id="optional-totp-modal-title"
                className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2"
              >
                <KeyRound className="w-4 h-4 text-[#31d6c4]" />
                <span>Proteção 2FA (TOTP Opcional — RFC-6238)</span>
              </h3>
              <button
                type="button"
                onClick={() => {
                  setIsTotpModalOpen(false);
                  setTotpSetupPayload(null);
                  setTotpConfirmSuccessCodes(null);
                }}
                className="text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                Fechar
              </button>
            </div>

            {totpConfirmSuccessCodes && totpConfirmSuccessCodes.length > 0 ? (
              <div className="space-y-3">
                <div className="p-3 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 font-semibold">
                  Proteção 2FA (TOTP) ativada! Guarde seus 8 códigos de recuperação de uso único:
                </div>
                <div className="grid grid-cols-2 gap-2 font-mono text-xs">
                  {totpConfirmSuccessCodes.map((code) => (
                    <div
                      key={code}
                      className="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#080b10] text-center select-all font-bold"
                    >
                      {code}
                    </div>
                  ))}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard
                        .writeText(totpConfirmSuccessCodes.join('\n'))
                        .then(() => {
                          setTotpCopiedRecovery(true);
                          setTimeout(() => setTotpCopiedRecovery(false), 2500);
                        })
                        .catch(() => undefined);
                    }}
                    className="flex-1 py-2 rounded-lg border border-slate-300 dark:border-slate-700 font-semibold inline-flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    {totpCopiedRecovery ? (
                      <Check className="w-3.5 h-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>{totpCopiedRecovery ? 'Copiado!' : 'Copiar Códigos'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const content = [
                        '# WinHood Benchmarking — Códigos de Recuperação TOTP 2FA',
                        `# Gerado em: ${new Date().toISOString()}`,
                        '',
                        ...totpConfirmSuccessCodes,
                      ].join('\n');
                      const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = 'winhood-recovery-codes.txt';
                      document.body.appendChild(a);
                      a.click();
                      document.body.removeChild(a);
                      URL.revokeObjectURL(url);
                    }}
                    className="flex-1 py-2 rounded-lg border border-slate-300 dark:border-slate-700 font-semibold inline-flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Baixar .TXT</span>
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setIsTotpModalOpen(false);
                    setTotpSetupPayload(null);
                    setTotpConfirmSuccessCodes(null);
                  }}
                  className="w-full py-2 rounded-lg font-bold bg-[#31d6c4] text-slate-950 hover:bg-[#28bfb0] cursor-pointer"
                >
                  Concluir e Fechar
                </button>
              </div>
            ) : totpStatus.enabled ? (
              <div className="space-y-4">
                <div className="p-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
                  <div className="font-bold">Proteção opcional 2FA (TOTP) ativa</div>
                  <div className="text-[11px] mt-0.5">
                    Códigos de recuperação restantes: <strong>{totpStatus.remainingRecoveryCodes}</strong>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => void handleLockTotpSession()}
                  disabled={totpBusy}
                  className="w-full py-2 rounded-lg font-semibold border border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 inline-flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
                >
                  <Lock className="w-3.5 h-3.5" />
                  <span>Bloquear Workspace Agora</span>
                </button>

                <form onSubmit={handleDisableTotp} className="space-y-2.5 pt-2 border-t border-slate-200 dark:border-slate-800">
                  <label htmlFor="app-totp-disable-input" className="block font-semibold text-slate-700 dark:text-slate-200">
                    Desativar 2FA (informe código TOTP de 6 dígitos ou código de recuperação):
                  </label>
                  <input
                    id="app-totp-disable-input"
                    type="text"
                    autoComplete="one-time-code"
                    value={totpDisableCode}
                    onChange={(e) => setTotpDisableCode(e.target.value.toUpperCase().slice(0, 12))}
                    placeholder="000000 ou XXXX-XXXX"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080b10] px-3 py-2 font-mono text-center text-sm tracking-[0.2em]"
                  />
                  <button
                    type="submit"
                    disabled={totpBusy || !totpDisableCode.trim()}
                    className="w-full py-2 rounded-lg font-bold bg-rose-600 text-white hover:bg-rose-500 cursor-pointer disabled:opacity-50"
                  >
                    Desativar 2FA e Restaurar Acesso Livre
                  </button>
                </form>
              </div>
            ) : totpSetupPayload ? (
              <form onSubmit={handleConfirmTotpSetup} className="space-y-4">
                <div className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#080b10] space-y-2.5 text-center">
                  <div className="text-slate-600 dark:text-slate-300 font-semibold">
                    Escaneie no Google Authenticator / Authy / 1Password:
                  </div>
                  {totpSetupPayload.qrDataUrl && (
                    <div className="flex justify-center p-2 bg-white rounded shadow-inner">
                      <img
                        src={totpSetupPayload.qrDataUrl}
                        alt="QR Code TOTP 2FA"
                        className="w-40 h-40 object-contain"
                      />
                    </div>
                  )}
                  <div className="text-left space-y-1">
                    <div className="text-slate-500">Chave Secreta Base32 (Manual):</div>
                    <div className="font-mono font-bold text-[#0e9f8e] dark:text-[#31d6c4] break-all select-all">
                      {totpSetupPayload.secret}
                    </div>
                  </div>
                </div>
                <div>
                  <label htmlFor="app-totp-verify-input" className="block font-semibold mb-1">
                    Informe o código de 6 dígitos para ativar:
                  </label>
                  <input
                    id="app-totp-verify-input"
                    name="one-time-code"
                    type="text"
                    required
                    inputMode="numeric"
                    pattern="[0-9]*"
                    autoComplete="one-time-code"
                    maxLength={6}
                    value={totpVerifyCode}
                    onChange={(e) => {
                      const clean = e.target.value.replace(/\D/g, '').slice(0, 6);
                      setTotpVerifyCode(clean);
                      if (clean.length === 6) {
                        void confirmTotpSetupCode(clean);
                      }
                    }}
                    placeholder="000000"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080b10] px-3 py-2 font-mono text-center text-base tracking-[0.35em] tabular-nums"
                  />
                </div>
                <button
                  type="submit"
                  disabled={totpBusy}
                  className="w-full py-2 rounded-lg font-bold bg-[#31d6c4] text-slate-950 hover:bg-[#28bfb0] cursor-pointer disabled:opacity-50"
                >
                  Validar e Ativar TOTP 2FA Opcional
                </button>
              </form>
            ) : null}
          </div>
        </div>
      )}

      {/* Optional TOTP 2FA Unlock Dialog (Only when user explicitly enabled TOTP 2FA and session is locked) */}
      {backendState !== 'OFFLINE' &&
        backendState !== 'API_ERROR' &&
        backendState !== 'RECOVERING' &&
        totpStatus.enabled &&
        !totpStatus.unlocked && (
          <TotpUnlockModal
            onUnlocked={(_res: TotpVerifyResponse) => {
              setTotpStatus((prev) => ({ ...prev, enabled: true, unlocked: true }));
              void fetchAllBackendState();
            }}
          />
        )}
    </div>
  );
}
