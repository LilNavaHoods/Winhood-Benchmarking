import test from 'node:test';
import assert from 'node:assert/strict';
import React, { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { Window } from 'happy-dom';

import { startEphemeralWinHoodServer } from '../security/testHelpers';
import type {
  AuditLogEntry,
  BenchmarkProfileConfig,
  BenchmarkRun,
  Project,
  Software,
  ToolAdapterInfo,
} from '../types/benchmark';
import { DEFAULT_SECURITY_SUITE_FILTERS } from '../utils/securityFindingsFilter';
import { AnalysisProgressHeaderBanner } from './AnalysisProgressHeaderBanner';
import { ArchitectureQaPerfOsModule } from './ArchitectureQaPerfOsModule';
import { BenchmarkWizardModule } from './BenchmarkWizardModule';
import { ContextualScreenHelpBanner } from './ContextualScreenHelpBanner';
import { DashboardModule, SemicircularHealthGaugeSvg, TwelvePillarRadarSvg } from './DashboardModule';
import { FindingsAndDevSecOpsModule } from './FindingsAndDevSecOpsModule';
import { GitHubSearchModal } from './GitHubSearchModal';
import { GovernancePortfolioModule } from './GovernancePortfolioModule';
import { HairlineAnimatedFigure } from './HairlineAnimatedFigure';
import { HardwareAndDisplayBenchmarkModule } from './HardwareAndDisplayBenchmarkModule';
import { HeaderQuickSearch } from './HeaderQuickSearch';
import { MarketResearchAndCompetitorsModule } from './MarketResearchAndCompetitorsModule';
import { ModuleErrorBoundary } from './ModuleErrorBoundary';
import { PrivacyAndTermsModal } from './PrivacyAndTermsModal';
import { ProjectUploadModal } from './ProjectUploadModal';
import { ProjectsAndSoftwaresModule } from './ProjectsAndSoftwaresModule';
import { ReferenceIntelligenceModule } from './ReferenceIntelligenceModule';
import {
  ScannerReadinessPanel,
  computeReadinessSummary,
  getCapabilityBadgeStyle,
} from './ScannerReadinessPanel';
import { SecurityAssessmentSuiteModule } from './SecurityAssessmentSuiteModule';
import { SonarDockerCloudHubModule } from './SonarDockerCloudHubModule';
import { StepByStepJourneyBar } from './StepByStepJourneyBar';
import { ToolsAndIntegrationsModule } from './ToolsAndIntegrationsModule';
import { TotpUnlockModal } from './TotpUnlockModal';
import { UserGuideModule } from './UserGuideModule';
import { VeracityAdaptersReportsModule } from './VeracityAdaptersReportsModule';
import { WinHoodLogo } from './WinHoodLogo';

interface DomEnv {
  win: Window;
  container: HTMLDivElement;
  root: Root;
  cleanup: () => Promise<void>;
}

const nativeFetch = globalThis.fetch.bind(globalThis);

function createMockDomEnvironment(baseUrl: string): DomEnv {
  const win = new Window({ url: baseUrl });
  (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;

  const domBindings: Record<string, unknown> = {
    window: win,
    document: win.document,
    navigator: win.navigator,
    HTMLElement: win.HTMLElement,
    SVGElement: win.SVGElement,
    Element: win.Element,
    Node: win.Node,
    Event: win.Event,
    MouseEvent: win.MouseEvent,
    KeyboardEvent: win.KeyboardEvent,
    CustomEvent: win.CustomEvent,
    InputEvent: win.InputEvent,
    HTMLInputElement: win.HTMLInputElement,
    HTMLTextAreaElement: win.HTMLTextAreaElement,
    HTMLSelectElement: win.HTMLSelectElement,
    HTMLButtonElement: win.HTMLButtonElement,
    HTMLFormElement: win.HTMLFormElement,
    localStorage: win.localStorage,
  };

  const prevDescriptors = new Map<string, PropertyDescriptor | undefined>();
  const setGlobal = (key: string, value: unknown) => {
    if (!prevDescriptors.has(key)) {
      prevDescriptors.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    }
    Object.defineProperty(globalThis, key, {
      configurable: true,
      writable: true,
      value,
    });
  };

  for (const [k, v] of Object.entries(domBindings)) {
    setGlobal(k, v);
  }

  // Safe browser APIs used by interactive handlers (download, copy, print, media queries)
  const blobUrls: string[] = [];
  if (!globalThis.URL.createObjectURL) {
    globalThis.URL.createObjectURL = () => {
      const u = `blob:winhood-test-${blobUrls.length + 1}`;
      blobUrls.push(u);
      return u;
    };
  }
  if (!globalThis.URL.revokeObjectURL) {
    globalThis.URL.revokeObjectURL = () => {};
  }
  Object.defineProperty(win, 'matchMedia', {
    configurable: true,
    value: () => ({
      matches: false,
      media: '',
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
    }),
  });
  Object.defineProperty(win.navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async () => {} },
  });
  Object.defineProperty(win, 'confirm', {
    configurable: true,
    value: () => true,
  });
  Object.defineProperty(win, 'print', {
    configurable: true,
    value: () => {},
  });

  const routedFetch: typeof fetch = async (input, init) => {
    const rawUrl =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;

    // Mock only external GitHub search / public network lookups so tests stay fast and offline-safe
    if (rawUrl.includes('/api/github/search')) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: 101,
              fullName: 'winhood-test/sample-repo',
              description: 'Deterministic mock repo for GitHub modal test',
              language: 'TypeScript',
              license: 'MIT',
              stars: 142,
              forks: 19,
              htmlUrl: 'https://github.com/winhood-test/sample-repo',
              defaultBranch: 'main',
              topics: ['security', 'benchmark'],
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    const fullUrl = rawUrl.startsWith('http://') || rawUrl.startsWith('https://')
      ? rawUrl
      : `${baseUrl}${rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`}`;
    return nativeFetch(fullUrl, init);
  };

  setGlobal('fetch', routedFetch);
  (win as unknown as Record<string, unknown>).fetch = routedFetch;
  setGlobal(
    'requestAnimationFrame',
    ((cb: FrameRequestCallback) => setTimeout(() => cb(Date.now()), 0) as unknown as number) as typeof requestAnimationFrame
  );
  setGlobal('cancelAnimationFrame', ((id: number) => clearTimeout(id)) as typeof cancelAnimationFrame);

  const rawContainer = win.document.createElement('div');
  win.document.body.appendChild(rawContainer);
  const container = rawContainer as unknown as HTMLDivElement;
  const root = createRoot(container as unknown as Element);

  return {
    win,
    container,
    root,
    cleanup: async () => {
      await act(async () => {
        root.unmount();
      });
      await win.happyDOM.close();
      for (const [k, desc] of prevDescriptors.entries()) {
        if (desc) {
          Object.defineProperty(globalThis, k, desc);
        } else {
          delete (globalThis as Record<string, unknown>)[k];
        }
      }
    },
  };
}

function setNativeInputValue(
  win: Window,
  el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
  value: string
): void {
  const tag = el.tagName.toLowerCase();
  const ctor =
    tag === 'textarea'
      ? win.HTMLTextAreaElement
      : tag === 'select'
        ? win.HTMLSelectElement
        : win.HTMLInputElement;
  const desc = Object.getOwnPropertyDescriptor(ctor.prototype, 'value');
  const tracker = (el as unknown as { _valueTracker?: { setValue: (v: string) => void } })._valueTracker;
  const prevVal = el.value;
  if (desc?.set) {
    desc.set.call(el, value);
  } else {
    el.value = value;
  }
  if (tracker) {
    tracker.setValue(prevVal === value ? `${value}__prev` : prevVal);
  }
  el.dispatchEvent(new win.Event('input', { bubbles: true }) as unknown as Event);
  el.dispatchEvent(new win.Event('change', { bubbles: true }) as unknown as Event);
}

async function flushAsync(ms = 40): Promise<void> {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms));
  });
}

async function exerciseInputsAndSelects(
  win: Window,
  container: HTMLElement,
  touchedInputs: WeakSet<Element>
): Promise<number> {
  let count = 0;
  const inputs = Array.from(container.querySelectorAll('input, textarea, select'));
  for (const rawEl of inputs) {
    if (touchedInputs.has(rawEl)) continue;
    const el = rawEl as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
    if ((el as HTMLInputElement).disabled) continue;
    touchedInputs.add(rawEl);
    const tag = el.tagName.toLowerCase();
    await act(async () => {
      if (tag === 'select') {
        const selectEl = el as HTMLSelectElement;
        const origVal = selectEl.value;
        for (let i = 0; i < Math.min(selectEl.options.length, 4); i++) {
          const opt = selectEl.options[i];
          if (opt && !opt.disabled) {
            setNativeInputValue(win, selectEl, opt.value);
            count += 1;
          }
        }
        if (origVal) {
          setNativeInputValue(win, selectEl, origVal);
        }
      } else if (tag === 'textarea') {
        setNativeInputValue(win, el as HTMLTextAreaElement, 'WinHood interactive test payload');
        count += 1;
      } else {
        const inputEl = el as HTMLInputElement;
        const t = (inputEl.type || 'text').toLowerCase();
        if (t === 'checkbox' || t === 'radio') {
          inputEl.click();
          count += 1;
        } else if (t === 'file') {
          // skip native file picker
        } else if (t === 'number' || t === 'range') {
          const minVal = inputEl.min ? Number(inputEl.min) : 0;
          const nextNum = Number.isFinite(minVal) ? minVal + 1 : 2;
          setNativeInputValue(win, inputEl, String(nextNum));
          count += 1;
        } else if (t === 'date') {
          setNativeInputValue(win, inputEl, '2026-12-31');
          count += 1;
        } else {
          inputEl.focus();
          inputEl.dispatchEvent(new win.FocusEvent('focusin', { bubbles: true }) as unknown as Event);
          setNativeInputValue(win, inputEl, 'winhood');
          inputEl.dispatchEvent(
            new win.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }) as unknown as Event
          );
          count += 1;
        }
      }
    });
  }
  return count;
}

async function exerciseInteractiveControls(
  win: Window,
  container: HTMLElement,
  options: { maxClicks?: number; passes?: number; skipButtonsMatching?: RegExp } = {}
): Promise<number> {
  const maxClicks = options.maxClicks ?? 75;
  const maxPasses = options.passes ?? 3;
  let interactions = 0;
  let totalClicks = 0;
  const clickedKeys = new Set<string>();
  const touchedInputs = new WeakSet<Element>();
  const submittedForms = new WeakSet<Element>();

  for (let pass = 0; pass < maxPasses; pass++) {
    const inputCount = await exerciseInputsAndSelects(win, container, touchedInputs);
    interactions += inputCount;

    let passClicks = 0;
    const buttons = Array.from(container.querySelectorAll('button'));
    for (let idx = 0; idx < buttons.length; idx++) {
      if (totalClicks >= maxClicks) break;
      const btn = buttons[idx] as HTMLButtonElement;
      if (!btn.isConnected || btn.disabled) continue;
      const label = (btn.textContent || btn.getAttribute('aria-label') || btn.title || '').trim();
      const key = `${label}::${btn.getAttribute('role') || ''}`;
      if (options.skipButtonsMatching && options.skipButtonsMatching.test(label)) continue;
      if (clickedKeys.has(key) && label.length > 0) continue;
      clickedKeys.add(key);

      await act(async () => {
        btn.click();
      });
      totalClicks += 1;
      passClicks += 1;
      interactions += 1;

      // Immediately exercise any new inputs/forms revealed by clicking a tab, accordion, or modal trigger
      interactions += await exerciseInputsAndSelects(win, container, touchedInputs);
    }

    const forms = Array.from(container.querySelectorAll('form'));
    for (const form of forms) {
      if (submittedForms.has(form)) continue;
      submittedForms.add(form);
      await act(async () => {
        form.dispatchEvent(new win.Event('submit', { bubbles: true, cancelable: true }) as unknown as Event);
      });
      interactions += 1;
    }

    await flushAsync(40);
    if (passClicks === 0 && inputCount === 0) break;
  }

  return interactions;
}

test('Interactive React Component Suite: full user flows, handlers, tabs, modals and readiness UX', async () => {
  const srv = await startEphemeralWinHoodServer('winhood-react-interactive-');
  const { baseUrl } = srv;

  try {

    // Seed real workspace through real HTTP API so every module gets authentic persisted entities
    const seedRes = await nativeFetch(`${baseUrl}/api/system/seed-real-workspace`, { method: 'POST' });
    assert.equal(seedRes.status, 200);

    const bootstrapRes = await nativeFetch(`${baseUrl}/api/bootstrap`);
    assert.equal(bootstrapRes.status, 200);
    const bootstrap = (await bootstrapRes.json()) as {
      projects: Project[];
      softwares: Software[];
      profiles: BenchmarkProfileConfig[];
      runs: BenchmarkRun[];
      adapters: ToolAdapterInfo[];
      auditLogs: AuditLogEntry[];
    };

    const dashRes = await nativeFetch(`${baseUrl}/api/dashboard`);
    assert.equal(dashRes.status, 200);
    const dashData = (await dashRes.json()) as NonNullable<
      React.ComponentProps<typeof DashboardModule>['data']
    >;

    // Register a real software with authentic SAST/Secret findings and run a real benchmark
    const vulnSwRes = await nativeFetch(`${baseUrl}/api/softwares`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        projectId: bootstrap.projects[0]!.id,
        name: 'InteractiveAuditTarget',
        version: '1.2.0',
        vendor: 'Interactive QA',
        templatePreset: 'CUSTOM_FILES',
        customFilesMap: {
          'src/handler.ts': [
            'export function runAdminQuery(input: string, db: { exec: (sql: string) => unknown }) {',
            '  const stmt = "DELETE FROM sessions WHERE token = \'" + input + "\'";',
            '  return db.exec(stmt);',
            '}',
            'export function dynamicEval(expr: string) {',
            '  return eval(expr);',
            '}',
          ].join('\n'),
          'package.json': JSON.stringify({ name: 'interactive-audit-target', version: '1.2.0' }),
        },
      }),
    });
    assert.equal(vulnSwRes.status, 201);
    const vulnSwJson = (await vulnSwRes.json()) as { software: Software };
    const vulnRunRes = await nativeFetch(`${baseUrl}/api/benchmark-runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        projectId: bootstrap.projects[0]!.id,
        softwareIds: [bootstrap.softwares[0]!.id, vulnSwJson.software.id],
        wizardMode: 'QUICK',
        assessmentMode: 'AB_COMPARE',
      }),
    });
    assert.equal(vulnRunRes.status, 201);
    let latestRun = ((await vulnRunRes.json()) as { run: BenchmarkRun }).run;
    const deadline = Date.now() + 15_000;
    while (latestRun.status === 'RUNNING' && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 80));
      const polledRes = await nativeFetch(`${baseUrl}/api/benchmark-runs/${encodeURIComponent(latestRun.id)}`);
      if (polledRes.status === 200) {
        const polledJson = (await polledRes.json()) as { run?: BenchmarkRun };
        if (polledJson.run) latestRun = polledJson.run;
      }
    }
    assert.ok(latestRun, 'Benchmark must produce a real BenchmarkRun');
    assert.ok(bootstrap.projects.length >= 1);
    assert.ok(bootstrap.softwares.length >= 2);

    const env = createMockDomEnvironment(baseUrl);
    const notifications: Array<{ msg: string; type?: string }> = [];
    const navigatedTabs: string[] = [];
    const onNotify = (msg: string, type?: 'success' | 'error') => {
      notifications.push({ msg, type });
    };
    const onNavigate = (tab: string) => {
      navigatedTabs.push(tab);
    };
    const noopAsync = async () => {};

    try {
      // 1. ScannerReadinessPanel pure helpers + interactive states (operational, partial, offline)
      const offlineSummary = computeReadinessSummary({
        workerReachable: false,
        capabilities: [],
      });
      assert.equal(offlineSummary.overallTone, 'OFFLINE');
      assert.equal(getCapabilityBadgeStyle('OPERATIONAL').includes('emerald'), true);
      assert.equal(getCapabilityBadgeStyle('DATABASE_UNAVAILABLE').includes('amber'), true);
      assert.equal(getCapabilityBadgeStyle('NOT_INSTALLED').includes('rose'), true);

      const partialCaps = {
        workerConfigured: true,
        workerReachable: true,
        capabilities: [
          {
            toolId: 'eslint',
            displayName: 'ESLint',
            category: 'SAST',
            packagedInDockerWorker: true,
            pinnedVersion: '10.15.0',
            installed: true,
            version: '10.15.0',
            finalState: 'OPERATIONAL',
          },
          {
            toolId: 'osv-scanner',
            displayName: 'OSV-Scanner',
            category: 'SCA',
            packagedInDockerWorker: true,
            pinnedVersion: '2.7.1',
            installed: true,
            version: '2.7.1',
            finalState: 'DATABASE_UNAVAILABLE',
            remediationHint: 'Execute bash ./scripts/docker-update-scanner-dbs.sh',
          },
          {
            toolId: 'semgrep',
            displayName: 'Semgrep',
            category: 'SAST',
            packagedInDockerWorker: true,
            pinnedVersion: '1.115.0',
            installed: true,
            version: '1.115.0',
            finalState: 'RULES_UNAVAILABLE',
          },
          {
            toolId: 'gitleaks',
            displayName: 'Gitleaks',
            category: 'SECRETS',
            packagedInDockerWorker: true,
            pinnedVersion: '8.24.0',
            installed: false,
            version: null,
            finalState: 'NOT_INSTALLED',
          },
        ],
      };
      assert.equal(computeReadinessSummary(partialCaps).overallTone, 'PARTIAL');
      assert.equal(
        computeReadinessSummary({
          workerReachable: true,
          capabilities: [partialCaps.capabilities[0]!],
        }).overallTone,
        'OPERATIONAL'
      );

      await act(async () => {
        env.root.render(
          React.createElement(ScannerReadinessPanel, {
            onNavigate,
            hasEvaluations: true,
            initialCapabilities: partialCaps,
            initialHealth: { status: 'ONLINE', accessMode: 'UNRESTRICTED_LOCAL' },
          })
        );
      });
      assert.ok(env.container.textContent?.includes('1/4 Scanners Operacionais'));
      assert.ok(env.container.textContent?.includes('OSV-Scanner'));
      await exerciseInteractiveControls(env.win, env.container);
      assert.ok(env.container.textContent?.includes('Prontidão Operacional'));

      // 2. DashboardModule (empty + populated + SVG gauges + buttons)
      await act(async () => {
        env.root.render(
          React.createElement(DashboardModule, {
            data: {
              ...dashData,
              hasEvaluations: false,
              latestRun: null,
            },
            loading: false,
            onNavigate,
            onSeedRealWorkspace: noopAsync,
            onResetEmptyWorkspace: noopAsync,
          })
        );
      });
      await flushAsync();
      await exerciseInteractiveControls(env.win, env.container, {
        skipButtonsMatching: /Limpar Workspace/i,
      });

      await act(async () => {
        env.root.render(
          React.createElement(DashboardModule, {
            data: dashData,
            loading: false,
            onNavigate,
            onSeedRealWorkspace: noopAsync,
            onResetEmptyWorkspace: noopAsync,
          })
        );
      });
      await flushAsync();
      await exerciseInteractiveControls(env.win, env.container, { skipButtonsMatching: /Limpar Workspace/i });

      await act(async () => {
        env.root.render(
          React.createElement(
            'div',
            null,
            React.createElement(SemicircularHealthGaugeSvg, {
              score: 4.5,
              softwareName: 'HighScore',
              qualityGateStatus: 'PASSED',
              classificationLabel: 'EXCELENTE',
            }),
            React.createElement(SemicircularHealthGaugeSvg, {
              score: 3.4,
              softwareName: 'MidScore',
              qualityGateStatus: 'WARN',
              classificationLabel: 'BOM',
            }),
            React.createElement(SemicircularHealthGaugeSvg, {
              score: 2.1,
              softwareName: 'LowScore',
              qualityGateStatus: 'FAILED',
              classificationLabel: 'CRITICO',
            }),
            React.createElement(TwelvePillarRadarSvg, { run: latestRun })
          )
        );
      });
      assert.ok(env.container.textContent?.includes('4.50'));

      // 3. ProjectsAndSoftwaresModule
      await act(async () => {
        env.root.render(
          React.createElement(ProjectsAndSoftwaresModule, {
            projects: bootstrap.projects,
            softwares: bootstrap.softwares,
            onRefresh: noopAsync,
            onNotify,
            onOpenUpload: () => {},
            onOpenGitHub: () => {},
          })
        );
      });
      await flushAsync();
      await exerciseInteractiveControls(env.win, env.container, {
        maxClicks: 90,
        passes: 4,
        skipButtonsMatching: /Excluir/i,
      });

      // 4. BenchmarkWizardModule (all modes & steps)
      await act(async () => {
        env.root.render(
          React.createElement(BenchmarkWizardModule, {
            projects: bootstrap.projects,
            softwares: bootstrap.softwares,
            profiles: bootstrap.profiles,
            onRunCompleted: noopAsync,
            onNotify,
            onRequestUpload: () => {},
          })
        );
      });
      await flushAsync();
      await exerciseInteractiveControls(env.win, env.container, {
        maxClicks: 100,
        passes: 4,
        skipButtonsMatching: /Executar Benchmark Agora/i,
      });

      // 5. FindingsAndDevSecOpsModule (empty state + tabs, filters, keyboard selection, What-If ROI, finding detail drawer, real DevSecOps triage)
      await act(async () => {
        env.root.render(
          React.createElement(FindingsAndDevSecOpsModule, {
            key: 'findings-empty',
            latestRun: null,
            onRunUpdated: () => {},
            onNotify,
          })
        );
      });
      await flushAsync();
      assert.ok(env.container.textContent?.includes('Nenhuma execução de benchmark disponível'));
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 12, passes: 1 });

      await act(async () => {
        env.root.render(
          React.createElement(FindingsAndDevSecOpsModule, {
            key: 'findings-populated',
            latestRun,
            onRunUpdated: () => {},
            onNotify,
          })
        );
      });
      await flushAsync();
      assert.ok(latestRun.findings.length > 0, 'Seeded latestRun must include real findings for FindingsAndDevSecOpsModule');
      const firstRow = env.container.querySelector('tbody tr[tabindex="0"]') as HTMLElement | null;
      assert.ok(firstRow, 'FindingsAndDevSecOpsModule must render selectable finding rows');
      await act(async () => {
        firstRow.click();
        firstRow.dispatchEvent(new env.win.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }) as unknown as Event);
      });
      await flushAsync();
      const firstCheckbox = firstRow.querySelector('input[type="checkbox"]') as HTMLInputElement | null;
      if (firstCheckbox) {
        await act(async () => {
          firstCheckbox.click();
        });
        await flushAsync();
        const clearWhatIfBtn = Array.from(env.container.querySelectorAll('button')).find((b) =>
          (b.textContent || '').includes('Limpar (')
        ) as HTMLButtonElement | undefined;
        if (clearWhatIfBtn) {
          await act(async () => {
            clearWhatIfBtn.click();
          });
          await flushAsync();
        }
      }
      const triageLabels = ['VALIDATED (Ativo)', 'ACCEPTED (Isentar)', 'FALSE_POSITIVE'];
      for (const label of triageLabels) {
        const btn = Array.from(env.container.querySelectorAll('button')).find((b) =>
          (b.textContent || '').includes(label)
        ) as HTMLButtonElement | undefined;
        if (btn && !btn.disabled) {
          await act(async () => {
            btn.click();
          });
          await flushAsync(40);
        }
      }
      const lifecycleSelect = env.container.querySelector('#lifecycle-select') as HTMLSelectElement | null;
      if (lifecycleSelect) {
        await act(async () => {
          const setter = Object.getOwnPropertyDescriptor(env.win.HTMLSelectElement.prototype, 'value')?.set;
          setter?.call(lifecycleSelect, 'PROBABLE');
          lifecycleSelect.dispatchEvent(new env.win.Event('change', { bubbles: true }) as unknown as Event);
        });
        await flushAsync(40);
      }
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 90, passes: 4 });

      // 6. GovernancePortfolioModule (tabs, gates, rules, compliance)
      await act(async () => {
        env.root.render(
          React.createElement(GovernancePortfolioModule, {
            latestRun,
            softwares: bootstrap.softwares,
            onNotify,
          })
        );
      });
      await flushAsync();
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 110, passes: 4 });

      // 7. ToolsAndIntegrationsModule (all subviews)
      await act(async () => {
        env.root.render(
          React.createElement(ToolsAndIntegrationsModule, {
            softwares: bootstrap.softwares,
            onNotify,
          })
        );
      });
      await flushAsync(100);
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 120, passes: 4 });

      // 8. SonarDockerCloudHubModule (all 4 tabs: cloud, docker, scanner, hardware)
      await act(async () => {
        env.root.render(
          React.createElement(SonarDockerCloudHubModule, {
            onNotify,
            onRefreshRun: () => {},
          })
        );
      });
      await flushAsync(100);
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 110, passes: 4 });
      const hwTabBtn = Array.from(env.container.querySelectorAll('button')).find((b) =>
        /Hardware|CPU|Desktop/i.test(b.textContent || '')
      ) as HTMLButtonElement | undefined;
      if (hwTabBtn) {
        await act(async () => {
          hwTabBtn.click();
        });
        await flushAsync(60);
        const rangeInput = env.container.querySelector('input[type="range"]') as HTMLInputElement | null;
        if (rangeInput) {
          await act(async () => {
            const setter = Object.getOwnPropertyDescriptor(env.win.HTMLInputElement.prototype, 'value')?.set;
            setter?.call(rangeInput, '2');
            rangeInput.dispatchEvent(new env.win.Event('change', { bubbles: true }) as unknown as Event);
          });
          await flushAsync(40);
        }
      }

      // 9. SecurityAssessmentSuiteModule (all tabs & filters)
      await act(async () => {
        env.root.render(
          React.createElement(SecurityAssessmentSuiteModule, {
            latestRun,
            softwares: bootstrap.softwares,
            projects: bootstrap.projects,
            securitySuiteFilters: DEFAULT_SECURITY_SUITE_FILTERS,
            onSecuritySuiteFiltersChange: () => {},
            onRunUpdated: () => {},
            onRefresh: noopAsync,
            onNotify,
          })
        );
      });
      await flushAsync(80);
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 100, passes: 4 });

      // 10. VeracityAdaptersReportsModule (veracity, adapters, reports tabs)
      for (const tab of ['veracity', 'adapters', 'reports'] as const) {
        await act(async () => {
          env.root.render(
            React.createElement(VeracityAdaptersReportsModule, {
              latestRun,
              adapters: bootstrap.adapters,
              auditLogs: bootstrap.auditLogs,
              initialTab: tab,
            })
          );
        });
        await flushAsync();
        await exerciseInteractiveControls(env.win, env.container, { maxClicks: 60, passes: 3 });
      }

      // 11. ReferenceIntelligenceModule
      await act(async () => {
        env.root.render(
          React.createElement(ReferenceIntelligenceModule, {
            latestRun,
            softwares: bootstrap.softwares,
            onNotify,
          })
        );
      });
      await flushAsync(100);
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 100, passes: 4 });

      // 12. MarketResearchAndCompetitorsModule
      await act(async () => {
        env.root.render(
          React.createElement(MarketResearchAndCompetitorsModule, {
            projects: bootstrap.projects,
            softwares: bootstrap.softwares,
            selectedProjectId: bootstrap.projects[0]!.id,
            onRefreshWorkspace: noopAsync,
            onNavigate,
            onNotify,
          })
        );
      });
      await flushAsync(80);
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 90, passes: 4 });

      // 13. HardwareAndDisplayBenchmarkModule
      await act(async () => {
        env.root.render(
          React.createElement(HardwareAndDisplayBenchmarkModule, {
            runs: bootstrap.runs,
            selectedRunId: latestRun.id,
            onRefreshData: () => {},
          })
        );
      });
      await flushAsync(80);
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 80, passes: 3 });

      // 14. UserGuideModule
      await act(async () => {
        env.root.render(
          React.createElement(UserGuideModule, {
            hasEvaluations: true,
            softwaresCount: bootstrap.softwares.length,
            onNavigate,
            onSeedRealWorkspace: noopAsync,
            onOpenUploadModal: () => {},
            onOpenGitHubModal: () => {},
            onNotify,
          })
        );
      });
      await flushAsync();
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 100, passes: 4 });

      // 15. ArchitectureQaPerfOsModule
      await act(async () => {
        env.root.render(React.createElement(ArchitectureQaPerfOsModule, { latestRun }));
      });
      await exerciseInteractiveControls(env.win, env.container);

      // 16. AnalysisProgressHeaderBanner (active RUNNING state)
      await act(async () => {
        env.root.render(
          React.createElement(AnalysisProgressHeaderBanner, {
            activeRun: { ...latestRun, status: 'RUNNING' },
            onCancelRun: noopAsync,
            onRefresh: noopAsync,
          })
        );
      });
      await exerciseInteractiveControls(env.win, env.container);

      // 17. HeaderQuickSearch
      await act(async () => {
        env.root.render(
          React.createElement(HeaderQuickSearch, {
            projects: bootstrap.projects,
            softwares: bootstrap.softwares,
            historicalRuns: [
              {
                id: latestRun.id,
                projectName: latestRun.projectName,
                profileName: latestRun.profileName,
                completedAt: latestRun.completedAt || new Date().toISOString(),
                status: latestRun.status,
              },
            ],
            onSelectProject: () => {},
            onSelectSoftware: () => {},
            onSelectRun: () => {},
            onOpenUpload: () => {},
            onOpenGitHub: () => {},
            onOpenWizard: () => {},
          })
        );
      });
      await exerciseInteractiveControls(env.win, env.container, { maxClicks: 40, passes: 3 });

      // 18. StepByStepJourneyBar & ContextualScreenHelpBanner
      await act(async () => {
        env.root.render(
          React.createElement(
            'div',
            null,
            React.createElement(StepByStepJourneyBar, {
              activeNav: 'dashboard',
              softwaresCount: bootstrap.softwares.length,
              hasEvaluations: true,
              findingsCount: latestRun.findings.length,
              evidenceCount: latestRun.evidenceChain.length,
              onNavigate: (tab) => onNavigate(tab),
              onSeedRealWorkspace: noopAsync,
              onOpenGuide: () => {},
            }),
            React.createElement(ContextualScreenHelpBanner, {
              activeNav: 'dashboard',
              onOpenGuideChapter: () => {},
            })
          )
        );
      });
      await exerciseInteractiveControls(env.win, env.container);

      // 19. Modals: ProjectUploadModal, GitHubSearchModal, PrivacyAndTermsModal, TotpUnlockModal
      await act(async () => {
        env.root.render(
          React.createElement(ProjectUploadModal, {
            isOpen: true,
            onClose: () => {},
            onSuccess: noopAsync,
            onNotify,
          })
        );
      });
      await exerciseInteractiveControls(env.win, env.container, { skipButtonsMatching: /Fechar/i });

      await act(async () => {
        env.root.render(
          React.createElement(GitHubSearchModal, {
            isOpen: true,
            projects: bootstrap.projects,
            onClose: () => {},
            onSuccess: noopAsync,
            onNotify,
          })
        );
      });
      await exerciseInteractiveControls(env.win, env.container, { skipButtonsMatching: /Fechar/i });

      await act(async () => {
        env.root.render(
          React.createElement(PrivacyAndTermsModal, {
            isOpen: true,
            onClose: () => {},
            initialTab: 'PRIVACY',
          })
        );
      });
      await exerciseInteractiveControls(env.win, env.container, { skipButtonsMatching: /Fechar/i });

      await act(async () => {
        env.root.render(
          React.createElement(TotpUnlockModal, {
            onUnlocked: () => {},
          })
        );
      });
      await exerciseInteractiveControls(env.win, env.container);

      // 20. ModuleErrorBoundary real error capture & recovery
      let shouldThrow = true;
      const ThrowingChild: React.FC = () => {
        if (shouldThrow) throw new Error('Simulated UI module crash for boundary test');
        return React.createElement('div', null, 'Recovered UI Module');
      };
      const origConsoleError = console.error;
      console.error = () => {};
      try {
        await act(async () => {
          env.root.render(
            React.createElement(
              ModuleErrorBoundary,
              {
                moduleName: 'TestModule',
                resetKey: 'k1',
                children: React.createElement(ThrowingChild),
              }
            )
          );
        });
        assert.ok(env.container.textContent?.includes('TestModule'));
        shouldThrow = false;
        await exerciseInteractiveControls(env.win, env.container);
      } finally {
        console.error = origConsoleError;
      }

      // 21. HairlineAnimatedFigure + WinHoodLogo variants
      await act(async () => {
        env.root.render(
          React.createElement(
            'div',
            null,
            React.createElement(WinHoodLogo, { size: 48, variant: 'dark' }),
            React.createElement(WinHoodLogo, { size: 34, variant: 'light' }),
            React.createElement(HairlineAnimatedFigure, {
              type: 'vault',
              variant: 'hero',
              active: true,
              scanning: true,
            })
          )
        );
      });
      await flushAsync(40);

      assert.ok(navigatedTabs.length >= 1, 'Interactive dashboard/navigation clicks must invoke onNavigate');
    } finally {
      await env.cleanup();
    }
  } finally {
    await srv.close();
  }
});
