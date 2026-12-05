import crypto from 'node:crypto';
import type { ReferenceSnapshotRecord, ReferenceSourceKey, SbomComponentRecord } from '../../types/benchmark';
import { SsrfGuard } from '../../execution/SsrfGuard';
import {
  ReferenceRegistry,
  type SyncedAdvisoryCacheEntry,
} from '../reference/ReferenceRegistry';

export interface ReferenceSyncOutcome {
  syncedAt: string;
  snapshots: ReferenceSnapshotRecord[];
  liveFetchedSources: ReferenceSourceKey[];
  cachedFallbackSources: ReferenceSourceKey[];
}

export function stripTrailingSlashes(rawUrl: string): string {
  let end = rawUrl.length;
  while (end > 0 && rawUrl.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === rawUrl.length ? rawUrl : rawUrl.slice(0, end);
}

async function fetchJsonWithHeaders(
  url: string,
  init?: RequestInit,
  timeoutMs = 4500,
  allowExplicitLoopback = false
): Promise<{ json: Record<string, unknown>; etag: string | null }> {
  const ssrf = await SsrfGuard.validateUrl({
    targetUrl: url,
    allowExplicitLoopback: allowExplicitLoopback && SsrfGuard.isExplicitLoopbackUrl(url),
  });
  if (!ssrf.allowed) {
    throw new Error(`SSRF_BLOCKED: ${ssrf.reason}`);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, redirect: 'manual', signal: controller.signal });
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`SSRF_REDIRECT_BLOCKED: HTTP ${res.status}`);
    }
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ${res.statusText}`);
    }
    const etag = res.headers.get('etag');
    const json = (await res.json()) as Record<string, unknown>;
    return { json, etag };
  } finally {
    clearTimeout(timer);
  }
}

function mapEcosystemToOsv(eco: string): string | null {
  switch (eco.toLowerCase()) {
    case 'npm':
      return 'npm';
    case 'pypi':
      return 'PyPI';
    case 'maven':
      return 'Maven';
    case 'golang':
      return 'Go';
    case 'cargo':
      return 'crates.io';
    case 'nuget':
      return 'NuGet';
    default:
      return null;
  }
}

export class ReferenceSynchronizer {
  private readonly registry: ReferenceRegistry;

  constructor(dataDir?: string) {
    this.registry = new ReferenceRegistry(dataDir);
  }

  public getRegistry(): ReferenceRegistry {
    return this.registry;
  }

  public async syncSources(params?: {
    sources?: ReferenceSourceKey[];
    sonarServerUrl?: string;
    sonarToken?: string;
    internalRunsCount?: number;
    sbomPackages?: Array<{
      name: string;
      ecosystem: SbomComponentRecord['ecosystem'];
      version: string;
    }>;
    cveIds?: string[];
  }): Promise<ReferenceSyncOutcome> {
    const targetSources: ReferenceSourceKey[] =
      params?.sources && params.sources.length > 0
        ? params.sources
        : [
            'MQR_BRIDGE_SERVER',
            'MQR_BRIDGE_CLOUD',
            'OWASP_BENCHMARK',
            'OSV_DEV',
            'NVD_NIST',
            'FIRST_EPSS',
            'CISA_KEV',
            'MITRE_CWE',
            'PUBLIC_REPOS_VERSIONED',
            'INTERNAL_HISTORY',
          ];

    const liveFetchedSources: ReferenceSourceKey[] = [];
    const cachedFallbackSources: ReferenceSourceKey[] = [];
    const nowIso = new Date().toISOString();

    const advisoryCache = this.registry.loadSyncedAdvisoryCache();
    const discoveredCves = new Set<string>(params?.cveIds || []);

    for (const sourceKey of targetSources) {
      const existing = this.registry.getSnapshot(sourceKey);
      if (!existing) continue;

      try {
        const fetchedLive = await this.syncSingleSource(
          sourceKey,
          existing,
          nowIso,
          advisoryCache,
          discoveredCves,
          params
        );
        if (fetchedLive) {
          liveFetchedSources.push(sourceKey);
        } else {
          cachedFallbackSources.push(sourceKey);
        }
      } catch (err: unknown) {
        const errMessage = err instanceof Error ? err.message : 'Timeout/Rede indisponível';
        this.registry.markSyncFailureFallback(
          sourceKey,
          `Falha ao consultar fonte externa (${errMessage}). Preservado último snapshot válido em cache.`
        );
        cachedFallbackSources.push(sourceKey);
      }
    }

    return {
      syncedAt: nowIso,
      snapshots: this.registry.listSnapshots(params?.internalRunsCount ?? 0),
      liveFetchedSources,
      cachedFallbackSources,
    };
  }

  private async syncSingleSource(
    sourceKey: ReferenceSourceKey,
    existing: ReferenceSnapshotRecord,
    nowIso: string,
    advisoryCache: ReturnType<ReferenceRegistry['loadSyncedAdvisoryCache']>,
    discoveredCves: Set<string>,
    params?: {
      sonarServerUrl?: string;
      sonarToken?: string;
      internalRunsCount?: number;
      sbomPackages?: Array<{
        name: string;
        ecosystem: SbomComponentRecord['ecosystem'];
        version: string;
      }>;
    }
  ): Promise<boolean> {
    switch (sourceKey) {
      case 'CISA_KEV':
        await this.syncCisaKevSource(existing, nowIso, advisoryCache);
        return true;
      case 'OSV_DEV':
        await this.syncOsvDevSource(existing, nowIso, advisoryCache, discoveredCves, params?.sbomPackages);
        return true;
      case 'NVD_NIST':
        await this.syncNvdNistSource(existing, nowIso, advisoryCache, discoveredCves);
        return true;
      case 'FIRST_EPSS':
        await this.syncFirstEpssSource(existing, nowIso, advisoryCache, discoveredCves);
        return true;
      case 'MQR_BRIDGE_CLOUD':
        await this.syncMqrBridgeCloudSource(existing, nowIso);
        return true;
      case 'MQR_BRIDGE_SERVER':
        await this.syncMqrBridgeServerSource(existing, nowIso, params?.sonarServerUrl, params?.sonarToken);
        return true;
      case 'INTERNAL_HISTORY':
        this.persistFreshSnapshot(existing, nowIso, {
          recordsCount: params?.internalRunsCount ?? existing.recordsCount,
        });
        return true;
      case 'OWASP_BENCHMARK':
      case 'MITRE_CWE':
      case 'PUBLIC_REPOS_VERSIONED':
        return this.syncOptionalPublicSource(sourceKey, existing, nowIso);
      default:
        this.persistCachedSnapshotFallback(existing, nowIso);
        return false;
    }
  }

  private async syncCisaKevSource(
    existing: ReferenceSnapshotRecord,
    nowIso: string,
    advisoryCache: ReturnType<ReferenceRegistry['loadSyncedAdvisoryCache']>
  ): Promise<void> {
    const { json: kevData, etag } = await fetchJsonWithHeaders(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      undefined,
      5000
    );
    const vulns = Array.isArray(kevData.vulnerabilities)
      ? (kevData.vulnerabilities as Array<{ cveID?: unknown }>)
      : [];
    const kevIds: string[] = vulns
      .map((v) => String(v?.cveID || '').trim())
      .filter((id: string) => /^CVE-\d{4}-\d+$/i.test(id));

    advisoryCache.kevCveIds = Array.from(new Set(kevIds));
    advisoryCache.updatedAt = nowIso;
    this.registry.saveSyncedAdvisoryCache(advisoryCache);

    this.persistFreshSnapshot(existing, nowIso, {
      version: String(kevData.catalogVersion || existing.version),
      etag: etag || existing.etag || null,
      recordsCount: vulns.length || existing.recordsCount,
      payloadSummary: {
        ...existing.payloadSummary,
        dateReleased: kevData.dateReleased || nowIso,
        catalogTitle: kevData.title || 'CISA KEV Catalog',
        vulnerabilitiesCount: vulns.length,
        indexedKevCveIdsCount: advisoryCache.kevCveIds.length,
      },
    });
  }

  private async syncOsvDevSource(
    existing: ReferenceSnapshotRecord,
    nowIso: string,
    advisoryCache: ReturnType<ReferenceRegistry['loadSyncedAdvisoryCache']>,
    discoveredCves: Set<string>,
    sbomPackages?: Array<{
      name: string;
      ecosystem: SbomComponentRecord['ecosystem'];
      version: string;
    }>
  ): Promise<void> {
    const queryTargets = (sbomPackages || [])
      .map((pkg) => ({
        pkg,
        osvEco: mapEcosystemToOsv(pkg.ecosystem),
      }))
      .filter((x) => x.osvEco && x.pkg.version && x.pkg.version !== '0.0.0')
      .slice(0, 25);

    const fallbackProbe = [
      { pkg: { name: 'lodash', ecosystem: 'npm' as const, version: '4.17.20' }, osvEco: 'npm' },
      { pkg: { name: 'jsonwebtoken', ecosystem: 'npm' as const, version: '8.5.1' }, osvEco: 'npm' },
    ];
    const batchList = queryTargets.length > 0 ? queryTargets : fallbackProbe;

    const { json: batchResp, etag } = await fetchJsonWithHeaders(
      'https://api.osv.dev/v1/querybatch',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: batchList.map((item) => ({
            package: { name: item.pkg.name, ecosystem: item.osvEco },
            version: item.pkg.version,
          })),
        }),
      },
      5000
    );

    const results = Array.isArray(batchResp.results)
      ? (batchResp.results as Array<{
          vulns?: Array<{
            id?: unknown;
            aliases?: unknown;
            summary?: unknown;
            details?: unknown;
            database_specific?: { cwe_ids?: unknown };
          }>;
        }>)
      : [];
    const newEntries: SyncedAdvisoryCacheEntry[] = [];
    results.forEach((resItem, idx: number) => {
      const target = batchList[idx]?.pkg;
      if (!target) return;
      const vulns = Array.isArray(resItem?.vulns) ? resItem.vulns : [];
      for (const v of vulns) {
        newEntries.push(this.mapOsvVulnToCacheEntry(v, target, advisoryCache, discoveredCves, nowIso));
      }
    });

    if (newEntries.length > 0) {
      const merged = [...advisoryCache.advisories.filter((a) => a.source !== 'OSV.dev'), ...newEntries];
      advisoryCache.advisories = merged.slice(-300);
      advisoryCache.updatedAt = nowIso;
      this.registry.saveSyncedAdvisoryCache(advisoryCache);
    }

    this.persistFreshSnapshot(existing, nowIso, {
      etag: etag || existing.etag || null,
      recordsCount: newEntries.length > 0 ? newEntries.length : existing.recordsCount,
      payloadSummary: {
        ...existing.payloadSummary,
        queriedPackagesCount: batchList.length,
        advisoriesReturned: newEntries.length,
        usedProjectSbom: queryTargets.length > 0,
      },
    });
  }

  private mapOsvVulnToCacheEntry(
    v: {
      id?: unknown;
      aliases?: unknown;
      summary?: unknown;
      details?: unknown;
      database_specific?: { cwe_ids?: unknown };
    },
    target: { name: string; version: string; ecosystem: SbomComponentRecord['ecosystem'] },
    advisoryCache: ReturnType<ReferenceRegistry['loadSyncedAdvisoryCache']>,
    discoveredCves: Set<string>,
    nowIso: string
  ): SyncedAdvisoryCacheEntry {
    const idStr = String(v?.id || '');
    const aliases: string[] = Array.isArray(v?.aliases) ? (v.aliases as string[]) : [];
    const cve = [idStr, ...aliases].find((a) => /^CVE-\d{4}-\d+$/i.test(a)) || null;
    const ghsa = [idStr, ...aliases].find((a) => /^GHSA-/i.test(a)) || (idStr.startsWith('GHSA-') ? idStr : null);
    if (cve) discoveredCves.add(cve);

    return {
      source: 'OSV.dev',
      ecosystem: target.ecosystem,
      packageName: target.name,
      affectedVersionRange: `== ${target.version}`,
      fixedVersion: null,
      cveId: cve,
      ghsaId: ghsa,
      cweIds: Array.isArray(v?.database_specific?.cwe_ids)
        ? (v.database_specific.cwe_ids as string[])
        : [],
      cvssScore: null,
      epssScore: null,
      epssPercentile: null,
      cisaKev: cve ? advisoryCache.kevCveIds.includes(cve) : false,
      summary: String(v?.summary || v?.details || `OSV advisory ${idStr}`).slice(0, 300),
      syncedAt: nowIso,
    };
  }

  private async syncNvdNistSource(
    existing: ReferenceSnapshotRecord,
    nowIso: string,
    advisoryCache: ReturnType<ReferenceRegistry['loadSyncedAdvisoryCache']>,
    discoveredCves: Set<string>
  ): Promise<void> {
    const targetCves = Array.from(discoveredCves).slice(0, 5);
    const nvdUrl =
      targetCves.length > 0
        ? `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(targetCves[0]!)}`
        : 'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=5';
    const headers: Record<string, string> = {};
    if (process.env.NVD_API_KEY) {
      headers['apiKey'] = process.env.NVD_API_KEY;
    }
    const { json: nvdData, etag } = await fetchJsonWithHeaders(nvdUrl, { headers }, 5500);
    const vulnerabilities = Array.isArray(nvdData.vulnerabilities)
      ? (nvdData.vulnerabilities as Array<{
          cve?: {
            id?: string;
            metrics?: {
              cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
              cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
            };
            descriptions?: Array<{ lang?: string; value?: string }>;
            weaknesses?: Array<{ description?: Array<{ value?: string }> }>;
          };
        }>)
      : [];
    for (const item of vulnerabilities) {
      this.ingestNvdVulnItem(item.cve, advisoryCache, discoveredCves);
    }
    advisoryCache.updatedAt = nowIso;
    this.registry.saveSyncedAdvisoryCache(advisoryCache);

    this.persistFreshSnapshot(existing, nowIso, {
      etag: etag || existing.etag || null,
      recordsCount: Number(nvdData.totalResults || vulnerabilities.length || existing.recordsCount),
      payloadSummary: {
        ...existing.payloadSummary,
        nvdTotalResults: nvdData.totalResults ?? vulnerabilities.length,
        cachedCvesCount: Object.keys(advisoryCache.nvdByCve).length,
      },
    });
  }

  private extractNvdCvssScore(metrics?: {
    cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
    cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
  }): number | null {
    const v31 = metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore;
    if (typeof v31 === 'number') return v31;
    const v30 = metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore;
    return typeof v30 === 'number' ? v30 : null;
  }

  private extractNvdCweIds(
    weaknesses?: Array<{ description?: Array<{ value?: string }> }>
  ): string[] {
    const cweIds: string[] = [];
    for (const w of weaknesses || []) {
      for (const wd of w?.description || []) {
        if (typeof wd?.value === 'string' && wd.value.startsWith('CWE-')) {
          cweIds.push(wd.value);
        }
      }
    }
    return cweIds;
  }

  private ingestNvdVulnItem(
    cveObj:
      | {
          id?: string;
          metrics?: {
            cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
            cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
          };
          descriptions?: Array<{ lang?: string; value?: string }>;
          weaknesses?: Array<{ description?: Array<{ value?: string }> }>;
        }
      | undefined,
    advisoryCache: ReturnType<ReferenceRegistry['loadSyncedAdvisoryCache']>,
    discoveredCves: Set<string>
  ): void {
    const cveId = String(cveObj?.id || '');
    if (!cveId) return;
    discoveredCves.add(cveId);
    const desc = cveObj?.descriptions?.find((d) => d.lang === 'en')?.value || '';
    advisoryCache.nvdByCve[cveId] = {
      cvssScore: this.extractNvdCvssScore(cveObj?.metrics),
      summary: String(desc).slice(0, 300),
      cweIds: this.extractNvdCweIds(cveObj?.weaknesses),
    };
  }

  private async syncFirstEpssSource(
    existing: ReferenceSnapshotRecord,
    nowIso: string,
    advisoryCache: ReturnType<ReferenceRegistry['loadSyncedAdvisoryCache']>,
    discoveredCves: Set<string>
  ): Promise<void> {
    const queryCves =
      discoveredCves.size > 0
        ? Array.from(discoveredCves).slice(0, 20)
        : ['CVE-2021-23337', 'CVE-2022-23529', 'CVE-2021-44228'];
    const { json: epssData, etag } = await fetchJsonWithHeaders(
      `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(queryCves.join(','))}`,
      undefined,
      4500
    );
    const rows = Array.isArray(epssData.data)
      ? (epssData.data as Array<{ cve?: string; epss?: string; percentile?: string }>)
      : [];
    for (const row of rows) {
      if (row?.cve) {
        advisoryCache.epssByCve[String(row.cve)] = {
          epss: Number.parseFloat(row.epss || '0'),
          percentile: Number.parseFloat(row.percentile || '0'),
        };
      }
    }
    advisoryCache.updatedAt = nowIso;
    this.registry.saveSyncedAdvisoryCache(advisoryCache);

    this.persistFreshSnapshot(existing, nowIso, {
      version: String(epssData['model-version'] || existing.version),
      etag: etag || existing.etag || null,
      recordsCount: Math.max(existing.recordsCount, rows.length),
      payloadSummary: {
        ...existing.payloadSummary,
        queriedCvesCount: queryCves.length,
        sampleScores: rows.slice(0, 5),
      },
    });
  }

  private async syncMqrBridgeCloudSource(
    existing: ReferenceSnapshotRecord,
    nowIso: string
  ): Promise<void> {
    const { json: scData, etag } = await fetchJsonWithHeaders(
      'https://sonarcloud.io/api/rules/search?ps=10&languages=ts',
      undefined,
      4500
    );
    const rules = Array.isArray(scData.rules)
      ? (scData.rules as Array<{ key?: unknown }>).map((r) => String(r.key))
      : existing.rulesIncluded;
    this.persistFreshSnapshot(existing, nowIso, {
      etag: etag || existing.etag || null,
      recordsCount: Number(scData.total || rules.length || existing.recordsCount),
      rulesIncluded: rules.length > 0 ? rules : existing.rulesIncluded,
      payloadSummary: {
        ...existing.payloadSummary,
        totalTypeScriptRules: scData.total ?? null,
      },
    });
  }

  private async syncMqrBridgeServerSource(
    existing: ReferenceSnapshotRecord,
    nowIso: string,
    sonarServerUrl?: string,
    sonarToken?: string
  ): Promise<void> {
    const baseServer = stripTrailingSlashes(sonarServerUrl || 'http://127.0.0.1:9000');
    const headers: Record<string, string> = {};
    if (sonarToken) {
      headers['Authorization'] = `Basic ${Buffer.from(`${sonarToken}:`).toString('base64')}`;
    }
    const { json: statusData, etag } = await fetchJsonWithHeaders(
      `${baseServer}/api/system/status`,
      { headers },
      2500,
      true
    );
    this.persistFreshSnapshot(existing, nowIso, {
      version: String(statusData.version || existing.version),
      originUrl: sonarServerUrl || existing.originUrl,
      etag: etag || existing.etag || null,
      payloadSummary: {
        ...existing.payloadSummary,
        serverStatus: statusData.status || 'UP',
      },
    });
  }

  private async syncOptionalPublicSource(
    sourceKey: 'OWASP_BENCHMARK' | 'MITRE_CWE' | 'PUBLIC_REPOS_VERSIONED',
    existing: ReferenceSnapshotRecord,
    nowIso: string
  ): Promise<boolean> {
    try {
      if (sourceKey === 'OWASP_BENCHMARK') {
        const { json: owaspData, etag } = await fetchJsonWithHeaders(
          'https://api.github.com/repos/OWASP-Benchmark/BenchmarkJava/releases/latest',
          { headers: { 'User-Agent': 'WinHood-Reference-Synchronizer/3.0', Accept: 'application/vnd.github+json' } },
          3500
        );
        this.persistFreshSnapshot(existing, nowIso, {
          version: String(owaspData.tag_name || existing.version),
          etag: etag || existing.etag || null,
          payloadSummary: {
            ...existing.payloadSummary,
            latestReleaseTag: owaspData.tag_name || existing.version,
            publishedAt: owaspData.published_at || nowIso,
          },
        });
      } else if (sourceKey === 'MITRE_CWE') {
        const { json: cweData, etag } = await fetchJsonWithHeaders(
          'https://cwe-api.mitre.org/api/v1/cwe/version',
          { headers: { 'User-Agent': 'WinHood-Reference-Synchronizer/3.0', Accept: 'application/json' } },
          3500
        );
        this.persistFreshSnapshot(existing, nowIso, {
          version: String(cweData.cwe_version || existing.version),
          etag: etag || existing.etag || null,
          payloadSummary: {
            ...existing.payloadSummary,
            cweReleaseDate: cweData.cwe_release_date || nowIso.slice(0, 10),
            totalWeaknesses: cweData.total_weaknesses || existing.recordsCount,
          },
        });
      } else {
        const { json: repoData, etag } = await fetchJsonWithHeaders(
          'https://api.github.com/repos/OWASP/NodeGoat',
          { headers: { 'User-Agent': 'WinHood-Reference-Synchronizer/3.0', Accept: 'application/vnd.github+json' } },
          3500
        );
        this.persistFreshSnapshot(existing, nowIso, {
          etag: etag || existing.etag || null,
          payloadSummary: {
            ...existing.payloadSummary,
            verifiedDefaultBranch: repoData.default_branch || 'master',
            lastPushedAt: repoData.pushed_at || nowIso,
            starsCount: repoData.stargazers_count ?? null,
          },
        });
      }
      return true;
    } catch {
      this.persistCachedSnapshotFallback(existing, nowIso);
      return false;
    }
  }

  private persistFreshSnapshot(
    existing: ReferenceSnapshotRecord,
    nowIso: string,
    patch: Partial<ReferenceSnapshotRecord>
  ): void {
    const updatedBase: ReferenceSnapshotRecord = {
      ...existing,
      ...patch,
      fetchedAt: nowIso,
      freshnessStatus: 'FRESH',
      isOfflineFallback: false,
      lastError: null,
    };
    const sha256 = crypto.createHash('sha256').update(JSON.stringify(updatedBase), 'utf8').digest('hex');
    this.registry.saveSnapshot({ ...updatedBase, sha256 });
  }

  private persistCachedSnapshotFallback(existing: ReferenceSnapshotRecord, nowIso: string): void {
    const updatedBase: ReferenceSnapshotRecord = {
      ...existing,
      fetchedAt: nowIso,
      freshnessStatus: 'CACHED_VALID',
      isOfflineFallback: true,
      lastError: null,
    };
    const sha256 = crypto.createHash('sha256').update(JSON.stringify(updatedBase), 'utf8').digest('hex');
    this.registry.saveSnapshot({ ...updatedBase, sha256 });
  }
}
