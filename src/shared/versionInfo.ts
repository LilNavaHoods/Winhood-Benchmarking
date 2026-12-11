/**
 * WinHood Benchmarking — Single Source of Truth for Platform, Engine, and Rule Catalog Versioning.
 * Browser-safe module (no Node-only imports) so both frontend UI and backend/report exporters share exact versions.
 */

export interface WinHoodVersionManifest {
  readonly platformVersion: string;
  readonly engineVersion: string;
  readonly ruleCatalogVersion: string;
  readonly schemaVersion: string;
  readonly releaseChannel: string;
}

export const WINHOOD_VERSION_MANIFEST: WinHoodVersionManifest = Object.freeze({
  platformVersion: '4.4.0',
  engineVersion: '4.4.0',
  ruleCatalogVersion: '5.0.0-m3',
  schemaVersion: 'winhood-audit-report/v4.4.0',
  releaseChannel: 'stable-local-first',
});

export const WINHOOD_CANONICAL_PLATFORM_VERSION = WINHOOD_VERSION_MANIFEST.platformVersion;
export const WINHOOD_CANONICAL_ENGINE_VERSION = WINHOOD_VERSION_MANIFEST.engineVersion;
export const WINHOOD_CANONICAL_RULE_CATALOG_VERSION = WINHOOD_VERSION_MANIFEST.ruleCatalogVersion;
