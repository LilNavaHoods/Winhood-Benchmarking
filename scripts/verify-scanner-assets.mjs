#!/usr/bin/env node
/**
 * WinHood Benchmarking — Verificador Automatizado dos Assets Binários do Dockerfile.scanner-worker
 * Lê as versões pinadas em Dockerfile.scanner-worker e valida via HTTP HEAD (amd64 + arm64 + checksums)
 * que todos os URLs de release existem antes do build Docker (previne regressões 404 como osv-scanner).
 */
import fs from 'node:fs';
import path from 'node:path';

const rootDir = process.cwd();
const dockerfilePath = path.join(rootDir, 'Dockerfile.scanner-worker');
const content = fs.readFileSync(dockerfilePath, 'utf8');

const versions = {};
for (const m of content.matchAll(/^ARG\s+([A-Z0-9_]+)_VERSION=([^\s]+)/gm)) {
  versions[m[1]] = m[2];
}

const requiredArgs = ['GITLEAKS', 'OSV_SCANNER', 'SYFT', 'GRYPE', 'ESLINT', 'RUFF', 'BANDIT', 'SEMGREP'];
for (const key of requiredArgs) {
  if (!versions[key]) {
    console.error(`[verify-scanner-assets] FAIL: ARG ${key}_VERSION ausente em Dockerfile.scanner-worker`);
    process.exit(1);
  }
}

const checks = [
  // Gitleaks (amd64=x64, arm64=arm64)
  `https://github.com/gitleaks/gitleaks/releases/download/v${versions.GITLEAKS}/gitleaks_${versions.GITLEAKS}_linux_x64.tar.gz`,
  `https://github.com/gitleaks/gitleaks/releases/download/v${versions.GITLEAKS}/gitleaks_${versions.GITLEAKS}_linux_arm64.tar.gz`,
  `https://github.com/gitleaks/gitleaks/releases/download/v${versions.GITLEAKS}/gitleaks_${versions.GITLEAKS}_checksums.txt`,
  // OSV-Scanner (v2.x: osv-scanner_SHA256SUMS)
  `https://github.com/google/osv-scanner/releases/download/v${versions.OSV_SCANNER}/osv-scanner_linux_amd64`,
  `https://github.com/google/osv-scanner/releases/download/v${versions.OSV_SCANNER}/osv-scanner_linux_arm64`,
  `https://github.com/google/osv-scanner/releases/download/v${versions.OSV_SCANNER}/osv-scanner_SHA256SUMS`,
  // Syft
  `https://github.com/anchore/syft/releases/download/v${versions.SYFT}/syft_${versions.SYFT}_linux_amd64.tar.gz`,
  `https://github.com/anchore/syft/releases/download/v${versions.SYFT}/syft_${versions.SYFT}_linux_arm64.tar.gz`,
  `https://github.com/anchore/syft/releases/download/v${versions.SYFT}/syft_${versions.SYFT}_checksums.txt`,
  // Grype
  `https://github.com/anchore/grype/releases/download/v${versions.GRYPE}/grype_${versions.GRYPE}_linux_amd64.tar.gz`,
  `https://github.com/anchore/grype/releases/download/v${versions.GRYPE}/grype_${versions.GRYPE}_linux_arm64.tar.gz`,
  `https://github.com/anchore/grype/releases/download/v${versions.GRYPE}/grype_${versions.GRYPE}_checksums.txt`,
];

let failures = 0;
console.log('[verify-scanner-assets] Verificando 12 assets de release (amd64 + arm64 + checksums)...');
for (const url of checks) {
  try {
    const res = await fetch(url, { method: 'HEAD', redirect: 'follow', signal: AbortSignal.timeout(15_000) });
    if (res.ok) {
      console.log(`  PASS [${res.status}] ${url}`);
    } else {
      console.error(`  FAIL [${res.status}] ${url}`);
      failures += 1;
    }
  } catch (err) {
    console.error(`  FAIL [NETWORK] ${url}: ${err instanceof Error ? err.message : String(err)}`);
    failures += 1;
  }
}

if (failures > 0) {
  console.error(`[verify-scanner-assets] FALHOU: ${failures} asset(s) indisponível(is).`);
  process.exit(1);
}
console.log('[verify-scanner-assets] OK: Todos os 12 assets de release (amd64 + arm64 + SHA-256) verificados.');
