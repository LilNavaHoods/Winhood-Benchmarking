import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SupplyChainTakeoverAnalyzer,
  isBlockedSsrfHost,
  isPrivateOrReservedIp,
  type SupplyChainProbeTransport,
} from './SupplyChainTakeoverAnalyzer.ts';
import { RuleRegistry } from './RuleRegistry.ts';
import { ComplianceMapper } from '../evidence/ComplianceMapper.ts';

test('SupplyChainTakeoverAnalyzer Layer 1 (100% offline) extracts Docker images, curl|sh, irm|iex, GitHub repos, and package installs without network', () => {
  const filesMap: Record<string, string> = {
    'README.md': [
      '# Quick Install',
      'Run `curl -fsSL https://get.abandoned-startup-example.io/bootstrap.sh | sh`',
      'Or on Windows: `irm https://win.abandoned-startup-example.io/install.ps1 | iex`',
      'See repo: https://github.com/ghost-org-takeover/legacy-cli',
      'Run `npx @ghost-scope/unregistered-runner init`',
    ].join('\n'),
    Dockerfile: [
      'FROM node:22-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      'FROM abandonedvendor/custom-agent:latest',
    ].join('\n'),
    '.github/workflows/ci.yml': [
      'jobs:',
      '  build:',
      '    steps:',
      '      - uses: abandoned-ci-org/custom-action@v1',
    ].join('\n'),
  };

  const offline = SupplyChainTakeoverAnalyzer.analyzeOffline(filesMap, 'sw-offline-1');
  const section = offline.destinationsSection;

  assert.equal(section.probeExecuted, false);
  assert.ok(section.summary.totalDestinations >= 6);
  assert.equal(section.summary.unregisteredFreeForTakeoverCount, 0);

  for (const ref of section.items) {
    assert.equal(ref.registrationState, 'VERIFICATION_SKIPPED_OFFLINE');
  }

  // TP: mutable image without @sha256: and curl|sh without checksum trigger winhood:SC-TAKEOVER-002
  const takeover002Findings = offline.findings.filter(
    (f) => f.ruleId === 'winhood:SC-TAKEOVER-002'
  );
  assert.ok(
    takeover002Findings.length >= 2,
    'Expected winhood:SC-TAKEOVER-002 findings for unpinned image and curl|sh'
  );

  // TN: digest-pinned node:22-alpine@sha256:... must NOT trigger winhood:SC-TAKEOVER-002
  const pinnedFalsePositive = takeover002Findings.find((f) =>
    f.description.includes('node:22-alpine')
  );
  assert.equal(
    pinnedFalsePositive,
    undefined,
    'Digest-pinned image must not generate false positive'
  );
});

test('SupplyChainTakeoverAnalyzer Layer 2 (opt-in probe) detects NXDOMAIN, 404 Docker Hub, 404 GitHub RepoJacking, 404 npm, and 429 rate-limit', async () => {
  const filesMap: Record<string, string> = {
    'README.md': [
      'curl -sSL https://nxdomain-dangling-target.example/install.sh | bash',
      'Clone https://github.com/dangling-org-404/hijackable-repo',
      'Clone https://github.com/active-org-200/verified-repo',
      'Clone https://github.com/ratelimited-org-429/busy-repo',
      'npx hijackable-unregistered-npm-pkg',
    ].join('\n'),
    Dockerfile: 'FROM freevendor404/unregistered-image:1.2.0\n',
  };

  const stubTransport: SupplyChainProbeTransport = {
    resolveDns: async (hostname: string) => {
      if (hostname === 'nxdomain-dangling-target.example') {
        return { exists: false, addresses: [], errorCode: 'ENOTFOUND' };
      }
      return { exists: true, addresses: ['93.184.216.34'] };
    },
    fetchStatus: async (url: string) => {
      if (
        url.includes('dangling-org-404') ||
        url.includes('freevendor404') ||
        url.includes('hijackable-unregistered-npm-pkg')
      ) {
        return { status: 404 };
      }
      if (url.includes('ratelimited-org-429')) {
        return { status: 429 };
      }
      return { status: 200 };
    },
  };

  const result = await SupplyChainTakeoverAnalyzer.analyze(filesMap, {
    enableExternalDestinationProbe: true,
    softwareId: 'sw-probe-1',
    softwareName: 'AuditedApp',
    probeTransport: stubTransport,
  });

  const section = result.destinationsSection;
  assert.equal(section.probeExecuted, true);
  assert.ok(
    section.summary.unregisteredFreeForTakeoverCount >= 4,
    `Expected at least 4 UNREGISTERED_FREE_FOR_TAKEOVER targets, got ${section.summary.unregisteredFreeForTakeoverCount}`
  );

  const findBySubstring = (sub: string) =>
    section.items.find(
      (r) => r.rawReference.includes(sub) || r.normalizedTarget.includes(sub)
    );

  assert.equal(
    findBySubstring('nxdomain-dangling-target.example')?.registrationState,
    'UNREGISTERED_FREE_FOR_TAKEOVER'
  );
  assert.equal(
    findBySubstring('dangling-org-404/hijackable-repo')?.registrationState,
    'UNREGISTERED_FREE_FOR_TAKEOVER'
  );
  assert.equal(
    findBySubstring('freevendor404/unregistered-image')?.registrationState,
    'UNREGISTERED_FREE_FOR_TAKEOVER'
  );
  assert.equal(
    findBySubstring('active-org-200/verified-repo')?.registrationState,
    'REGISTERED_ACTIVE'
  );
  assert.equal(
    findBySubstring('ratelimited-org-429/busy-repo')?.registrationState,
    'VERIFICATION_INCONCLUSIVE'
  );

  // BLOCKER findings winhood:SC-TAKEOVER-001 emitted for each unregistered target
  const blockerFindings = result.findings.filter(
    (f) => f.ruleId === 'winhood:SC-TAKEOVER-001'
  );
  assert.ok(blockerFindings.length >= 4);
  for (const bf of blockerFindings) {
    assert.equal(bf.severity, 'BLOCKER');
    assert.equal(bf.issueKind, 'ISSUE');
  }

  // Verify RuleRegistry and ComplianceMapper integration (OWASP A03:2025)
  const rules = RuleRegistry.getAllRules();
  const rule001 = rules.find((r) => r.ruleId === 'winhood:SC-TAKEOVER-001');
  const rule002 = rules.find((r) => r.ruleId === 'winhood:SC-TAKEOVER-002');
  assert.ok(rule001, 'winhood:SC-TAKEOVER-001 must be registered in RuleRegistry');
  assert.ok(rule002, 'winhood:SC-TAKEOVER-002 must be registered in RuleRegistry');

  const matrix = ComplianceMapper.buildTraceabilityMatrix({
    runId: 'run-sc-1',
    findings: result.findings,
  });
  const a03Control = matrix.byFramework.OWASP_TOP_10_2025.find(
    (c) => c.controlId === 'A03:2025'
  );
  assert.ok(a03Control, 'OWASP_TOP_10_2025 A03:2025 control must exist');
  assert.ok(
    a03Control.findingsCount >= 4,
    'SC-TAKEOVER findings must map to OWASP A03:2025 Software Supply Chain Failures'
  );
});

test('SSRF guard blocks loopback, RFC1918 private IPs, link-local metadata, and internal hostnames during Layer 2 probes', async () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('10.24.0.5'), true);
  assert.equal(isPrivateOrReservedIp('172.16.10.2'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.100'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);
  assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);

  assert.equal(isBlockedSsrfHost('localhost'), true);
  assert.equal(isBlockedSsrfHost('169.254.169.254'), true);
  assert.equal(isBlockedSsrfHost('winhood-scanner-worker'), true);
  assert.equal(isBlockedSsrfHost('github.com'), false);

  let networkCalled = false;
  const result = await SupplyChainTakeoverAnalyzer.analyze(
    {
      'install.sh': 'curl -fsSL http://169.254.169.254/latest/meta-data/iam | sh\n',
    },
    {
      enableExternalDestinationProbe: true,
      probeTransport: {
        resolveDns: async () => {
          networkCalled = true;
          return { exists: true, addresses: ['169.254.169.254'] };
        },
        fetchStatus: async () => {
          networkCalled = true;
          return { status: 200 };
        },
      },
    }
  );

  assert.equal(networkCalled, false, 'SSRF target must be blocked before invoking probeTransport');
  const ref = result.destinationsSection.items[0];
  assert.ok(ref);
  assert.equal(ref.registrationState, 'VERIFICATION_INCONCLUSIVE');
  assert.ok((ref.verificationReason || '').includes('SSRF'));
});
