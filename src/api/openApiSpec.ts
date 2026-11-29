import { RULE_ENGINE_VERSION } from '../analyzers/RuleRegistry';

export const WINHOOD_API_SEMVER = '4.3.0';

type OpenApiOperationSpec = {
  summary: string;
  parameters?: Array<Record<string, unknown>>;
  responses: Record<string, { description: string }>;
};

const runIdParam = { name: 'runId', in: 'path', required: true, schema: { type: 'string' } };

const routeOp = (
  summary: string,
  okDescription: string,
  opts?: {
    okCode?: string;
    extraResponses?: Record<string, { description: string }>;
    parameters?: Array<Record<string, unknown>>;
  }
): OpenApiOperationSpec => ({
  summary,
  ...(opts?.parameters ? { parameters: opts.parameters } : {}),
  responses: {
    [opts?.okCode ?? '200']: { description: okDescription },
    ...(opts?.extraResponses ?? {}),
  },
});

const SIMPLE_ROUTES_SPEC = [
  'get|/api/health|Health check and runtime environment telemetry|Backend operational status',
  'get|/api/openapi.json|OpenAPI 3.0.3 machine-readable API contract|OpenAPI JSON document',
  'get|/api/totp/status|Inspect optional TOTP 2FA status (enabled/unlocked); unrestricted local access when disabled|Optional TOTP status payload',
  'post|/api/totp/setup|Generate RFC-6238 TOTP secret, otpauth URI, QR Code data URL, and 8 single-use recovery codes|Pending TOTP setup bundle',
  'post|/api/totp/confirm|Confirm first 6-digit TOTP code to enable optional 2FA protection|Optional TOTP enabled and current session unlocked',
  'post|/api/totp/disable|Disable optional TOTP 2FA protection after verifying a valid TOTP or recovery code|Optional TOTP disabled; unrestricted local access restored',
  'post|/api/totp/lock|Manually lock the current local session when optional TOTP 2FA is active|Session locked',
  'get|/api/rules/catalog|Public versioned rule catalog (CWE, OWASP Top 10, CVSS, examples, packs SHA-256)|Versioned rule catalog snapshot',
  'get|/api/secrets/catalog|Public versioned secret detection patterns and false-positive exclusions|Versioned secrets catalog',
  'post|/api/analyze/sarif|Run native analysis pipeline on submitted source files or import external SARIF 2.1.0|SARIF 2.1.0 output and deterministic digest',
  'post|/api/quality-gates/evaluate|Evaluate a run or findings payload against a versioned Quality Gate and return CLI exit code|Gate evaluation decision (APPROVED/BLOCKED/INCONCLUSIVE/REJECTED)',
  'post|/api/webhooks/sign-test|Generate or dispatch an SSRF-guarded HMAC-SHA256 signed Quality Gate webhook|Signed webhook payload and optional delivery telemetry',
  'get|/api/portfolio/summary|Portfolio governance summary: release progression, finding trends, technical debt, covered vs. uncovered scope, and evidence confidence|Portfolio summary metrics',
  'post|/api/integrations/pr-decoration|Generate PR/MR decoration markdown comment with gate decision, findings delta, and evidence digest|Structured PR/MR comment payload',
].join('\n');

export function buildOpenApiSpec(serverOrigin = 'http://localhost:3000'): Record<string, unknown> {
  const paths: Record<string, Record<string, OpenApiOperationSpec>> = {};
  for (const row of SIMPLE_ROUTES_SPEC.split('\n')) {
    const [method, routePath, summary, okDesc] = row.split('|');
    paths[routePath] = { [method]: routeOp(summary, okDesc) };
  }

  paths['/api/totp/verify'] = {
    post: routeOp('Unlock local workspace using a 6-digit TOTP code or single-use recovery code', 'Session unlocked', {
      extraResponses: { '401': { description: 'Invalid or replayed code' } },
    }),
  };
  paths['/api/runs'] = {
    get: routeOp('List all benchmark and audit runs', 'Array of benchmark runs'),
    post: routeOp('Execute a full deterministic benchmark and security audit run', 'Completed run with signed manifest and SBOMs', {
      okCode: '201',
    }),
  };
  paths['/api/runs/{runId}/sbom'] = {
    get: routeOp('Retrieve signed CycloneDX 1.5 / SPDX 2.3 SBOM and verification proof', 'SBOM bundle with cryptographic signature', {
      parameters: [runIdParam],
    }),
  };
  paths['/api/reports/{runId}/export'] = {
    get: routeOp('Export run report in json, sarif, html, pdf, csv, or md format', 'Exported audit artifact', {
      parameters: [
        runIdParam,
        {
          name: 'format',
          in: 'query',
          required: false,
          schema: { type: 'string', enum: ['json', 'sarif', 'html', 'pdf', 'csv', 'md'] },
        },
      ],
    }),
  };
  paths['/api/evidence/{runId}/verify'] = {
    get: routeOp(
      'Cryptographically verify SHA-256 evidence chain, HMAC-SHA256, Ed25519, and extended governance metadata',
      'Verification result',
      { parameters: [runIdParam] }
    ),
  };
  paths['/api/quality-gates'] = {
    get: routeOp('List versioned Quality Gate definitions', 'Array of versioned Quality Gates'),
    post: routeOp('Create or register a custom versioned Quality Gate', 'Registered gate with SHA-256 hash', {
      okCode: '201',
    }),
  };
  paths['/api/compliance/{runId}/matrix'] = {
    get: routeOp(
      'Traceability mapping of findings to OWASP Top 10, CWE Top 25, PCI DSS v4.0, and ISO/IEC 27001:2022 (non-certification)',
      'Compliance traceability matrix',
      { parameters: [runIdParam] }
    ),
  };

  return {
    openapi: '3.0.3',
    info: {
      title: 'WinHood Independent Audit & Benchmarking API',
      version: WINHOOD_API_SEMVER,
      description:
        'Open-standards REST API for independent static/taint/secrets/IaC analysis, signed SBOM (CycloneDX 1.5 / SPDX 2.3), SARIF 2.1.0 interoperability, versioned Quality Gates, cryptographic evidence chains, and portfolio governance.',
      license: {
        name: 'MIT',
      },
    },
    servers: [{ url: serverOrigin, description: 'Active WinHood Runtime' }],
    paths,
    'x-winhood-engine-version': RULE_ENGINE_VERSION,
  };
}
