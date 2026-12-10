import {
  buildPackMetadata,
  createRuleSpec,
  matchesFormats,
  scanLines,
  type ExecutableRuleSpec,
  type RulePackBundle,
} from './rulepackEngine';
import type { CleanCodeAttribute, IssueKind, PluginSupportedLanguage, SoftwareQualityImpact, SupportedAstLanguage } from '../types';
import type { SeverityLevel } from '../../types/benchmark';

const PACK_ID = 'winhood-pack-iac-cloud-ci';

function hasHardcodedDockerEnvSecret(line: string): boolean {
  const upper = line.toUpperCase();
  const isEnvOrArg =
    upper.startsWith('ENV ') || upper.startsWith('ENV\t') || upper.startsWith('ARG ') || upper.startsWith('ARG\t');
  if (!isEnvOrArg) return false;
  const rest = line.slice(3).trim();
  const eqIdx = rest.indexOf('=');
  const spIdx = rest.search(/[ \t]/);
  let key: string;
  let val: string;
  if (eqIdx > 0 && (spIdx < 0 || eqIdx < spIdx)) {
    key = rest.slice(0, eqIdx).trim();
    val = rest.slice(eqIdx + 1).trim();
  } else if (spIdx > 0) {
    key = rest.slice(0, spIdx).trim();
    val = rest.slice(spIdx + 1).trim();
  } else {
    return false;
  }
  if (!val || !/^[A-Za-z0-9_]+$/.test(key)) return false;
  return /(?:SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN)$/i.test(key);
}

function hasUnquotedAnsibleShellJinja(line: string): boolean {
  if (!/(?:ansible\.builtin\.)?shell\s*:/i.test(line)) return false;
  const openIdx = line.indexOf('{{');
  if (openIdx < 0) return false;
  const closeIdx = line.indexOf('}}', openIdx + 2);
  if (closeIdx <= openIdx + 2) return false;
  return !/\|\s*quote\b/.test(line);
}

interface IacRuleInput {
  id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  issueKind: IssueKind;
  cwe: string;
  owasp2025: string[];
  cleanCodeAttribute?: CleanCodeAttribute;
  impacts?: SoftwareQualityImpact[];
  tags: string[];
  formats: PluginSupportedLanguage[];
  effortMinutes: number;
  remediation: string;
  evidenceRequirement: string;
  sampleFilePath: string;
  positiveExamples: string[];
  negativeExamples: string[];
  evaluate: ExecutableRuleSpec['evaluate'];
}

function iacRule(cfg: IacRuleInput): ExecutableRuleSpec {
  const mappedSeverity =
    cfg.severity === 'BLOCKER' ? 'BLOCKER' : cfg.severity === 'CRITICAL' || cfg.severity === 'HIGH' ? 'HIGH' : 'MEDIUM';
  const langs: SupportedAstLanguage[] = ['Other'];
  return createRuleSpec({
    ruleId: `wh-iac:${cfg.id}`,
    packId: PACK_ID,
    title: cfg.title,
    description: cfg.description,
    category: 'IAC',
    severity: cfg.severity,
    cwe: cfg.cwe,
    owaspTop10: cfg.owasp2025[0] || 'A02:2025',
    issueKind: cfg.issueKind,
    cleanCodeAttribute: cfg.cleanCodeAttribute || 'TRUSTWORTHY',
    impacts: cfg.impacts || [{ softwareQuality: 'SECURITY', severity: mappedSeverity }],
    standards: {
      owasp2025: cfg.owasp2025,
      nistSsdf: ['PW.4'],
      disaStig: ['V-242414'],
    },
    tags: [
      'security',
      'iac',
      ...(cfg.issueKind === 'SECURITY_HOTSPOT' ? ['hotspot'] : []),
      ...cfg.tags,
    ],
    languages: langs,
    requiresAst: false,
    effortMinutes: cfg.effortMinutes,
    remediation: cfg.remediation,
    evidenceRequirement: cfg.evidenceRequirement,
    positiveExamples: cfg.positiveExamples,
    negativeExamples: cfg.negativeExamples,
    sampleFilePath: cfg.sampleFilePath,
    appliesTo: matchesFormats(cfg.formats),
    evaluate: cfg.evaluate,
  });
}

export const IAC_CLOUD_CI_SPECS: ExecutableRuleSpec[] = [
  // --- Dockerfile (7 rules) ---
  iacRule({
    id: 'IAC-001',
    title: 'Dockerfile base image uses mutable :latest tag',
    description: 'Using FROM with :latest introduces non-deterministic builds and unvetted supply-chain changes.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-829',
    owasp2025: ['A03:2025'],
    tags: ['docker', 'supply-chain'],
    formats: ['Dockerfile'],
    effortMinutes: 10,
    remediation: 'Pin base images to an immutable version tag and SHA-256 digest.',
    evidenceRequirement: 'Dockerfile, line number, and FROM :latest instruction.',
    sampleFilePath: 'Dockerfile',
    positiveExamples: ['FROM node:latest\nUSER 1001\nCMD ["node", "server.js"]'],
    negativeExamples: ['FROM node:22.21.1-bookworm-slim\nUSER 1001\nCMD ["node", "server.js"]'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^FROM\s+[^\s]+:latest(?:\s|$)/i.test(t)),
  }),
  iacRule({
    id: 'IAC-002',
    title: 'Dockerfile lacks a non-root USER instruction in final stage',
    description: 'Containers running without a non-root USER execute as UID 0, increasing container breakout impact.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-250',
    owasp2025: ['A02:2025'],
    tags: ['docker', 'least-privilege'],
    formats: ['Dockerfile'],
    effortMinutes: 15,
    remediation: 'Add a dedicated non-root user (e.g. USER 1001:1001) before CMD/ENTRYPOINT.',
    evidenceRequirement: 'Dockerfile final stage missing non-root USER instruction.',
    sampleFilePath: 'Dockerfile',
    positiveExamples: ['FROM node:22.21.1-slim\nWORKDIR /app\nCMD ["node", "index.js"]'],
    negativeExamples: ['FROM node:22.21.1-slim\nWORKDIR /app\nUSER 1001\nCMD ["node", "index.js"]'],
    evaluate: (ctx) => {
      const fromIndices: number[] = [];
      let lastUserLine = -1;
      let lastUserIsRoot = false;
      ctx.lines.forEach((raw, idx) => {
        const t = raw.trim();
        if (/^FROM\s+/i.test(t)) fromIndices.push(idx);
        const u = t.match(/^USER\s+([^\s#]+)/i);
        if (u) {
          lastUserLine = idx;
          lastUserIsRoot = /^(?:root|0)(?::(?:root|0))?$/i.test(u[1] || '');
        }
      });
      if (fromIndices.length === 0) return [];
      const lastFrom = fromIndices[fromIndices.length - 1]!;
      if (lastUserLine < lastFrom || lastUserIsRoot) {
        return [{ lineNumber: lastFrom + 1, endLineNumber: lastFrom + 1, snippet: (ctx.lines[lastFrom] || '').trim() }];
      }
      return [];
    },
  }),
  iacRule({
    id: 'IAC-003',
    title: 'Dockerfile ADD instruction fetches remote URL without integrity check',
    description: 'Using ADD with remote HTTP/HTTPS URLs downloads unverified artifacts and may auto-extract archives unexpectedly.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-494',
    owasp2025: ['A08:2025'],
    tags: ['docker', 'supply-chain'],
    formats: ['Dockerfile'],
    effortMinutes: 15,
    remediation: 'Use RUN curl -fsSL with explicit sha256sum verification or COPY from a verified build stage.',
    evidenceRequirement: 'Dockerfile, line number, and ADD http(s):// directive.',
    sampleFilePath: 'Dockerfile',
    positiveExamples: ['FROM alpine:3.21\nADD https://downloads.example.org/app.tar.gz /app/\nUSER 1001'],
    negativeExamples: ['FROM alpine:3.21\nCOPY ./dist /app/\nUSER 1001'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^ADD\s+(?:--[^\s]+\s+)*https?:\/\//i.test(t)),
  }),
  iacRule({
    id: 'IAC-004',
    title: 'Dockerfile grants world-writable permissions via chmod 777',
    description: 'Granting chmod 777 or a+rwx inside container layers allows any user or compromised process to modify executables.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-732',
    owasp2025: ['A02:2025'],
    tags: ['docker', 'permissions'],
    formats: ['Dockerfile'],
    effortMinutes: 10,
    remediation: 'Apply least-privilege permissions (0755 for directories/executables, 0644/0600 for data files).',
    evidenceRequirement: 'Dockerfile, line number, and chmod 777 command.',
    sampleFilePath: 'Dockerfile',
    positiveExamples: ['FROM node:22.21.1-slim\nRUN chmod -R 777 /app\nUSER 1001'],
    negativeExamples: ['FROM node:22.21.1-slim\nRUN chmod -R 755 /app\nUSER 1001'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^RUN\b.*\bchmod\b.*(?:\b0?777\b|\ba\+rwx\b|\bo\+w\b)/i.test(t)),
  }),
  iacRule({
    id: 'IAC-005',
    title: 'Hardcoded secret or password declared in Dockerfile ENV or ARG',
    description: 'Secrets passed via ENV or ARG are persisted in container image metadata and layer history.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-798',
    owasp2025: ['A04:2025'],
    tags: ['docker', 'secrets'],
    formats: ['Dockerfile'],
    effortMinutes: 20,
    remediation: 'Mount runtime secrets via BuildKit --mount=type=secret or orchestrator secret volumes.',
    evidenceRequirement: 'Dockerfile, line number, and ENV/ARG secret assignment.',
    sampleFilePath: 'Dockerfile',
    positiveExamples: ['FROM node:22.21.1-slim\nENV DB_PASSWORD=SuperSecretProdValue99\nUSER 1001'],
    negativeExamples: ['FROM node:22.21.1-slim\nENV NODE_ENV=production\nUSER 1001'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => hasHardcodedDockerEnvSecret(t) && !/replace-with-|placeholder|changeme|example/i.test(t),
        { redactSecrets: true }
      ),
  }),
  iacRule({
    id: 'IAC-006',
    title: 'Dockerfile executes unverified remote script via curl/wget piped to shell',
    description: 'Piping remote downloads directly into sh/bash without checksum verification enables supply-chain RCE.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-829',
    owasp2025: ['A03:2025'],
    tags: ['docker', 'supply-chain'],
    formats: ['Dockerfile'],
    effortMinutes: 20,
    remediation: 'Download the release artifact to a file, verify its SHA-256 checksum, then execute or install.',
    evidenceRequirement: 'Dockerfile, line number, and curl|sh or wget|bash pipeline.',
    sampleFilePath: 'Dockerfile',
    positiveExamples: ['FROM debian:12-slim\nRUN curl -fsSL https://get.tool.io/install.sh | bash\nUSER 1001'],
    negativeExamples: ['FROM debian:12-slim\nRUN apt-get update && apt-get install -y --no-install-recommends ca-certificates\nUSER 1001'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /^RUN\b.*(?:curl|wget)\b[^|\n]+\|\s*(?:sh|bash|zsh)\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-007',
    title: 'Dockerfile disables HEALTHCHECK or exposes service port without HEALTHCHECK',
    description: 'Explicitly disabling HEALTHCHECK or exposing network service ports without health probing impedes container resilience.',
    severity: 'LOW',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-693',
    owasp2025: ['A02:2025'],
    cleanCodeAttribute: 'COMPLETE',
    impacts: [{ softwareQuality: 'RELIABILITY', severity: 'LOW' }],
    tags: ['docker', 'reliability'],
    formats: ['Dockerfile'],
    effortMinutes: 10,
    remediation: 'Define a lightweight HEALTHCHECK instruction verifying service readiness.',
    evidenceRequirement: 'Dockerfile with HEALTHCHECK NONE or EXPOSE without HEALTHCHECK.',
    sampleFilePath: 'Dockerfile',
    positiveExamples: ['FROM node:22.21.1-slim\nEXPOSE 3000\nUSER 1001\nCMD ["node", "server.js"]'],
    negativeExamples: ['FROM node:22.21.1-slim\nEXPOSE 3000\nHEALTHCHECK CMD wget -qO- http://127.0.0.1:3000/health || exit 1\nUSER 1001'],
    evaluate: (ctx) => {
      const noneHit = scanLines(ctx, (t) => /^HEALTHCHECK\s+NONE\b/i.test(t));
      if (noneHit.length > 0) return noneHit;
      const exposeIdx = ctx.lines.findIndex((l) => /^EXPOSE\s+\d+/i.test(l.trim()));
      const hasHealthcheck = ctx.lines.some((l) => /^HEALTHCHECK\s+(?!NONE\b)/i.test(l.trim()));
      if (exposeIdx >= 0 && !hasHealthcheck) {
        return [{ lineNumber: exposeIdx + 1, endLineNumber: exposeIdx + 1, snippet: (ctx.lines[exposeIdx] || '').trim() }];
      }
      return [];
    },
  }),

  // --- Kubernetes / Helm (8 rules) ---
  iacRule({
    id: 'IAC-008',
    title: 'Kubernetes container configured with privileged: true',
    description: 'Privileged containers share host kernel capabilities and can trivially escape container isolation.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-250',
    owasp2025: ['A02:2025'],
    tags: ['kubernetes', 'helm', 'privilege-escalation'],
    formats: ['Kubernetes', 'Helm'],
    effortMinutes: 25,
    remediation: 'Set securityContext.privileged: false and drop all unnecessary Linux capabilities.',
    evidenceRequirement: 'Kubernetes manifest, line number, and privileged: true field.',
    sampleFilePath: 'k8s/deploy.yaml',
    positiveExamples: ['apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          securityContext:\n            privileged: true'],
    negativeExamples: ['apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          securityContext:\n            privileged: false'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^privileged\s*:\s*true\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-009',
    title: 'Kubernetes container configured to run as root (runAsUser: 0)',
    description: 'Running pods as UID 0 violates container least privilege and increases host compromise risk.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-250',
    owasp2025: ['A02:2025'],
    tags: ['kubernetes', 'helm', 'root'],
    formats: ['Kubernetes', 'Helm'],
    effortMinutes: 20,
    remediation: 'Set runAsNonRoot: true and assign a non-zero UID such as runAsUser: 1001.',
    evidenceRequirement: 'Kubernetes manifest, line number, and runAsUser: 0 directive.',
    sampleFilePath: 'k8s/pod.yaml',
    positiveExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: api\n      securityContext:\n        runAsUser: 0'],
    negativeExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: api\n      securityContext:\n        runAsNonRoot: true\n        runAsUser: 1001'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^runAsUser\s*:\s*0\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-010',
    title: 'Kubernetes container allows privilege escalation (allowPrivilegeEscalation: true)',
    description: 'Allowing privilege escalation permits child processes to gain additional capabilities via setuid binaries.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-269',
    owasp2025: ['A02:2025'],
    tags: ['kubernetes', 'helm'],
    formats: ['Kubernetes', 'Helm'],
    effortMinutes: 15,
    remediation: 'Set securityContext.allowPrivilegeEscalation: false.',
    evidenceRequirement: 'Kubernetes manifest, line number, and allowPrivilegeEscalation: true.',
    sampleFilePath: 'k8s/service.yaml',
    positiveExamples: ['apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          securityContext:\n            allowPrivilegeEscalation: true'],
    negativeExamples: ['apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          securityContext:\n            allowPrivilegeEscalation: false'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^allowPrivilegeEscalation\s*:\s*true\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-011',
    title: 'Kubernetes Pod shares host namespace (hostNetwork, hostPID, or hostIPC)',
    description: 'Sharing host network, PID, or IPC namespaces breaks pod isolation and exposes node processes and sockets.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-284',
    owasp2025: ['A02:2025'],
    tags: ['kubernetes', 'helm', 'namespace'],
    formats: ['Kubernetes', 'Helm'],
    effortMinutes: 25,
    remediation: 'Set hostNetwork: false, hostPID: false, and hostIPC: false.',
    evidenceRequirement: 'Kubernetes manifest, line number, and hostNetwork/hostPID/hostIPC: true.',
    sampleFilePath: 'k8s/hostpod.yaml',
    positiveExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n    - name: agent'],
    negativeExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: false\n  containers:\n    - name: agent'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-012',
    title: 'Kubernetes container mounts writable root filesystem (readOnlyRootFilesystem: false)',
    description: 'Allowing writes to the container root filesystem enables attackers to drop malware or tamper with binaries.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-732',
    owasp2025: ['A02:2025'],
    tags: ['kubernetes', 'helm', 'filesystem'],
    formats: ['Kubernetes', 'Helm'],
    effortMinutes: 15,
    remediation: 'Set readOnlyRootFilesystem: true and mount emptyDir volumes for ephemeral /tmp paths.',
    evidenceRequirement: 'Kubernetes manifest, line number, and readOnlyRootFilesystem: false.',
    sampleFilePath: 'k8s/worker.yaml',
    positiveExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: worker\n      securityContext:\n        readOnlyRootFilesystem: false'],
    negativeExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: worker\n      securityContext:\n        readOnlyRootFilesystem: true'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^readOnlyRootFilesystem\s*:\s*false\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-013',
    title: 'Kubernetes container defines resources.requests without resources.limits',
    description: 'Omitting CPU/memory limits when configuring container resources enables noisy-neighbor DoS and node OOM kills.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-770',
    owasp2025: ['A02:2025'],
    cleanCodeAttribute: 'EFFICIENT',
    impacts: [{ softwareQuality: 'RELIABILITY', severity: 'MEDIUM' }],
    tags: ['kubernetes', 'helm', 'resources'],
    formats: ['Kubernetes', 'Helm'],
    effortMinutes: 15,
    remediation: 'Configure both resources.requests and resources.limits (cpu and memory) on every container.',
    evidenceRequirement: 'Kubernetes manifest with resources.requests block missing limits.',
    sampleFilePath: 'k8s/api.yaml',
    positiveExamples: ['apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          resources:\n            requests:\n              memory: "256Mi"'],
    negativeExamples: ['apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          resources:\n            requests:\n              memory: "256Mi"\n            limits:\n              memory: "512Mi"'],
    evaluate: (ctx) => {
      const reqIdx = ctx.lines.findIndex((l) => /^\s*requests\s*:/.test(l));
      if (reqIdx < 0) return [];
      if (ctx.lines.some((l) => /^\s*limits\s*:/.test(l))) return [];
      return [{ lineNumber: reqIdx + 1, endLineNumber: reqIdx + 1, snippet: (ctx.lines[reqIdx] || '').trim() }];
    },
  }),
  iacRule({
    id: 'IAC-014',
    title: 'Kubernetes Pod mounts host Docker socket (/var/run/docker.sock)',
    description: 'Mounting /var/run/docker.sock gives container workloads root-equivalent control over the host container runtime.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-250',
    owasp2025: ['A02:2025'],
    tags: ['kubernetes', 'docker-socket'],
    formats: ['Kubernetes', 'Helm'],
    effortMinutes: 30,
    remediation: 'Remove docker.sock hostPath mounts and use rootless build tools (Kaniko/Buildah).',
    evidenceRequirement: 'Kubernetes manifest, line number, and /var/run/docker.sock volume mount.',
    sampleFilePath: 'k8s/builder.yaml',
    positiveExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  volumes:\n    - name: dockersock\n      hostPath:\n        path: /var/run/docker.sock'],
    negativeExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  volumes:\n    - name: work\n      emptyDir: {}'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\/var\/run\/docker\.sock\b/.test(t)),
  }),
  iacRule({
    id: 'IAC-015',
    title: 'Kubernetes container adds dangerous Linux capabilities (SYS_ADMIN / NET_ADMIN / ALL)',
    description: 'Adding SYS_ADMIN, NET_ADMIN, or ALL Linux capabilities enables kernel manipulation and container escape.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-250',
    owasp2025: ['A02:2025'],
    tags: ['kubernetes', 'capabilities'],
    formats: ['Kubernetes', 'Helm'],
    effortMinutes: 20,
    remediation: 'Drop ALL capabilities (drop: ["ALL"]) and avoid granting SYS_ADMIN/NET_ADMIN.',
    evidenceRequirement: 'Kubernetes manifest, line number, and capabilities.add entry.',
    sampleFilePath: 'k8s/netpod.yaml',
    positiveExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: net\n      securityContext:\n        capabilities:\n          add: ["SYS_ADMIN"]'],
    negativeExamples: ['apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: net\n      securityContext:\n        capabilities:\n          drop: ["ALL"]'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /add\s*:\s*\[[^\]]*['"]?(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)['"]?/i.test(t)),
  }),

  // --- Terraform / CloudFormation / Ansible (9 rules) ---
  iacRule({
    id: 'IAC-016',
    title: 'Terraform Security Group exposes administrative port (22/3389/5432/3306) to 0.0.0.0/0',
    description: 'Opening SSH, RDP, PostgreSQL, or MySQL ports to the public Internet invites brute-force and lateral movement.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-284',
    owasp2025: ['A02:2025'],
    tags: ['terraform', 'network', 'firewall'],
    formats: ['Terraform'],
    effortMinutes: 20,
    remediation: 'Restrict ingress cidr_blocks to corporate VPN/bastion CIDR ranges or use Session Manager.',
    evidenceRequirement: 'Terraform file, line number, and 0.0.0.0/0 rule on sensitive port.',
    sampleFilePath: 'infra/sg.tf',
    positiveExamples: ['resource "aws_security_group" "ssh" {\n  ingress { from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"] }\n}'],
    negativeExamples: ['resource "aws_security_group" "ssh" {\n  ingress { from_port = 22\n    to_port = 22\n    cidr_blocks = ["10.0.0.0/16"] }\n}'],
    evaluate: (ctx) => {
      if (!/\b(?:from_port|to_port)\s*=\s*(?:22|3389|5432|3306|6379|27017)\b/.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /0\.0\.0\.0\/0|::\/0/.test(t));
    },
  }),
  iacRule({
    id: 'IAC-017',
    title: 'Terraform S3 bucket configured with public ACL (public-read / public-read-write)',
    description: 'Assigning public-read or public-read-write ACL exposes bucket contents to unauthorized internet access.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-284',
    owasp2025: ['A01:2025'],
    tags: ['terraform', 's3', 'storage'],
    formats: ['Terraform'],
    effortMinutes: 15,
    remediation: 'Set acl = "private" and enable aws_s3_bucket_public_access_block.',
    evidenceRequirement: 'Terraform file, line number, and public S3 ACL.',
    sampleFilePath: 'infra/s3.tf',
    positiveExamples: ['resource "aws_s3_bucket_acl" "data" {\n  acl = "public-read"\n}'],
    negativeExamples: ['resource "aws_s3_bucket_acl" "data" {\n  acl = "private"\n}'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\bacl\s*=\s*"public-read(?:-write)?"/i.test(t)),
  }),
  iacRule({
    id: 'IAC-018',
    title: 'Terraform storage or database encryption explicitly disabled',
    description: 'Setting encrypted = false or storage_encrypted = false stores sensitive data in cleartext at rest.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-311',
    owasp2025: ['A04:2025'],
    tags: ['terraform', 'encryption'],
    formats: ['Terraform'],
    effortMinutes: 20,
    remediation: 'Enable encryption at rest (encrypted = true / storage_encrypted = true) with KMS keys.',
    evidenceRequirement: 'Terraform file, line number, and disabled encryption attribute.',
    sampleFilePath: 'infra/ebs.tf',
    positiveExamples: ['resource "aws_ebs_volume" "vol" {\n  encrypted = false\n}'],
    negativeExamples: ['resource "aws_ebs_volume" "vol" {\n  encrypted = true\n}'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\b(?:storage_encrypted|encrypted)\s*=\s*false\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-019',
    title: 'IAM policy grants wildcard administrative privileges (Action: "*" and Resource: "*")',
    description: 'Wildcard IAM statements violate least privilege and allow full cloud account takeover upon credential compromise.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-269',
    owasp2025: ['A01:2025'],
    tags: ['terraform', 'cloudformation', 'iam'],
    formats: ['Terraform', 'CloudFormation', 'JSON', 'YAML'],
    effortMinutes: 30,
    remediation: 'Scope IAM Action and Resource ARNs strictly to the minimal operations required.',
    evidenceRequirement: 'IaC policy file with wildcard Action and Resource.',
    sampleFilePath: 'infra/iam.tf',
    positiveExamples: ['resource "aws_iam_policy" "admin" {\n  policy = jsonencode({ Statement = [{ Action = "*", Resource = "*", Effect = "Allow" }] })\n}'],
    negativeExamples: ['resource "aws_iam_policy" "reader" {\n  policy = jsonencode({ Statement = [{ Action = ["s3:GetObject"], Resource = "arn:aws:s3:::app-bucket/*", Effect = "Allow" }] })\n}'],
    evaluate: (ctx) => {
      const hasActionStar = /["']?Action["']?\s*[:=]\s*(?:\[\s*)?["']\*["']/i.test(ctx.content);
      const hasResourceStar = /["']?Resource["']?\s*[:=]\s*(?:\[\s*)?["']\*["']/i.test(ctx.content);
      if (!hasActionStar || !hasResourceStar) return [];
      const idx = ctx.lines.findIndex((l) => /["']?Action["']?\s*[:=]\s*(?:\[\s*)?["']\*["']/i.test(l));
      return [{ lineNumber: Math.max(1, idx + 1), endLineNumber: Math.max(1, idx + 1), snippet: (ctx.lines[Math.max(0, idx)] || '').trim() }];
    },
  }),
  iacRule({
    id: 'IAC-020',
    title: 'Database instance (RDS) configured as publicly accessible',
    description: 'Exposing managed relational databases directly to public networks dramatically increases data breach surface.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-284',
    owasp2025: ['A02:2025'],
    tags: ['terraform', 'cloudformation', 'rds'],
    formats: ['Terraform', 'CloudFormation'],
    effortMinutes: 20,
    remediation: 'Set publicly_accessible = false / PubliclyAccessible: false and place RDS in private subnets.',
    evidenceRequirement: 'IaC file, line number, and publicly_accessible / PubliclyAccessible = true.',
    sampleFilePath: 'infra/rds.tf',
    positiveExamples: ['resource "aws_db_instance" "prod" {\n  publicly_accessible = true\n}'],
    negativeExamples: ['resource "aws_db_instance" "prod" {\n  publicly_accessible = false\n}'],
    evaluate: (ctx) => scanLines(ctx, (t) => /\b(?:publicly_accessible\s*=\s*true|PubliclyAccessible\s*:\s*true)\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-021',
    title: 'Ansible task disables TLS certificate validation (validate_certs: no)',
    description: 'Disabling validate_certs in Ansible uri/get_url tasks exposes deployments to MITM payload tampering.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-295',
    owasp2025: ['A04:2025'],
    tags: ['ansible', 'tls'],
    formats: ['Ansible'],
    effortMinutes: 15,
    remediation: 'Set validate_certs: yes and install internal root CA certificates on target hosts.',
    evidenceRequirement: 'Ansible playbook, line number, and validate_certs: no/false.',
    sampleFilePath: 'ansible/playbook.yml',
    positiveExamples: ['- hosts: web\n  tasks:\n    - name: Fetch release\n      ansible.builtin.get_url:\n        url: https://releases.example.org/app.tgz\n        validate_certs: no'],
    negativeExamples: ['- hosts: web\n  tasks:\n    - name: Fetch release\n      ansible.builtin.get_url:\n        url: https://releases.example.org/app.tgz\n        validate_certs: yes'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^validate_certs\s*:\s*(?:no|false)\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-022',
    title: 'Ansible privileged shell task with unquoted Jinja variable interpolation',
    description: 'Running Ansible shell tasks with become: yes and unquoted {{ var }} enables command injection on managed nodes.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    tags: ['ansible', 'shell'],
    formats: ['Ansible'],
    effortMinutes: 20,
    remediation: 'Use declarative Ansible modules or apply the | quote Jinja filter to shell variables.',
    evidenceRequirement: 'Ansible playbook with become: yes and unquoted shell interpolation.',
    sampleFilePath: 'ansible/deploy.playbook.yml',
    positiveExamples: ['- hosts: all\n  become: yes\n  tasks:\n    - name: Restart service\n      ansible.builtin.shell: systemctl restart {{ svc_name }}'],
    negativeExamples: ['- hosts: all\n  become: yes\n  tasks:\n    - name: Restart service\n      ansible.builtin.shell: systemctl restart {{ svc_name | quote }}'],
    evaluate: (ctx) => {
      if (!/\bbecome\s*:\s*(?:yes|true)\b/i.test(ctx.content)) return [];
      return scanLines(ctx, hasUnquotedAnsibleShellJinja);
    },
  }),
  iacRule({
    id: 'IAC-023',
    title: 'CloudFormation SecurityGroupIngress opens port to 0.0.0.0/0',
    description: 'CloudFormation ingress rules using CidrIp: 0.0.0.0/0 on administrative ports expose instances to the public Internet.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-284',
    owasp2025: ['A02:2025'],
    tags: ['cloudformation', 'network'],
    formats: ['CloudFormation'],
    effortMinutes: 20,
    remediation: 'Restrict CidrIp to trusted internal VPC/VPN CIDR blocks.',
    evidenceRequirement: 'CloudFormation template, line number, and CidrIp: 0.0.0.0/0.',
    sampleFilePath: 'infra/network.cfn.yaml',
    positiveExamples: ['AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  AdminSG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      SecurityGroupIngress:\n        - FromPort: 22\n          CidrIp: 0.0.0.0/0'],
    negativeExamples: ['AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  AdminSG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      SecurityGroupIngress:\n        - FromPort: 22\n          CidrIp: 10.10.0.0/16'],
    evaluate: (ctx) => scanLines(ctx, (t) => /CidrIp\s*:\s*['"]?0\.0\.0\.0\/0['"]?/i.test(t)),
  }),
  iacRule({
    id: 'IAC-024',
    title: 'Terraform resource enables force_destroy = true or disables deletion protection',
    description: 'Enabling force_destroy = true or deletion_protection = false on persistent storage risks catastrophic data loss.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-693',
    owasp2025: ['A02:2025'],
    cleanCodeAttribute: 'COMPLETE',
    impacts: [{ softwareQuality: 'RELIABILITY', severity: 'MEDIUM' }],
    tags: ['terraform', 'resilience'],
    formats: ['Terraform'],
    effortMinutes: 10,
    remediation: 'Set force_destroy = false and deletion_protection = true on production stateful resources.',
    evidenceRequirement: 'Terraform file, line number, and force_destroy/deletion_protection setting.',
    sampleFilePath: 'infra/state.tf',
    positiveExamples: ['resource "aws_s3_bucket" "audit_logs" {\n  force_destroy = true\n}'],
    negativeExamples: ['resource "aws_s3_bucket" "audit_logs" {\n  force_destroy = false\n}'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\b(?:force_destroy\s*=\s*true|deletion_protection\s*=\s*false)\b/i.test(t)),
  }),

  // --- GitHub Actions / GitLab CI (6 rules) ---
  iacRule({
    id: 'IAC-025',
    title: 'GitHub Actions workflow grants permissions: write-all',
    description: 'Granting write-all to GITHUB_TOKEN gives every job full write permissions across repository contents, packages, and deployments.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-250',
    owasp2025: ['A03:2025'],
    tags: ['github-actions', 'ci-cd', 'least-privilege'],
    formats: ['GitHubActions'],
    effortMinutes: 15,
    remediation: 'Declare permissions: { contents: read } at workflow level and grant minimal scopes per job.',
    evidenceRequirement: 'Workflow YAML, line number, and permissions: write-all.',
    sampleFilePath: '.github/workflows/ci.yml',
    positiveExamples: ['on: [push]\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest'],
    negativeExamples: ['on: [push]\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest'],
    evaluate: (ctx) => scanLines(ctx, (t) => /^permissions\s*:\s*write-all\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-026',
    title: 'GitHub Actions pull_request_target checks out untrusted PR head code',
    description: 'Checking out github.event.pull_request.head.sha inside a pull_request_target workflow executes untrusted fork code with repository write secrets.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-94',
    owasp2025: ['A03:2025'],
    tags: ['github-actions', 'ci-cd', 'pwn-request'],
    formats: ['GitHubActions'],
    effortMinutes: 30,
    remediation: 'Use pull_request trigger for untrusted code builds or avoid checking out PR head refs inside pull_request_target.',
    evidenceRequirement: 'Workflow YAML combining pull_request_target with PR head ref checkout.',
    sampleFilePath: '.github/workflows/pr.yml',
    positiveExamples: ['on:\n  pull_request_target:\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}'],
    negativeExamples: ['on:\n  pull_request:\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'],
    evaluate: (ctx) => {
      if (!/\bpull_request_target\b/.test(ctx.content)) return [];
      return scanLines(ctx, (t) => /ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\./i.test(t));
    },
  }),
  iacRule({
    id: 'IAC-027',
    title: 'GitHub Actions step uses third-party action without 40-char commit SHA pin',
    description: 'Referencing remote actions via mutable tags (@v4, @main) exposes CI pipelines to upstream tag-hijacking attacks.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-829',
    owasp2025: ['A03:2025'],
    tags: ['github-actions', 'ci-cd', 'supply-chain'],
    formats: ['GitHubActions'],
    effortMinutes: 10,
    remediation: 'Pin every remote action to its full 40-character hexadecimal commit SHA.',
    evidenceRequirement: 'Workflow YAML, line number, and unpinned uses: directive.',
    sampleFilePath: '.github/workflows/release.yml',
    positiveExamples: ['on: [push]\njobs:\n  build:\n    steps:\n      - uses: actions/setup-node@v4'],
    negativeExamples: ['on: [push]\njobs:\n  build:\n    steps:\n      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af # v4.1.0'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => {
        const m = t.match(/^(?:-\s*)?uses\s*:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^\s#]+)/);
        if (!m) return false;
        return !/^[0-9a-f]{40}$/i.test(m[2] || '');
      }),
  }),
  iacRule({
    id: 'IAC-028',
    title: 'GitHub Actions shell script injection via direct ${{ github.event.* }} interpolation',
    description: 'Interpolating attacker-controlled event metadata (issue.title, pull_request.body, comment.body) directly inside run: executes arbitrary shell commands.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-78',
    owasp2025: ['A05:2025'],
    tags: ['github-actions', 'ci-cd', 'injection'],
    formats: ['GitHubActions'],
    effortMinutes: 20,
    remediation: 'Bind ${{ github.event.* }} to an intermediate env: variable and quote "$VAR" in shell commands.',
    evidenceRequirement: 'Workflow YAML, line number, and run: step with direct event expression.',
    sampleFilePath: '.github/workflows/triage.yml',
    positiveExamples: ['on: [issues]\njobs:\n  label:\n    steps:\n      - run: echo "${{ github.event.issue.title }}"'],
    negativeExamples: ['on: [issues]\njobs:\n  label:\n    steps:\n      - env:\n          ISSUE_TITLE: ${{ github.event.issue.title }}\n        run: printf "%s" "$ISSUE_TITLE"'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /(?:^-\s*run\s*:|^run\s*:).*\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit)\./i.test(
            t
          )
      ),
  }),
  iacRule({
    id: 'IAC-029',
    title: 'GitLab CI uses unpinned :latest image or allow_failure: true on security job',
    description: 'Using :latest images or permitting security jobs to silently fail undermines CI/CD supply-chain gates.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-829',
    owasp2025: ['A03:2025'],
    tags: ['gitlab-ci', 'ci-cd', 'supply-chain'],
    formats: ['GitLabCI'],
    effortMinutes: 15,
    remediation: 'Pin container image versions/digests and enforce allow_failure: false on security scanning jobs.',
    evidenceRequirement: 'GitLab CI YAML, line number, and unpinned image or allow_failure: true.',
    sampleFilePath: '.gitlab-ci.yml',
    positiveExamples: ['image: node:latest\nsecurity_scan:\n  allow_failure: true\n  script:\n    - npm test'],
    negativeExamples: ['image: node:22.21.1-bookworm-slim\nsecurity_scan:\n  allow_failure: false\n  script:\n    - npm test'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /^image\s*:\s*[^\s]+:latest\b|^allow_failure\s*:\s*true\b/i.test(t)),
  }),
  iacRule({
    id: 'IAC-030',
    title: 'CI/CD pipeline prints secret or token variable directly to build logs',
    description: 'Echoing CI secrets (${{ secrets.* }} or $CI_JOB_TOKEN) risks leaking sensitive credentials into build artifacts and logs.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-532',
    owasp2025: ['A09:2025'],
    tags: ['ci-cd', 'secrets', 'logging'],
    formats: ['GitHubActions', 'GitLabCI'],
    effortMinutes: 15,
    remediation: 'Never print secrets to stdout/stderr; pass secrets directly via environment variables to authenticated tools.',
    evidenceRequirement: 'CI YAML, line number, and echo/printf command referencing secret variable.',
    sampleFilePath: '.github/workflows/deploy.yml',
    positiveExamples: ['on: [push]\njobs:\n  deploy:\n    steps:\n      - run: echo "${{ secrets.DEPLOY_TOKEN }}"'],
    negativeExamples: ['on: [push]\njobs:\n  deploy:\n    steps:\n      - run: echo "Deployment step started"'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:echo|printf)\b.*(?:\$\{\{\s*secrets\.|\$CI_JOB_TOKEN|\$NPM_TOKEN|\$AWS_SECRET_ACCESS_KEY)/i.test(t)
      ),
  }),
];

export const IAC_CLOUD_CI_PACK: RulePackBundle = {
  metadata: buildPackMetadata(PACK_ID, 'WinHood IaC, Cloud & CI/CD RulePack (30 Rules)', IAC_CLOUD_CI_SPECS),
  specs: IAC_CLOUD_CI_SPECS,
};
