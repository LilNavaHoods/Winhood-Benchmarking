import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';
import type { NormalizedFinding } from '../types/benchmark';
import type {
  ForensicSupplyChainDestinationsSection,
  SupplyChainDestinationReference,
  SupplyChainExecutionRisk,
  SupplyChainRegistrationState,
} from '../types/forensic';

export interface SupplyChainProbeDnsResult {
  exists: boolean;
  addresses: string[];
  errorCode?: string;
}

export interface SupplyChainProbeHttpResult {
  status: number;
  errorCode?: string;
}

export interface SupplyChainProbeTransport {
  resolveDns: (hostname: string, timeoutMs: number) => Promise<SupplyChainProbeDnsResult>;
  fetchStatus: (url: string, timeoutMs: number) => Promise<SupplyChainProbeHttpResult>;
}

export interface SupplyChainAnalyzeOptions {
  enableExternalDestinationProbe?: boolean;
  softwareId?: string;
  softwareName?: string;
  probeTimeoutMs?: number;
  maxConcurrency?: number;
  probeTransport?: SupplyChainProbeTransport;
}

export interface SupplyChainTakeoverAnalysisResult {
  destinationsSection: ForensicSupplyChainDestinationsSection;
  findings: NormalizedFinding[];
}

const ELIGIBLE_FILE_REGEX =
  /(?:^|\/)(?:README[^/]*\.md|[^/]+\.md|Dockerfile[^/]*|[^/]*\.dockerfile|docker-compose[^/]*\.ya?ml|compose[^/]*\.ya?ml|\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|Makefile|[^/]+\.(?:sh|bash|ps1|bat|cmd)|package\.json|requirements[^/]*\.txt)$/i;

const KNOWN_REGISTRY_HOSTS = new Set<string>([
  'docker.io',
  'registry-1.docker.io',
  'hub.docker.com',
  'ghcr.io',
  'quay.io',
  'gcr.io',
  'mcr.microsoft.com',
  'public.ecr.aws',
]);

const BUILTIN_SAFE_NPX_OR_LOCAL_BINS = new Set<string>([
  'tsx',
  'tsc',
  'vite',
  'eslint',
  'prettier',
  'c8',
  'vitest',
  'jest',
  'playwright',
]);

function computeReferenceId(filePath: string, lineNumber: number, kind: string, normalizedTarget: string): string {
  const hash = crypto
    .createHash('sha256')
    .update(`${filePath}:${lineNumber}:${kind}:${normalizedTarget}`, 'utf8')
    .digest('hex')
    .slice(0, 12);
  return `sc-dest-${hash}`;
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  const [a = 0, b = 0] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return a === 100 && b >= 64 && b <= 127;
}

function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::' || lower.startsWith('fe80:')) return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('::ffff:')) {
    const mappedV4 = lower.slice('::ffff:'.length);
    if (net.isIP(mappedV4) === 4) return isPrivateIpv4(mappedV4);
  }
  return false;
}

export function isPrivateOrReservedIp(ipRaw: string): boolean {
  const ip = ipRaw.trim().replace(/^\[|\]$/g, '');
  const version = net.isIP(ip);
  if (version === 4) return isPrivateIpv4(ip);
  if (version === 6) return isPrivateIpv6(ip);
  return false;
}

export function isBlockedSsrfHost(hostRaw: string): boolean {
  const host = hostRaw.trim().toLowerCase().replace(/^\[|\]$/g, '').split(':')[0] || '';
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'host.docker.internal' ||
    host === 'winhood-scanner-worker' ||
    host === 'ollama' ||
    host === 'metadata.google.internal'
  ) {
    return true;
  }
  if (net.isIP(host) !== 0) {
    return isPrivateOrReservedIp(host);
  }
  return false;
}

function cleanInterpolatedDefault(raw: string): string {
  const trimmed = raw.trim().replace(/^['"`]|['"`]$/g, '');
  const envDefaultMatch = /^\$\{[A-Za-z0-9_]+:-([^}]+)\}$/.exec(trimmed);
  if (envDefaultMatch && envDefaultMatch[1]) {
    return envDefaultMatch[1].trim();
  }
  return trimmed;
}

function parseContainerImageSpec(rawSpec: string): {
  host: string;
  namespace: string;
  artifactName: string;
  hasDigest: boolean;
  isMutableTag: boolean;
  normalizedTarget: string;
} | null {
  const cleaned = cleanInterpolatedDefault(rawSpec);
  if (!cleaned || cleaned.startsWith('$') || cleaned === 'scratch') return null;

  const hasDigest = /@sha256:[0-9a-f]{64}/i.test(cleaned);
  const withoutDigest = cleaned.split('@')[0] || cleaned;
  const colonIdx = withoutDigest.lastIndexOf(':');
  const slashIdx = withoutDigest.lastIndexOf('/');
  const hasTag = colonIdx > slashIdx;
  const pathPart = hasTag ? withoutDigest.slice(0, colonIdx) : withoutDigest;
  const tagPart = hasTag ? withoutDigest.slice(colonIdx + 1) : 'latest';
  const isMutableTag = !hasDigest && (!hasTag || tagPart.toLowerCase() === 'latest');

  const segments = pathPart.split('/').filter(Boolean);
  if (segments.length === 0) return null;

  let host = 'docker.io';
  let namespace = 'library';
  let artifactName: string;

  if (segments.length === 1) {
    artifactName = segments[0]!;
  } else if (
    segments.length >= 2 &&
    (segments[0]!.includes('.') || segments[0]!.includes(':') || KNOWN_REGISTRY_HOSTS.has(segments[0]!))
  ) {
    host = segments[0]!;
    namespace = segments.length >= 3 ? segments.slice(1, -1).join('/') : 'library';
    artifactName = segments[segments.length - 1]!;
  } else {
    namespace = segments.slice(0, -1).join('/');
    artifactName = segments[segments.length - 1]!;
  }

  if (!/^[a-zA-Z0-9._-]+$/.test(artifactName)) return null;
  const normalizedTarget = `${host}/${namespace}/${artifactName}:${tagPart}${hasDigest ? '@sha256' : ''}`;
  return { host, namespace, artifactName, hasDigest, isMutableTag, normalizedTarget };
}

function collectDockerfileStageAliases(lines: string[]): Set<string> {
  const aliases = new Set<string>();
  for (const line of lines) {
    const match = /^\s*FROM\s+(?:--\S+\s+)?\S+\s+AS\s+([A-Za-z0-9._-]+)/i.exec(line);
    if (match && match[1]) {
      aliases.add(match[1].toLowerCase());
    }
  }
  return aliases;
}

function hasNearbyChecksumVerification(lines: string[], lineIndex: number): boolean {
  const start = Math.max(0, lineIndex - 1);
  const end = Math.min(lines.length - 1, lineIndex + 3);
  const windowText = lines.slice(start, end + 1).join('\n');
  return /\b(?:sha256sum\s+-c|shasum\s+-a\s+256|Get-FileHash| Verify-Checksum|--checksum|--sha256)\b/i.test(
    windowText
  );
}

function extractCommandFirstPositionalArg(line: string, cmdPrefixRegex: RegExp): string | null {
  const m = cmdPrefixRegex.exec(line);
  if (!m) return null;
  const remainder = line.slice(m.index + m[0].length).trim();
  const tokens = remainder.split(/\s+/);
  for (const tok of tokens) {
    if (!tok || tok.startsWith('#') || tok.startsWith(';') || tok.startsWith('|') || tok.startsWith('&')) {
      break;
    }
    if (tok.startsWith('-')) continue;
    return tok;
  }
  return null;
}

function collectCandidateImageTokensFromLine(line: string): string[] {
  const candidates: string[] = [];
  const fromMatch = /^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)/i.exec(line);
  if (fromMatch?.[1]) candidates.push(fromMatch[1]);

  const pullArg = extractCommandFirstPositionalArg(line, /\bdocker\s+pull\s+/i);
  if (pullArg) candidates.push(pullArg);

  const runArg = extractCommandFirstPositionalArg(line, /\bdocker\s+run\s+/i);
  if (runArg && (runArg.includes(':') || runArg.includes('/'))) candidates.push(runArg);

  const composeImgMatch = /^\s*image:\s*['"]?([^\s'"#]+)['"]?/i.exec(line);
  if (composeImgMatch?.[1]) candidates.push(composeImgMatch[1]);

  return candidates;
}

function extractContainerReferencesFromLine(
  filePath: string,
  line: string,
  lineNumber: number,
  stageAliases: Set<string>
): SupplyChainDestinationReference[] {
  const results: SupplyChainDestinationReference[] = [];
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return results;

  for (const raw of collectCandidateImageTokensFromLine(line)) {
    const rawCandidate = raw.trim();
    const baseName = rawCandidate.split(':')[0]!.toLowerCase();
    if (stageAliases.has(baseName)) continue;

    const parsed = parseContainerImageSpec(rawCandidate);
    if (!parsed) continue;

    const needsHotspot = !parsed.hasDigest;
    results.push({
      id: computeReferenceId(filePath, lineNumber, 'CONTAINER_IMAGE', parsed.normalizedTarget),
      kind: 'CONTAINER_IMAGE',
      rawReference: rawCandidate,
      normalizedTarget: parsed.normalizedTarget,
      host: parsed.host,
      namespace: parsed.namespace,
      artifactName: parsed.artifactName,
      filePath,
      lineNumber,
      snippet: trimmed.slice(0, 220),
      hasIntegrityDigest: parsed.hasDigest,
      executionRisk: 'PULLS_IMAGE',
      registrationState: 'VERIFICATION_SKIPPED_OFFLINE',
      remediation:
        'Fixar a imagem container por digest criptográfico imutável (@sha256:<64-hex>) e validar a existência oficial do namespace no registry.',
      ruleIdTriggered: needsHotspot ? 'winhood:SC-TAKEOVER-002' : null,
    });
    break;
  }

  return results;
}

function stripTrailingChars(value: string, chars: string): string {
  let end = value.length;
  while (end > 0 && chars.includes(value[end - 1] || '')) {
    end -= 1;
  }
  return value.slice(0, end);
}

function isPipedRemoteExecutionLine(line: string): boolean {
  const pipeIdx = line.indexOf('|');
  if (pipeIdx <= 0) return false;
  const left = line.slice(0, pipeIdx);
  const right = line.slice(pipeIdx + 1).trim();
  if (!/https?:\/\/[^\s|'"`]+/i.test(left)) return false;
  if (
    /\b(?:curl|wget)\b/i.test(left) &&
    /^(?:sudo[ \t]+)?(?:sh|bash|zsh|dash|python3?|node)\b/i.test(right)
  ) {
    return true;
  }
  return (
    /\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b/i.test(left) &&
    /^(?:iex|Invoke-Expression)\b/i.test(right)
  );
}

function parseUrlTargetDetails(rawUrl: string): {
  host: string;
  namespace: string;
  artifactName: string;
  isGitHubRepoUrl: boolean;
} | null {
  try {
    const cleaned = stripTrailingChars(rawUrl, ")'\"`,;");
    const parsed = new URL(cleaned);
    const host = parsed.hostname.toLowerCase();
    const segments = parsed.pathname.split('/').filter(Boolean);
    if (host === 'github.com' || host === 'raw.githubusercontent.com' || host === 'gitlab.com') {
      const namespace = segments[0] || 'unknown';
      const repoRaw = segments[1] || 'unknown';
      const artifactName = repoRaw.replace(/\.git$/i, '');
      return {
        host: host === 'raw.githubusercontent.com' ? 'github.com' : host,
        namespace,
        artifactName,
        isGitHubRepoUrl: host === 'github.com' || host === 'raw.githubusercontent.com',
      };
    }
    return {
      host,
      namespace: host,
      artifactName: segments[segments.length - 1] || 'root',
      isGitHubRepoUrl: false,
    };
  } catch {
    return null;
  }
}

function extractGhaOrGitCloneFromLine(
  filePath: string,
  line: string,
  trimmed: string,
  lineNumber: number
): { handledClone: boolean; refs: SupplyChainDestinationReference[] } {
  const refs: SupplyChainDestinationReference[] = [];
  const ghaUses = /^\s*(?:-\s*)?uses:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)@([^\s#]+)/.exec(line);
  if (ghaUses?.[1] && ghaUses[2]) {
    const [owner = 'unknown', repo = 'unknown'] = ghaUses[1].split('/');
    const refVal = ghaUses[2].trim();
    const isPinnedSha = /^[0-9a-f]{40}$/i.test(refVal);
    const normalizedTarget = `github.com/${owner}/${repo}@${refVal}`;
    refs.push({
      id: computeReferenceId(filePath, lineNumber, 'GIT_REPOSITORY_REF', normalizedTarget),
      kind: 'GIT_REPOSITORY_REF',
      rawReference: `${ghaUses[1]}@${refVal}`,
      normalizedTarget,
      host: 'github.com',
      namespace: owner,
      artifactName: repo,
      filePath,
      lineNumber,
      snippet: trimmed.slice(0, 220),
      hasIntegrityDigest: isPinnedSha,
      executionRisk: 'EXECUTES_CODE',
      registrationState: 'VERIFICATION_SKIPPED_OFFLINE',
      remediation:
        'Fixar a GitHub Action por hash SHA-1 completo de 40 caracteres e confirmar que a organização/repositório está ativo.',
      ruleIdTriggered: isPinnedSha ? null : 'winhood:SC-TAKEOVER-002',
    });
  }

  const cloneUrl = extractGitCloneUrl(line);
  if (cloneUrl) {
    const details = parseUrlTargetDetails(cloneUrl);
    if (details) {
      const normalizedTarget = `${details.host}/${details.namespace}/${details.artifactName}`;
      refs.push({
        id: computeReferenceId(filePath, lineNumber, 'GIT_REPOSITORY_REF', normalizedTarget),
        kind: 'GIT_REPOSITORY_REF',
        rawReference: cloneUrl,
        normalizedTarget,
        host: details.host,
        namespace: details.namespace,
        artifactName: details.artifactName,
        filePath,
        lineNumber,
        snippet: trimmed.slice(0, 220),
        hasIntegrityDigest: false,
        executionRisk: 'DOWNLOADS_ARTIFACT',
        registrationState: 'VERIFICATION_SKIPPED_OFFLINE',
        remediation:
          'Verificar que a organização e o repositório Git estão registrados e fazer checkout de commit SHA fixado.',
        ruleIdTriggered: null,
      });
    }
    return { handledClone: true, refs };
  }

  return { handledClone: false, refs };
}

function extractGitCloneUrl(line: string): string | null {
  const gitCloneMatch = /\bgit\s+clone\s+/i.exec(line);
  if (!gitCloneMatch) return null;
  const restTokens = line.slice(gitCloneMatch.index + gitCloneMatch[0].length).split(/\s+/);
  for (const token of restTokens) {
    if (!token || token.startsWith('--')) continue;
    const urlMatch = /^(https?:\/\/[^\s'"`)]+)/i.exec(token);
    return urlMatch?.[1] ?? null;
  }
  return null;
}

function extractGitRepoLinkFromLine(
  filePath: string,
  line: string,
  trimmed: string,
  lineNumber: number
): SupplyChainDestinationReference | null {
  const ghLinkMatch = /https?:\/\/(github\.com|gitlab\.com)\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/i.exec(line);
  if (!ghLinkMatch?.[1] || !ghLinkMatch[2] || !ghLinkMatch[3]) return null;
  const host = ghLinkMatch[1].toLowerCase();
  const namespace = ghLinkMatch[2];
  const artifactName = stripTrailingChars(ghLinkMatch[3].replace(/\.git$/i, ''), ")'\"`,;.:");
  if (namespace === 'orgs' || namespace === 'topics' || namespace === 'settings') return null;
  const normalizedTarget = `${host}/${namespace}/${artifactName}`;
  return {
    id: computeReferenceId(filePath, lineNumber, 'GIT_REPOSITORY_REF', normalizedTarget),
    kind: 'GIT_REPOSITORY_REF',
    rawReference: `https://${normalizedTarget}`,
    normalizedTarget,
    host,
    namespace,
    artifactName,
    filePath,
    lineNumber,
    snippet: trimmed.slice(0, 220),
    hasIntegrityDigest: false,
    executionRisk: 'REFERENCE_ONLY',
    registrationState: 'VERIFICATION_SKIPPED_OFFLINE',
    remediation:
      'Confirmar que a conta/organização e o repositório no GitHub/GitLab permanecem registrados para evitar RepoJacking.',
    ruleIdTriggered: null,
  };
}

function extractRemoteDownloadAndGitFromLine(
  filePath: string,
  lines: string[],
  lineIndex: number
): SupplyChainDestinationReference[] {
  const line = lines[lineIndex] || '';
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return [];
  const lineNumber = lineIndex + 1;

  const { handledClone, refs: results } = extractGhaOrGitCloneFromLine(
    filePath,
    line,
    trimmed,
    lineNumber
  );
  if (handledClone) return results;

  const isPipedExec = isPipedRemoteExecutionLine(line);

  const isDownloadCmd =
    isPipedExec ||
    (/\b(?:curl|wget|Invoke-WebRequest|iwr|irm)\b/i.test(line) && /https?:\/\/[^\s'"`)]+/i.test(line));

  if (isDownloadCmd) {
    const urlMatch = /(https?:\/\/[^\s'"`|)]+)/i.exec(line);
    const rawUrl = urlMatch?.[1] ? stripTrailingChars(urlMatch[1], ")'\"`,;") : undefined;
    const details = rawUrl ? parseUrlTargetDetails(rawUrl) : null;
    if (rawUrl && details) {
      const hasChecksum = !isPipedExec && hasNearbyChecksumVerification(lines, lineIndex);
      const executionRisk: SupplyChainExecutionRisk = isPipedExec
        ? 'EXECUTES_CODE'
        : 'DOWNLOADS_ARTIFACT';
      results.push({
        id: computeReferenceId(filePath, lineNumber, 'REMOTE_DOWNLOAD_EXEC', rawUrl),
        kind: 'REMOTE_DOWNLOAD_EXEC',
        rawReference: rawUrl,
        normalizedTarget: rawUrl,
        host: details.host,
        namespace: details.namespace,
        artifactName: details.artifactName,
        filePath,
        lineNumber,
        snippet: trimmed.slice(0, 220),
        hasIntegrityDigest: hasChecksum,
        executionRisk,
        registrationState: 'VERIFICATION_SKIPPED_OFFLINE',
        remediation:
          'Nunca encadear curl/irm direto em sh/iex; baixar o artefato em disco, verificar sha256sum -c e confirmar a titularidade do domínio/repositório.',
        ruleIdTriggered: hasChecksum ? null : 'winhood:SC-TAKEOVER-002',
      });
    }
    return results;
  }

  const repoRef = extractGitRepoLinkFromLine(filePath, line, trimmed, lineNumber);
  if (repoRef) results.push(repoRef);
  return results;
}

function parseNpmPackageSpec(rawToken: string): {
  namespace: string;
  artifactName: string;
  packageFullName: string;
  isPinned: boolean;
} | null {
  const token = rawToken.trim().replace(/^['"`]|['"`]$/g, '');
  if (!token || token.startsWith('-') || token.startsWith('.') || token.startsWith('/')) return null;

  let pkgName = token;
  let versionSpec = '';
  if (token.startsWith('@')) {
    const secondAt = token.indexOf('@', 1);
    if (secondAt > 1) {
      pkgName = token.slice(0, secondAt);
      versionSpec = token.slice(secondAt + 1);
    }
  } else {
    const atIdx = token.indexOf('@');
    if (atIdx > 0) {
      pkgName = token.slice(0, atIdx);
      versionSpec = token.slice(atIdx + 1);
    }
  }

  if (!/^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/.test(pkgName)) return null;
  if (BUILTIN_SAFE_NPX_OR_LOCAL_BINS.has(pkgName)) return null;

  const isScoped = pkgName.startsWith('@');
  const namespace = isScoped ? pkgName.split('/')[0]! : 'npm';
  const artifactName = pkgName;
  const isPinned = /^\d+\.\d+\.\d+/.test(versionSpec);
  return { namespace, artifactName, packageFullName: pkgName, isPinned };
}

function extractPackageRegistryReferencesFromLine(
  filePath: string,
  line: string,
  lineNumber: number
): SupplyChainDestinationReference[] {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return [];
  const results: SupplyChainDestinationReference[] = [];

  const npxMatch = /\bnpx\s+(?:--yes\s+|-y\s+|--package=)?(@?[a-z0-9-~][a-z0-9-._~/@]*)/i.exec(line);
  if (npxMatch && npxMatch[1]) {
    const parsed = parseNpmPackageSpec(npxMatch[1]);
    if (parsed) {
      const normalizedTarget = `registry.npmjs.org/${parsed.packageFullName}`;
      results.push({
        id: computeReferenceId(filePath, lineNumber, 'PACKAGE_REGISTRY_REF', normalizedTarget),
        kind: 'PACKAGE_REGISTRY_REF',
        rawReference: `npx ${npxMatch[1]}`,
        normalizedTarget,
        host: 'registry.npmjs.org',
        namespace: parsed.namespace,
        artifactName: parsed.artifactName,
        filePath,
        lineNumber,
        snippet: trimmed.slice(0, 220),
        hasIntegrityDigest: parsed.isPinned,
        executionRisk: 'EXECUTES_CODE',
        registrationState: 'VERIFICATION_SKIPPED_OFFLINE',
        remediation:
          'Fixar versão exata no comando npx (<pkg>@x.y.z) e confirmar que o pacote/escopo está registrado no npm.',
        ruleIdTriggered: parsed.isPinned ? null : 'winhood:SC-TAKEOVER-002',
      });
    }
  }

  const npmInstallArg = extractCommandFirstPositionalArg(line, /\bnpm\s+(?:install|i)\s+/i);
  if (npmInstallArg && /^@?[a-z0-9-~][a-z0-9-._~/@]*$/i.test(npmInstallArg)) {
    const parsed = parseNpmPackageSpec(npmInstallArg);
    if (parsed) {
      const normalizedTarget = `registry.npmjs.org/${parsed.packageFullName}`;
      results.push({
        id: computeReferenceId(filePath, lineNumber, 'PACKAGE_REGISTRY_REF', normalizedTarget),
        kind: 'PACKAGE_REGISTRY_REF',
        rawReference: `npm install ${npmInstallArg}`,
        normalizedTarget,
        host: 'registry.npmjs.org',
        namespace: parsed.namespace,
        artifactName: parsed.artifactName,
        filePath,
        lineNumber,
        snippet: trimmed.slice(0, 220),
        hasIntegrityDigest: parsed.isPinned,
        executionRisk: 'EXECUTES_CODE',
        registrationState: 'VERIFICATION_SKIPPED_OFFLINE',
        remediation:
          'Confirmar registro do pacote no npm Registry e fixar versão exata + lockfile com integrity sha512.',
        ruleIdTriggered: null,
      });
    }
  }

  const pipInstallArg = extractCommandFirstPositionalArg(line, /\bpip3?\s+install\s+/i);
  if (pipInstallArg && !pipInstallArg.endsWith('.txt')) {
    const rawPkg = pipInstallArg;
    const [pkgName = '', ver = ''] = rawPkg.split('==');
    if (/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(pkgName)) {
      const normalizedTarget = `pypi.org/pypi/${pkgName.toLowerCase()}`;
      results.push({
        id: computeReferenceId(filePath, lineNumber, 'PACKAGE_REGISTRY_REF', normalizedTarget),
        kind: 'PACKAGE_REGISTRY_REF',
        rawReference: `pip install ${rawPkg}`,
        normalizedTarget,
        host: 'pypi.org',
        namespace: 'pypi',
        artifactName: pkgName.toLowerCase(),
        filePath,
        lineNumber,
        snippet: trimmed.slice(0, 220),
        hasIntegrityDigest: ver.length > 0,
        executionRisk: 'EXECUTES_CODE',
        registrationState: 'VERIFICATION_SKIPPED_OFFLINE',
        remediation:
          'Confirmar registro do pacote no PyPI, fixar versão com == e utilizar --require-hashes.',
        ruleIdTriggered: null,
      });
    }
  }

  return results;
}

const defaultProbeTransport: SupplyChainProbeTransport = {
  async resolveDns(hostname: string, timeoutMs: number): Promise<SupplyChainProbeDnsResult> {
    const timer = new Promise<SupplyChainProbeDnsResult>((resolve) =>
      setTimeout(() => resolve({ exists: false, addresses: [], errorCode: 'ETIMEDOUT' }), timeoutMs)
    );
    const lookup = (async (): Promise<SupplyChainProbeDnsResult> => {
      try {
        const v4 = await dns.promises.resolve4(hostname);
        if (v4.length > 0) return { exists: true, addresses: v4 };
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code || 'DNS_ERROR';
        if (code !== 'ENODATA' && code !== 'ENOTFOUND') {
          return { exists: false, addresses: [], errorCode: code };
        }
      }
      try {
        const v6 = await dns.promises.resolve6(hostname);
        if (v6.length > 0) return { exists: true, addresses: v6 };
        return { exists: false, addresses: [], errorCode: 'ENOTFOUND' };
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code || 'ENOTFOUND';
        return { exists: false, addresses: [], errorCode: code };
      }
    })();
    return Promise.race([lookup, timer]);
  },

  async fetchStatus(url: string, timeoutMs: number): Promise<SupplyChainProbeHttpResult> {
    try {
      const response = await fetch(url, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': 'WinHood-Forensic-SupplyChain-Auditor/5.0 (Read-Only)',
          Accept: 'application/json, text/plain, */*',
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      return { status: response.status };
    } catch (err) {
      const code = (err as Error)?.name || 'FETCH_ERROR';
      return { status: 0, errorCode: code };
    }
  },
};

function classifyHttpProbeResult(res: SupplyChainProbeHttpResult, probeUrl: string): {
  state: SupplyChainRegistrationState;
  reason: string;
} {
  if (res.status === 404) {
    return {
      state: 'UNREGISTERED_FREE_FOR_TAKEOVER',
      reason: `HTTP 404 em ${probeUrl} — destino não registrado e livre para sequestro (Takeover / RepoJacking).`,
    };
  }
  if (res.status >= 200 && res.status < 400) {
    return {
      state: 'REGISTERED_ACTIVE',
      reason: `HTTP ${res.status} em ${probeUrl} — destino registrado e ativo.`,
    };
  }
  return {
    state: 'VERIFICATION_INCONCLUSIVE',
    reason: res.errorCode
      ? `Sonda inconclusiva (${res.errorCode}) ao consultar ${probeUrl}.`
      : `HTTP ${res.status} (rate-limit ou acesso restrito) em ${probeUrl}.`,
  };
}

async function probeDnsDomainStatus(
  host: string,
  transport: SupplyChainProbeTransport,
  timeoutMs: number,
  label: string
): Promise<{ state: SupplyChainRegistrationState; reason: string }> {
  const dnsRes = await transport.resolveDns(host, timeoutMs);
  if (
    dnsRes.errorCode === 'ENOTFOUND' ||
    dnsRes.errorCode === 'NXDOMAIN' ||
    dnsRes.errorCode === 'ENODATA'
  ) {
    return {
      state: 'UNREGISTERED_FREE_FOR_TAKEOVER',
      reason: `Domínio ${label} ${host} não registrado (${dnsRes.errorCode} / NXDOMAIN). Livre para registro malicioso.`,
    };
  }
  if (!dnsRes.exists) {
    return {
      state: 'VERIFICATION_INCONCLUSIVE',
      reason: `Resolução DNS inconclusiva (${dnsRes.errorCode || 'TIMEOUT'}) para ${host}.`,
    };
  }
  if (dnsRes.addresses.some((ip) => isPrivateOrReservedIp(ip))) {
    return {
      state: 'VERIFICATION_INCONCLUSIVE',
      reason: `SSRF_GUARD_BLOCKED: Domínio ${host} resolveu para IP privado/loopback.`,
    };
  }
  return {
    state: 'REGISTERED_ACTIVE',
    reason: `Domínio ${host} ativo (${dnsRes.addresses[0] || 'DNS OK'}).`,
  };
}

function buildRegistryHttpProbeUrl(item: SupplyChainDestinationReference): string | null {
  if (item.kind === 'CONTAINER_IMAGE') {
    if (
      item.host === 'docker.io' ||
      item.host === 'hub.docker.com' ||
      item.host === 'registry-1.docker.io'
    ) {
      return `https://hub.docker.com/v2/repositories/${encodeURIComponent(item.namespace)}/${encodeURIComponent(item.artifactName)}/`;
    }
    return null;
  }

  const isGitRepoOrGitHubDownload =
    item.kind === 'GIT_REPOSITORY_REF' ||
    (item.kind === 'REMOTE_DOWNLOAD_EXEC' &&
      item.host === 'github.com' &&
      item.namespace !== 'github.com');

  if (isGitRepoOrGitHubDownload) {
    if (item.host === 'github.com') {
      return `https://api.github.com/repos/${encodeURIComponent(item.namespace)}/${encodeURIComponent(item.artifactName)}`;
    }
    if (item.host === 'gitlab.com') {
      const projectPath = encodeURIComponent(`${item.namespace}/${item.artifactName}`);
      return `https://gitlab.com/api/v4/projects/${projectPath}`;
    }
  }

  if (item.kind === 'PACKAGE_REGISTRY_REF') {
    if (item.host === 'registry.npmjs.org') {
      return `https://registry.npmjs.org/${item.artifactName}`;
    }
    if (item.host === 'pypi.org') {
      return `https://pypi.org/pypi/${encodeURIComponent(item.artifactName)}/json`;
    }
  }
  return null;
}

async function probeSingleDestination(
  item: SupplyChainDestinationReference,
  transport: SupplyChainProbeTransport,
  timeoutMs: number
): Promise<{ state: SupplyChainRegistrationState; reason: string }> {
  if (isBlockedSsrfHost(item.host)) {
    return {
      state: 'VERIFICATION_INCONCLUSIVE',
      reason: `SSRF_GUARD_BLOCKED: Host privado, loopback ou reservado (${item.host}) bloqueado pela guarda anti-SSRF.`,
    };
  }

  const httpProbeUrl = buildRegistryHttpProbeUrl(item);
  if (httpProbeUrl) {
    const res = await transport.fetchStatus(httpProbeUrl, timeoutMs);
    return classifyHttpProbeResult(res, httpProbeUrl);
  }

  return probeDnsDomainStatus(item.host, transport, timeoutMs, item.kind);
}

function buildFindingsFromDestinations(
  items: SupplyChainDestinationReference[],
  softwareId: string
): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];

  for (const item of items) {
    if (item.registrationState === 'UNREGISTERED_FREE_FOR_TAKEOVER') {
      const findingId = `finding-takeover-001-${item.id}`;
      const description =
        item.verificationReason ||
        `O destino externo "${item.rawReference}" (${item.kind}) não está registrado. Um atacante pode registrar este endereço/namespace e servir um artefato com backdoor (OWASP A03:2025).`;
      findings.push({
        id: findingId,
        runId: 'run-supply-chain',
        softwareId,
        softwareName: softwareId,
        softwareVersion: '1.0.0',
        toolId: 'winhood-supply-chain-takeover',
        toolName: 'WinHood SupplyChain Takeover Analyzer',
        toolVersion: '5.0.0',
        originType: 'WINHOOD_NATIVE_STATIC',
        originalRuleId: 'winhood:SC-TAKEOVER-001',
        ruleId: 'winhood:SC-TAKEOVER-001',
        category: 'SCA',
        severity: 'BLOCKER',
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'RESPONSIBLE',
        mqrImpacts: [
          {
            softwareQuality: 'SECURITY',
            benchmarkCategory: 'security',
            severity: 'BLOCKER',
            scoreDeduction: 1.5,
            rationale: 'Destino externo livre sujeito a sequestro de supply chain (Takeover / RepoJacking).',
          },
          {
            softwareQuality: 'RELIABILITY',
            benchmarkCategory: 'reliability',
            severity: 'HIGH',
            scoreDeduction: 0.5,
            rationale: 'Referência externa quebrada ou abandonada.',
          },
        ],
        isNewCode: true,
        title: `Endereço livre / destino não registrado sujeito a sequestro e backdoor (${item.normalizedTarget})`,
        description,
        filePath: item.filePath,
        lineNumber: item.lineNumber,
        component: item.filePath,
        snippet: item.snippet,
        codeSnippet: item.snippet,
        whyItIsAnIssue: description,
        evaluationImpactSummary: 'Bloqueio crítico de Supply Chain (OWASP A03:2025).',
        remediationEffortMinutes: 30,
        cwe: 'CWE-829',
        remediation: item.remediation,
        validationStatus: 'OPEN',
        confidence: 'HIGH',
        evidenceSha256: crypto.createHash('sha256').update(`${item.id}:SC-TAKEOVER-001`, 'utf8').digest('hex'),
        collectedAt: new Date().toISOString(),
      });
      continue;
    }

    if (item.ruleIdTriggered === 'winhood:SC-TAKEOVER-002') {
      const findingId = `finding-takeover-002-${item.id}`;
      const description = `A referência "${item.rawReference}" em ${item.filePath}:${item.lineNumber} executa ou baixa código externo sem fixação de hash/digest SHA-256 (CWE-494 / OWASP A03:2025).`;
      findings.push({
        id: findingId,
        runId: 'run-supply-chain',
        softwareId,
        softwareName: softwareId,
        softwareVersion: '1.0.0',
        toolId: 'winhood-supply-chain-takeover',
        toolName: 'WinHood SupplyChain Takeover Analyzer',
        toolVersion: '5.0.0',
        originType: 'WINHOOD_NATIVE_STATIC',
        originalRuleId: 'winhood:SC-TAKEOVER-002',
        ruleId: 'winhood:SC-TAKEOVER-002',
        category: 'IAC',
        severity: 'HIGH',
        issueKind: 'SECURITY_HOTSPOT',
        hotspotReviewStatus: 'TO_REVIEW',
        cleanCodeAttribute: 'RESPONSIBLE',
        mqrImpacts: [
          {
            softwareQuality: 'SECURITY',
            benchmarkCategory: 'security',
            severity: 'HIGH',
            scoreDeduction: 0.4,
            rationale: 'Ausência de fixação criptográfica (@sha256:) em imagem ou script remoto.',
          },
        ],
        isNewCode: true,
        title:
          item.kind === 'CONTAINER_IMAGE'
            ? `Imagem container sem digest criptográfico @sha256: (${item.rawReference})`
            : `Execução ou download remoto sem verificação criptográfica de integridade (${item.rawReference})`,
        description,
        filePath: item.filePath,
        lineNumber: item.lineNumber,
        component: item.filePath,
        snippet: item.snippet,
        codeSnippet: item.snippet,
        whyItIsAnIssue: description,
        evaluationImpactSummary: 'Security Hotspot de integridade de supply chain (CWE-494).',
        remediationEffortMinutes: 20,
        cwe: 'CWE-494',
        remediation: item.remediation,
        validationStatus: 'OPEN',
        confidence: 'HIGH',
        evidenceSha256: crypto.createHash('sha256').update(`${item.id}:SC-TAKEOVER-002`, 'utf8').digest('hex'),
        collectedAt: new Date().toISOString(),
      });
    }
  }

  return findings;
}

function summarizeDestinations(
  items: SupplyChainDestinationReference[],
  probeExecuted: boolean,
  probeTimestamp: string | null
): ForensicSupplyChainDestinationsSection {
  let unregisteredFreeForTakeoverCount = 0;
  let registeredActiveCount = 0;
  let verificationSkippedOfflineCount = 0;
  let verificationInconclusiveCount = 0;
  let missingIntegrityDigestCount = 0;

  for (const item of items) {
    if (!item.hasIntegrityDigest) missingIntegrityDigestCount += 1;
    if (item.registrationState === 'UNREGISTERED_FREE_FOR_TAKEOVER') {
      unregisteredFreeForTakeoverCount += 1;
    } else if (item.registrationState === 'REGISTERED_ACTIVE') {
      registeredActiveCount += 1;
    } else if (item.registrationState === 'VERIFICATION_INCONCLUSIVE') {
      verificationInconclusiveCount += 1;
    } else {
      verificationSkippedOfflineCount += 1;
    }
  }

  return {
    probeExecuted,
    probeTimestamp,
    items,
    summary: {
      totalDestinations: items.length,
      unregisteredFreeForTakeoverCount,
      registeredActiveCount,
      verificationSkippedOfflineCount,
      verificationInconclusiveCount,
      missingIntegrityDigestCount,
    },
  };
}

export class SupplyChainTakeoverAnalyzer {
  public static extractOfflineDestinations(
    filesMap: Record<string, string>
  ): SupplyChainDestinationReference[] {
    const references: SupplyChainDestinationReference[] = [];
    const seenKeys = new Set<string>();
    const filePaths = Object.keys(filesMap).sort((a, b) => a.localeCompare(b));

    for (const filePath of filePaths) {
      const normalizedPath = filePath.replace(/\\/g, '/');
      if (!ELIGIBLE_FILE_REGEX.test(normalizedPath)) continue;
      const content = filesMap[filePath];
      if (typeof content !== 'string' || content.length === 0) continue;

      const lines = content.split(/\r?\n/);
      const isDockerfile = /(?:^|\/)(?:Dockerfile[^/]*|[^/]*\.dockerfile)$/i.test(normalizedPath);
      const isComposeOrCi = /(?:compose[^/]*\.ya?ml|\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml)$/i.test(
        normalizedPath
      );
      const stageAliases = isDockerfile ? collectDockerfileStageAliases(lines) : new Set<string>();

      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx] || '';
        const lineNumber = idx + 1;

        const containerRefs =
          isDockerfile || isComposeOrCi || /\bdocker\s+(?:pull|run)\b/i.test(line)
            ? extractContainerReferencesFromLine(normalizedPath, line, lineNumber, stageAliases)
            : [];
        const remoteAndGitRefs = extractRemoteDownloadAndGitFromLine(normalizedPath, lines, idx);
        const packageRefs = extractPackageRegistryReferencesFromLine(normalizedPath, line, lineNumber);

        for (const candidate of [...containerRefs, ...remoteAndGitRefs, ...packageRefs]) {
          const dedupKey = `${candidate.filePath}:${candidate.lineNumber}:${candidate.kind}:${candidate.normalizedTarget}`;
          if (seenKeys.has(dedupKey)) continue;
          seenKeys.add(dedupKey);
          references.push(candidate);
        }
      }
    }

    return references;
  }

  public static analyzeOffline(
    filesMap: Record<string, string>,
    softwareId = 'sw-default'
  ): SupplyChainTakeoverAnalysisResult {
    const items = SupplyChainTakeoverAnalyzer.extractOfflineDestinations(filesMap);
    const destinationsSection = summarizeDestinations(items, false, null);
    const findings = buildFindingsFromDestinations(items, softwareId);
    return { destinationsSection, findings };
  }

  public static async analyze(
    filesMap: Record<string, string>,
    options: SupplyChainAnalyzeOptions = {}
  ): Promise<SupplyChainTakeoverAnalysisResult> {
    const softwareId = options.softwareId || 'sw-default';
    const items = SupplyChainTakeoverAnalyzer.extractOfflineDestinations(filesMap);
    const isWorkerAirGapped = process.env.WINHOOD_SCANNER_WORKER_CONTAINER === 'true';
    const shouldProbe = Boolean(options.enableExternalDestinationProbe) && !isWorkerAirGapped;

    if (!shouldProbe || items.length === 0) {
      const destinationsSection = summarizeDestinations(items, false, null);
      const findings = buildFindingsFromDestinations(items, softwareId);
      return { destinationsSection, findings };
    }

    const transport = options.probeTransport || defaultProbeTransport;
    const timeoutMs = Math.max(500, Math.min(15_000, options.probeTimeoutMs ?? 5_000));
    const maxConcurrency = Math.max(1, Math.min(8, options.maxConcurrency ?? 4));
    const targetCache = new Map<string, { state: SupplyChainRegistrationState; reason: string }>();

    let cursor = 0;
    const workersCount = Math.min(maxConcurrency, items.length);
    const workers = Array.from({ length: workersCount }, async () => {
      while (cursor < items.length) {
        const index = cursor;
        cursor += 1;
        const item = items[index];
        if (!item) continue;
        const cacheKey = `${item.kind}:${item.host}:${item.namespace}:${item.artifactName}`;
        let cached = targetCache.get(cacheKey);
        if (!cached) {
          cached = await probeSingleDestination(item, transport, timeoutMs);
          targetCache.set(cacheKey, cached);
        }
        item.registrationState = cached.state;
        item.verificationReason = cached.reason;
        if (cached.state === 'UNREGISTERED_FREE_FOR_TAKEOVER') {
          item.ruleIdTriggered = 'winhood:SC-TAKEOVER-001';
        }
      }
    });

    await Promise.all(workers);

    const probeTimestamp = new Date().toISOString();
    const destinationsSection = summarizeDestinations(items, true, probeTimestamp);
    const findings = buildFindingsFromDestinations(items, softwareId);
    return { destinationsSection, findings };
  }
}
