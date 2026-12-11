import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { AuthorizedPerfTarget } from '../types/benchmark';

export type { AuthorizedPerfTarget };

export interface SsrfValidationResult {
  allowed: boolean;
  reason: string;
  parsedUrl?: URL;
  resolvedIps: string[];
  pinnedIp?: string;
}

// DNS hostnames blocked unconditionally (literal IPv4/IPv6 addresses including RFC 3927
// cloud instance metadata 169.254.0.0/16 are blocked authoritatively via CIDR checks in isDisallowedIpAddress)
const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'metadata.azure.internal',
]);

function ipv4OctetsToUint32(a: number, b: number, c: number, d: number): number {
  return (((a & 0xff) << 24) | ((b & 0xff) << 16) | ((c & 0xff) << 8) | (d & 0xff)) >>> 0;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return -1;
  }
  return ipv4OctetsToUint32(parts[0]!, parts[1]!, parts[2]!, parts[3]!);
}

function inCidr4Octets(
  ip: string,
  baseOctets: readonly [number, number, number, number],
  maskBits: number
): boolean {
  const ipInt = ipv4ToInt(ip);
  if (ipInt < 0) return false;
  const baseInt = ipv4OctetsToUint32(baseOctets[0], baseOctets[1], baseOctets[2], baseOctets[3]);
  const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

export function parseIpv6ToHextets(rawIp: string): number[] | null {
  const cleaned = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  if (!cleaned || !cleaned.includes(':')) return null;

  let working = cleaned;
  // Convert trailing embedded dotted-quad IPv4 (e.g. ::ffff:127.0.0.1, 0:0:0:0:0:ffff:10.0.0.1, ::169.254.169.254)
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!net.isIPv4(tail)) return null;
    const octets = tail.split('.').map((p) => Number.parseInt(p, 10));
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (!part) return [];
    const groups = part.split(':');
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };

  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]!);
    const right = parseGroups(doubleColonParts[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    return [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  const full = parseGroups(working);
  if (!full || full.length !== 8) return null;
  return full;
}

const DISALLOWED_IPV4_CIDRS: ReadonlyArray<{
  base: readonly [number, number, number, number];
  maskBits: number;
  label: string;
}> = [
  { base: [10, 0, 0, 0], maskBits: 8, label: 'Rede privada RFC1918 bloqueada' },
  { base: [172, 16, 0, 0], maskBits: 12, label: 'Rede privada RFC1918 bloqueada' },
  { base: [192, 168, 0, 0], maskBits: 16, label: 'Rede privada RFC1918 bloqueada' },
  { base: [0, 0, 0, 0], maskBits: 8, label: 'Endereço 0.0.0.0/8 bloqueado' },
  { base: [100, 64, 0, 0], maskBits: 10, label: 'CGNAT RFC6598 bloqueado' },
  { base: [224, 0, 0, 0], maskBits: 4, label: 'Multicast bloqueado' },
  { base: [240, 0, 0, 0], maskBits: 4, label: 'Reservado/Broadcast bloqueado' },
];

function checkIpv4Disallowed(
  ip: string,
  allowLoopbackExplicit: boolean
): { blocked: boolean; reason?: string } {
  if (inCidr4Octets(ip, [127, 0, 0, 0], 8)) {
    return allowLoopbackExplicit
      ? { blocked: false }
      : { blocked: true, reason: `Loopback IPv4 bloqueado (${ip}).` };
  }
  if (inCidr4Octets(ip, [169, 254, 0, 0], 16)) {
    return { blocked: true, reason: `Link-local / Cloud Metadata bloqueado (${ip}).` };
  }
  for (const rule of DISALLOWED_IPV4_CIDRS) {
    if (inCidr4Octets(ip, rule.base, rule.maskBits)) {
      return { blocked: true, reason: `${rule.label} (${ip}).` };
    }
  }
  return { blocked: false };
}

function checkIpv6SpecialRanges(ip: string, h: number[]): { blocked: boolean; reason?: string } {
  if (h[0] === 0x0064 && h[1] === 0xff9b) {
    return { blocked: true, reason: `NAT64 prefix bloqueado (${ip}).` };
  }
  if ((h[0]! & 0xffc0) === 0xfe80) {
    return { blocked: true, reason: `Link-local IPv6 bloqueado (${ip}).` };
  }
  if ((h[0]! & 0xfe00) === 0xfc00) {
    return { blocked: true, reason: `Unique-Local IPv6 (fc00::/7) bloqueado (${ip}).` };
  }
  if ((h[0]! & 0xff00) === 0xff00) {
    return { blocked: true, reason: `Multicast IPv6 bloqueado (${ip}).` };
  }
  if (h[0] === 0x2001 && h[1] === 0x0db8) {
    return { blocked: true, reason: `Documentação IPv6 (2001:db8::/32) bloqueado (${ip}).` };
  }
  return { blocked: false };
}

function checkIpv6Disallowed(
  ip: string,
  allowLoopbackExplicit: boolean
): { blocked: boolean; reason?: string } {
  const h = parseIpv6ToHextets(ip);
  if (!h) {
    return { blocked: true, reason: `Formato de IPv6 inválido ou malformado (${ip}).` };
  }

  const prefixZero0to3 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0;
  const prefixZero0to4 = prefixZero0to3 && h[4] === 0;
  const prefixZero0to5 = prefixZero0to4 && h[5] === 0;

  if (prefixZero0to5 && h[6] === 0 && h[7] === 0) {
    return { blocked: true, reason: `Unspecified IPv6 bloqueado (${ip}).` };
  }
  if (prefixZero0to5 && h[6] === 0 && h[7] === 1) {
    return allowLoopbackExplicit
      ? { blocked: false }
      : { blocked: true, reason: `Loopback IPv6 bloqueado (${ip}).` };
  }
  if (prefixZero0to4 && h[5] === 0xffff) {
    return isDisallowedIpAddress(hextetsToIpv4(h[6]!, h[7]!), allowLoopbackExplicit);
  }
  if (prefixZero0to3 && h[4] === 0xffff && h[5] === 0) {
    return isDisallowedIpAddress(hextetsToIpv4(h[6]!, h[7]!), allowLoopbackExplicit);
  }
  if (prefixZero0to5) {
    return isDisallowedIpAddress(hextetsToIpv4(h[6]!, h[7]!), allowLoopbackExplicit);
  }
  return checkIpv6SpecialRanges(ip, h);
}

export function isDisallowedIpAddress(
  rawIp: string,
  allowLoopbackExplicit = false
): { blocked: boolean; reason?: string } {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return { blocked: true, reason: 'Endereço IP vazio.' };
  if (net.isIPv4(ip)) return checkIpv4Disallowed(ip, allowLoopbackExplicit);
  if (ip.includes(':')) return checkIpv6Disallowed(ip, allowLoopbackExplicit);
  return { blocked: true, reason: `Formato de IP inválido ou desconhecido (${ip}).` };
}

export type DnsResolverFn = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsResolver: DnsResolverFn = async (hostname: string) => {
  return await dns.promises.lookup(hostname, { all: true, verbatim: true });
};

export interface PinnedSafeRequestOptions {
  targetUrl: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
  authorizedTargets?: AuthorizedPerfTarget[];
  requireRegisteredTarget?: boolean;
  allowExplicitLoopback?: boolean;
  dnsResolver?: DnsResolverFn;
  timeoutMs?: number;
  maxRedirects?: number;
  followRedirects?: boolean;
  maxResponseBytes?: number;
}

export interface PinnedSafeResponse {
  ok: boolean;
  statusCode: number;
  latencyMs: number;
  finalUrl: string;
  headers: Record<string, string>;
  bodyText: string;
  json: <T = unknown>() => T;
}

export class SsrfGuard {
  public static isExplicitLoopbackUrl(rawUrl: string): boolean {
    try {
      const parsed = new URL(rawUrl);
      const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
    } catch {
      return false;
    }
  }

  private static checkUrlStructureAndOrigin(
    targetUrl: string,
    requireRegisteredTarget?: boolean,
    authorizedTargets?: AuthorizedPerfTarget[]
  ): { parsed?: URL; errorReason?: string } {
    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      return { errorReason: 'URL malformada.' };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { errorReason: `Protocolo proibido (${parsed.protocol}): apenas http/https autorizados.` };
    }
    if (parsed.username || parsed.password) {
      return { errorReason: 'Credenciais embutidas na URL não são permitidas.' };
    }
    if (requireRegisteredTarget) {
      const list = authorizedTargets || [];
      const match = list.find((t) => {
        try {
          return new URL(t.origin).origin === parsed.origin;
        } catch {
          return false;
        }
      });
      if (!match) {
        return {
          errorReason: `Destino não autorizado (${parsed.origin}): cadastre o ambiente previamente no registro de destinos autorizados.`,
        };
      }
    }
    return { parsed };
  }

  public static async validateUrl(params: {
    targetUrl: string;
    authorizedTargets?: AuthorizedPerfTarget[];
    requireRegisteredTarget?: boolean;
    allowExplicitLoopback?: boolean;
    dnsResolver?: DnsResolverFn;
  }): Promise<SsrfValidationResult> {
    const structCheck = SsrfGuard.checkUrlStructureAndOrigin(
      params.targetUrl,
      params.requireRegisteredTarget,
      params.authorizedTargets
    );
    if (!structCheck.parsed) {
      return { allowed: false, reason: structCheck.errorReason || 'URL inválida.', resolvedIps: [] };
    }
    const parsed = structCheck.parsed;
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (!hostname) {
      return { allowed: false, reason: 'Hostname ausente.', resolvedIps: [] };
    }

    const allowLoopback = Boolean(params.allowExplicitLoopback);
    if (!allowLoopback && BLOCKED_HOSTNAMES.has(hostname)) {
      return {
        allowed: false,
        reason: `Hostname interno/metadata bloqueado por política SSRF (${hostname}).`,
        resolvedIps: [],
      };
    }

    if (net.isIP(hostname) !== 0 || hostname.includes(':')) {
      const check = isDisallowedIpAddress(hostname, allowLoopback);
      if (check.blocked) {
        return { allowed: false, reason: check.reason || 'IP bloqueado.', resolvedIps: [hostname] };
      }
      return {
        allowed: true,
        reason: 'IP literal validado.',
        parsedUrl: parsed,
        resolvedIps: [hostname],
        pinnedIp: hostname,
      };
    }

    const resolver = params.dnsResolver || defaultDnsResolver;
    let records: Array<{ address: string; family: number }>;
    try {
      records = await resolver(hostname);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'NXDOMAIN';
      return {
        allowed: false,
        reason: `Falha na resolução DNS para ${hostname}: ${msg}.`,
        resolvedIps: [],
      };
    }

    if (!records || records.length === 0) {
      return { allowed: false, reason: `Nenhum endereço IP retornado pelo DNS para ${hostname}.`, resolvedIps: [] };
    }

    const resolvedIps = records.map((r) => r.address);
    for (const rec of records) {
      const check = isDisallowedIpAddress(rec.address, allowLoopback);
      if (check.blocked) {
        return {
          allowed: false,
          reason: `DNS para ${hostname} resolveu para IP proibido (${rec.address}): ${check.reason}`,
          resolvedIps,
        };
      }
    }

    return {
      allowed: true,
      reason: 'Destino e resolução DNS validados.',
      parsedUrl: parsed,
      resolvedIps,
      pinnedIp: resolvedIps[0],
    };
  }

  private static executeSinglePinnedHop(params: {
    parsed: URL;
    pinnedIp: string;
    family: 4 | 6;
    method: string;
    timeoutMs: number;
    maxResponseBytes: number;
    requestHeaders: Record<string, string>;
    bodyBuffer?: Buffer;
  }): Promise<{
    statusCode: number;
    location?: string;
    headers: Record<string, string>;
    bodyText: string;
  }> {
    const { parsed, pinnedIp, family, method, timeoutMs, maxResponseBytes, requestHeaders, bodyBuffer } =
      params;
    return new Promise((resolve, reject) => {
      const transport = parsed.protocol === 'https:' ? https : http;
      const cleanHost = parsed.hostname.replace(/^\[|\]$/g, '');
      const reqOptions: https.RequestOptions = {
        hostname: cleanHost,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        timeout: timeoutMs,
        agent: false,
        lookup: (_host, opts, cb) => {
          if (typeof opts === 'object' && opts !== null && opts.all) {
            (
              cb as unknown as (
                err: NodeJS.ErrnoException | null,
                addresses: dns.LookupAddress[]
              ) => void
            )(null, [{ address: pinnedIp, family }]);
          } else {
            cb(null, pinnedIp, family);
          }
        },
        headers: requestHeaders,
      };
      if (parsed.protocol === 'https:' && net.isIP(cleanHost) === 0) {
        reqOptions.servername = cleanHost;
      }

      const req = transport.request(reqOptions, (res) => {
        const loc = typeof res.headers.location === 'string' ? res.headers.location : undefined;
        const normalizedHeaders: Record<string, string> = {};
        for (const [hk, hv] of Object.entries(res.headers)) {
          if (typeof hv === 'string') {
            normalizedHeaders[hk.toLowerCase()] = hv;
          } else if (Array.isArray(hv)) {
            normalizedHeaders[hk.toLowerCase()] = hv.join(', ');
          }
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let abortedForSize = false;

        res.on('data', (chunk: Buffer | string) => {
          if (abortedForSize) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalBytes += buf.byteLength;
          if (totalBytes > maxResponseBytes) {
            abortedForSize = true;
            res.destroy();
            reject(new Error(`RESPONSE_TOO_LARGE: Resposta excedeu limite de ${maxResponseBytes} bytes.`));
            return;
          }
          chunks.push(buf);
        });
        res.on('end', () => {
          if (abortedForSize) return;
          resolve({
            statusCode: res.statusCode || 0,
            location: loc,
            headers: normalizedHeaders,
            bodyText: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('error', reject);
      });
      req.on('timeout', () => {
        req.destroy(new Error(`Timeout after ${timeoutMs}ms`));
      });
      req.on('error', reject);
      if (bodyBuffer) {
        req.write(bodyBuffer);
      }
      req.end();
    });
  }

  private static buildHopHeadersAndBody(params: {
    parsed: URL;
    hop: number;
    initialOrigin: string;
    headers?: Record<string, string>;
    currentBody?: string | Buffer;
  }): { requestHeaders: Record<string, string>; bodyBuffer?: Buffer } {
    const requestHeaders: Record<string, string> = {
      Host: params.parsed.host,
      'User-Agent': 'WinHood-Perf-Validator/4.4',
    };
    if (params.headers) {
      for (const [k, v] of Object.entries(params.headers)) {
        if (v === undefined) continue;
        if (params.hop > 0 && params.parsed.origin !== params.initialOrigin && k.toLowerCase() === 'authorization') {
          continue;
        }
        requestHeaders[k] = v;
      }
    }

    const bodyBuffer =
      params.currentBody === undefined
        ? undefined
        : Buffer.isBuffer(params.currentBody)
          ? params.currentBody
          : Buffer.from(params.currentBody, 'utf8');
    if (bodyBuffer && !Object.keys(requestHeaders).some((k) => k.toLowerCase() === 'content-length')) {
      requestHeaders['Content-Length'] = String(bodyBuffer.byteLength);
    }
    return { requestHeaders, bodyBuffer };
  }

  private static resolveInitialOrigin(targetUrl: string): string {
    try {
      return new URL(targetUrl).origin;
    } catch {
      return '';
    }
  }

  private static resolveNextRedirectState(params: {
    statusCode: number;
    location?: string;
    followRedirects: boolean;
    maxRedirects: number;
    hop: number;
    parsed: URL;
    currentMethod: string;
    currentBody?: string | Buffer;
  }): { nextUrl: string; nextMethod: string; nextBody?: string | Buffer } | null {
    const {
      statusCode,
      location,
      followRedirects,
      maxRedirects,
      hop,
      parsed,
      currentMethod,
      currentBody,
    } = params;
    if (statusCode < 300 || statusCode >= 400) return null;
    if (!followRedirects || maxRedirects === 0) {
      throw new Error(`SSRF_REDIRECT_BLOCKED: Redirecionamento HTTP ${statusCode} bloqueado.`);
    }
    if (!location) return null;
    if (hop >= maxRedirects) {
      throw new Error('SSRF_BLOCKED: Limite máximo de redirecionamentos excedido.');
    }
    const nextUrl = new URL(location, parsed.toString()).toString();
    const shouldDowngradeToGet =
      statusCode === 303 ||
      ((statusCode === 301 || statusCode === 302) && currentMethod === 'POST');
    return {
      nextUrl,
      nextMethod: shouldDowngradeToGet ? 'GET' : currentMethod,
      nextBody: shouldDowngradeToGet ? undefined : currentBody,
    };
  }

  /**
   * Executa requisição HTTP(S) com IP pinado (proteção contra DNS rebinding TOCTOU)
   * e revalidação de cada salto de redirecionamento HTTP (ou bloqueio estrito quando followRedirects=false).
   */
  public static async pinnedSafeRequest(
    params: PinnedSafeRequestOptions
  ): Promise<PinnedSafeResponse> {
    const followRedirects = params.followRedirects ?? true;
    const maxRedirects = followRedirects ? (params.maxRedirects ?? 3) : 0;
    const timeoutMs = params.timeoutMs ?? 4000;
    const maxResponseBytes = params.maxResponseBytes ?? 5 * 1024 * 1024;
    const initialOrigin = SsrfGuard.resolveInitialOrigin(params.targetUrl);

    let currentUrl = params.targetUrl;
    let currentMethod = (params.method || 'GET').toUpperCase();
    let currentBody = params.body;

    for (let hop = 0; hop <= maxRedirects; hop++) {
      const validation = await SsrfGuard.validateUrl({
        targetUrl: currentUrl,
        authorizedTargets: params.authorizedTargets,
        requireRegisteredTarget: params.requireRegisteredTarget,
        allowExplicitLoopback: params.allowExplicitLoopback,
        dnsResolver: params.dnsResolver,
      });

      if (!validation.allowed || !validation.parsedUrl || !validation.pinnedIp) {
        throw new Error(`SSRF_BLOCKED: ${validation.reason}`);
      }

      const parsed = validation.parsedUrl;
      const pinnedIp = validation.pinnedIp;
      const family: 4 | 6 = net.isIPv6(pinnedIp) ? 6 : 4;
      const start = performance.now();
      const { requestHeaders, bodyBuffer } = SsrfGuard.buildHopHeadersAndBody({
        parsed,
        hop,
        initialOrigin,
        headers: params.headers,
        currentBody,
      });

      const resp = await SsrfGuard.executeSinglePinnedHop({
        parsed,
        pinnedIp,
        family,
        method: currentMethod,
        timeoutMs,
        maxResponseBytes,
        requestHeaders,
        bodyBuffer,
      });

      const latencyMs = performance.now() - start;
      const redirectState = SsrfGuard.resolveNextRedirectState({
        statusCode: resp.statusCode,
        location: resp.location,
        followRedirects,
        maxRedirects,
        hop,
        parsed,
        currentMethod,
        currentBody,
      });
      if (redirectState) {
        currentUrl = redirectState.nextUrl;
        currentMethod = redirectState.nextMethod;
        currentBody = redirectState.nextBody;
        continue;
      }

      const bodyText = resp.bodyText;
      return {
        ok: resp.statusCode >= 200 && resp.statusCode < 300,
        statusCode: resp.statusCode,
        latencyMs,
        finalUrl: currentUrl,
        headers: resp.headers,
        bodyText,
        json: <T = unknown>() => JSON.parse(bodyText) as T,
      };
    }

    throw new Error('SSRF_BLOCKED: Redirecionamento inválido.');
  }
}
