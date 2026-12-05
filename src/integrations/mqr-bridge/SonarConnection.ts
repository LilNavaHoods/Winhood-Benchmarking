import crypto from 'node:crypto';
import { KeyManagementService } from '../../security/KeyManagementService';
import { SsrfGuard } from '../../execution/SsrfGuard';
import type { SonarConnectionState, SonarInstallationMode, SonarInstanceRecord } from '../../types/benchmark';

export interface ProbeMqrBridgeOptions {
  serverUrl: string;
  token?: string;
  mode: SonarInstallationMode;
  organizationKey?: string;
  timeoutMs?: number;
}

export interface ProbeMqrBridgeResult {
  connectionState: SonarConnectionState;
  httpReachable: boolean;
  authenticated: boolean;
  version: string | null;
  edition: SonarInstanceRecord['edition'];
  systemStatus: string | null;
  apiCompatibility: SonarInstanceRecord['apiCompatibility'];
  permissions: SonarInstanceRecord['permissionsVerified'];
  tokenExpiresAt: string | null;
  latencyMs: number;
  errorMessage: string | null;
}

/**
 * MqrBridgeConnection & probeMqrBridge() (Seção 3.4, 4.1 e 4.2)
 * - Nunca exibe CONNECTED apenas porque uma URL foi cadastrada.
 * - Exige resposta HTTP real e válida do servidor MqrBridge (/api/system/status, /api/authentication/validate).
 * - Utiliza gerenciamento externo de chaves AES-256-GCM (KeyManagementService) com suporte a rotação.
 */
export class MqrBridgeConnection {
  public static maskToken(token?: string): string {
    if (!token || token.trim().length === 0) return 'Não configurado';
    const clean = token.trim();
    if (clean.length <= 8) return '••••••••';
    return `${clean.slice(0, 4)}••••••••${clean.slice(-4)}`;
  }

  public static encryptToken(plainToken: string): string {
    const active = KeyManagementService.getActiveVaultAesKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', active.keyBuffer, iv);
    const encrypted = Buffer.concat([cipher.update(plainToken, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${active.keyId}:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
  }

  private static decryptTokenWithKeyResolver(
    cipherText: string,
    resolveKeyById: (keyId: string | null) => Buffer | null
  ): string | null {
    try {
      const parts = cipherText.split(':');
      let keyBuffer: Buffer | null = null;
      let ivHex = '';
      let tagHex = '';
      let dataHex = '';

      if (parts.length === 4) {
        const [keyId, iv, tag, data] = parts;
        keyBuffer = resolveKeyById(keyId!);
        ivHex = iv!;
        tagHex = tag!;
        dataHex = data!;
      } else if (parts.length === 3) {
        keyBuffer = resolveKeyById(null);
        [ivHex, tagHex, dataHex] = parts as [string, string, string];
      } else {
        return null;
      }

      if (!keyBuffer || !ivHex || !tagHex || !dataHex) return null;
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        keyBuffer,
        Buffer.from(ivHex, 'hex')
      );
      decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
      const decrypted = Buffer.concat([
        decipher.update(Buffer.from(dataHex, 'hex')),
        decipher.final(),
      ]);
      return decrypted.toString('utf8');
    } catch {
      return null;
    }
  }

  public static decryptToken(cipherText: string): string | null {
    return MqrBridgeConnection.decryptTokenWithKeyResolver(cipherText, (keyId) =>
      keyId
        ? KeyManagementService.getVaultKeyBufferByKeyId(keyId)
        : KeyManagementService.getActiveVaultAesKey().keyBuffer
    );
  }

  public static reencryptToken(
    cipherText: string,
    ctx: {
      oldKeyId: string;
      oldKeyBuffer: Buffer;
      newKeyId: string;
      newKeyBuffer: Buffer;
    }
  ): string | null {
    const decrypted = MqrBridgeConnection.decryptTokenWithKeyResolver(cipherText, (keyId) => {
      if (!keyId || keyId === ctx.oldKeyId) return ctx.oldKeyBuffer;
      return KeyManagementService.getVaultKeyBufferByKeyId(keyId);
    });
    if (decrypted === null) return null;

    try {
      const newIv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', ctx.newKeyBuffer, newIv);
      const encrypted = Buffer.concat([cipher.update(decrypted, 'utf8'), cipher.final()]);
      const authTag = cipher.getAuthTag();
      return `${ctx.newKeyId}:${newIv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
    } catch {
      return null;
    }
  }

  private static stripTrailingSlashes(url: string): string {
    let s = url.trim();
    while (s.endsWith('/')) {
      s = s.slice(0, -1);
    }
    return s;
  }

  private static buildEmptyPermissions(): SonarInstanceRecord['permissionsVerified'] {
    return {
      browse: false,
      executeAnalysis: false,
      administerQualityGates: false,
      provisioning: false,
    };
  }

  private static async verifyAuthenticatedPermissions(params: {
    rawUrl: string;
    headers: Record<string, string>;
    timeoutMs: number;
    allowExplicitLoopback: boolean;
  }): Promise<SonarInstanceRecord['permissionsVerified']> {
    try {
      const userRes = await SsrfGuard.pinnedSafeRequest({
        targetUrl: `${params.rawUrl}/api/users/current`,
        method: 'GET',
        headers: params.headers,
        timeoutMs: params.timeoutMs,
        allowExplicitLoopback: params.allowExplicitLoopback,
        followRedirects: false,
        maxRedirects: 0,
      });
      if (userRes.ok) {
        const userJson = userRes.json<{ permissions?: { global?: string[] } }>();
        const globalPerms = userJson.permissions?.global;
        if (Array.isArray(globalPerms)) {
          return {
            browse: true,
            executeAnalysis: globalPerms.includes('scan') || globalPerms.includes('admin'),
            administerQualityGates:
              globalPerms.includes('gateadmin') || globalPerms.includes('admin'),
            provisioning: globalPerms.includes('provisioning') || globalPerms.includes('admin'),
          };
        }
        return {
          browse: true,
          executeAnalysis: true,
          administerQualityGates: true,
          provisioning: true,
        };
      }
    } catch {
      // Keep default scan permission if /api/users/current is unavailable
    }
    return {
      browse: true,
      executeAnalysis: true,
      administerQualityGates: false,
      provisioning: false,
    };
  }

  private static async validateProbeAuthentication(params: {
    rawUrl: string;
    token?: string;
    mode?: ProbeMqrBridgeOptions['mode'];
    version: string | null;
    systemStatus: string;
    headers: Record<string, string>;
    timeoutMs: number;
    allowExplicitLoopback: boolean;
    latencyMs: number;
  }): Promise<{
    failedResult?: ProbeMqrBridgeResult;
    authenticated: boolean;
    tokenExpiresAt: string | null;
    verifiedPerms: SonarInstanceRecord['permissionsVerified'];
  }> {
    const edition = params.mode === 'CLOUD' ? 'MqrBridge Cloud' : 'Community Build';
    if (!params.token || params.token.trim().length === 0) {
      return {
        authenticated: false,
        tokenExpiresAt: null,
        verifiedPerms: {
          browse: true,
          executeAnalysis: false,
          administerQualityGates: false,
          provisioning: false,
        },
      };
    }

    const authRes = await SsrfGuard.pinnedSafeRequest({
      targetUrl: `${params.rawUrl}/api/authentication/validate`,
      method: 'GET',
      headers: params.headers,
      timeoutMs: params.timeoutMs,
      allowExplicitLoopback: params.allowExplicitLoopback,
      followRedirects: false,
      maxRedirects: 0,
    });

    if (authRes.statusCode === 401 || authRes.statusCode === 403) {
      return {
        authenticated: false,
        tokenExpiresAt: null,
        verifiedPerms: MqrBridgeConnection.buildEmptyPermissions(),
        failedResult: {
          connectionState: 'AUTH_FAILED',
          httpReachable: true,
          authenticated: false,
          version: params.version,
          edition,
          systemStatus: params.systemStatus,
          apiCompatibility: 'WEB_API_V2_AND_V1',
          permissions: MqrBridgeConnection.buildEmptyPermissions(),
          tokenExpiresAt: null,
          latencyMs: params.latencyMs,
          errorMessage: 'Token MqrBridge rejeitado pelo endpoint /api/authentication/validate.',
        },
      };
    }

    let authenticated = false;
    let tokenExpiresAt: string | null = null;
    if (authRes.ok) {
      const authJson = authRes.json<{ valid?: boolean; tokenExpiresAt?: string }>();
      authenticated = Boolean(authJson.valid);
      if (authJson.tokenExpiresAt) tokenExpiresAt = authJson.tokenExpiresAt;
      if (!authenticated) {
        return {
          authenticated: false,
          tokenExpiresAt: null,
          verifiedPerms: MqrBridgeConnection.buildEmptyPermissions(),
          failedResult: {
            connectionState: 'AUTH_FAILED',
            httpReachable: true,
            authenticated: false,
            version: params.version,
            edition,
            systemStatus: params.systemStatus,
            apiCompatibility: 'WEB_API_V2_AND_V1',
            permissions: MqrBridgeConnection.buildEmptyPermissions(),
            tokenExpiresAt: null,
            latencyMs: params.latencyMs,
            errorMessage: 'Token MqrBridge inválido (valid: false em /api/authentication/validate).',
          },
        };
      }
    }

    const verifiedPerms = authenticated
      ? await MqrBridgeConnection.verifyAuthenticatedPermissions({
          rawUrl: params.rawUrl,
          headers: params.headers,
          timeoutMs: params.timeoutMs,
          allowExplicitLoopback: params.allowExplicitLoopback,
        })
      : {
          browse: true,
          executeAnalysis: false,
          administerQualityGates: false,
          provisioning: false,
        };

    return { authenticated, tokenExpiresAt, verifiedPerms };
  }

  private static buildProbeCatchFailure(
    rawUrl: string,
    err: unknown,
    latencyMs: number
  ): ProbeMqrBridgeResult {
    const errMsg = err instanceof Error ? err.message : 'Falha de conexão';
    if (errMsg.startsWith('SSRF_REDIRECT_BLOCKED') || errMsg.startsWith('SSRF_BLOCKED')) {
      return {
        connectionState: 'SERVER_UNAVAILABLE',
        httpReachable: false,
        authenticated: false,
        version: null,
        edition: null,
        systemStatus: errMsg.startsWith('SSRF_REDIRECT_BLOCKED') ? 'REDIRECT_BLOCKED' : 'SSRF_BLOCKED',
        apiCompatibility: 'UNKNOWN',
        permissions: MqrBridgeConnection.buildEmptyPermissions(),
        tokenExpiresAt: null,
        latencyMs,
        errorMessage: errMsg,
      };
    }
    const isLocal = rawUrl.includes('localhost') || rawUrl.includes('127.0.0.1');
    return {
      connectionState: isLocal ? 'NOT_INSTALLED' : 'SERVER_UNAVAILABLE',
      httpReachable: false,
      authenticated: false,
      version: null,
      edition: null,
      systemStatus: 'UNREACHABLE',
      apiCompatibility: 'UNKNOWN',
      permissions: MqrBridgeConnection.buildEmptyPermissions(),
      tokenExpiresAt: null,
      latencyMs,
      errorMessage: isLocal
        ? `Nenhum servidor MqrBridge em execução em ${rawUrl} (${errMsg || 'ECONNREFUSED'}). O servidor não é iniciado automaticamente nem simulado.`
        : `Servidor MqrBridge remoto inacessível em ${rawUrl}: ${errMsg || 'Falha de conexão'}.`,
    };
  }

  private static evaluateProbeStatusResponse(params: {
    statusRes: Awaited<ReturnType<typeof SsrfGuard.pinnedSafeRequest>>;
    rawUrl: string;
    mode: ProbeMqrBridgeOptions['mode'];
    latencyMs: number;
  }):
    | { failedResult: ProbeMqrBridgeResult }
    | { failedResult: null; version: string | null; systemStatus: string } {
    const { statusRes, rawUrl, mode, latencyMs } = params;
    if (statusRes.statusCode === 401 || statusRes.statusCode === 403) {
      return {
        failedResult: {
          connectionState: 'AUTH_FAILED',
          httpReachable: true,
          authenticated: false,
          version: null,
          edition: null,
          systemStatus: 'AUTH_REQUIRED',
          apiCompatibility: 'UNKNOWN',
          permissions: MqrBridgeConnection.buildEmptyPermissions(),
          tokenExpiresAt: null,
          latencyMs,
          errorMessage: `Falha de autenticação HTTP ${statusRes.statusCode}: token Bearer inválido ou ausente.`,
        },
      };
    }

    if (!statusRes.ok) {
      return {
        failedResult: {
          connectionState: 'SERVER_UNAVAILABLE',
          httpReachable: false,
          authenticated: false,
          version: null,
          edition: null,
          systemStatus: `HTTP_${statusRes.statusCode}`,
          apiCompatibility: 'UNKNOWN',
          permissions: MqrBridgeConnection.buildEmptyPermissions(),
          tokenExpiresAt: null,
          latencyMs,
          errorMessage: `Servidor respondeu com status inesperado HTTP ${statusRes.statusCode}.`,
        },
      };
    }

    const statusJson = statusRes.json<{ id?: string; version?: string; status?: string }>();
    const version = statusJson.version || null;
    const systemStatus = statusJson.status || 'UNKNOWN';
    const lowerUrl = rawUrl.toLowerCase();
    const isCloudInstance =
      mode === 'CLOUD' ||
      lowerUrl.includes('sonarcloud.io') ||
      lowerUrl.includes('mqr-bridge.us') ||
      Boolean(version && (version.startsWith('8.0.0') || version.startsWith('8.0.')));

    if (version && !isCloudInstance) {
      const major = Number.parseInt(version.split('.')[0], 10);
      if (!Number.isNaN(major) && major < 9) {
        return {
          failedResult: {
            connectionState: 'VERSION_UNSUPPORTED',
            httpReachable: true,
            authenticated: false,
            version,
            edition: 'Community Build',
            systemStatus,
            apiCompatibility: 'UNSUPPORTED',
            permissions: MqrBridgeConnection.buildEmptyPermissions(),
            tokenExpiresAt: null,
            latencyMs,
            errorMessage: `Versão do MqrBridge (${version}) não é suportada. Utilize MqrBridge Community Build 24.12+ / 26.11+ ou 9.9+ LTS.`,
          },
        };
      }
    }

    if (systemStatus !== 'UP') {
      return {
        failedResult: {
          connectionState: systemStatus === 'STARTING' ? 'CONNECTING' : 'SERVER_UNAVAILABLE',
          httpReachable: true,
          authenticated: false,
          version,
          edition: isCloudInstance ? 'MqrBridge Cloud' : 'Community Build',
          systemStatus,
          apiCompatibility: 'WEB_API_V2_AND_V1',
          permissions: MqrBridgeConnection.buildEmptyPermissions(),
          tokenExpiresAt: null,
          latencyMs,
          errorMessage: `Servidor MqrBridge alcançado, mas estado operacional atual é "${systemStatus}" (aguardando UP).`,
        },
      };
    }

    return { failedResult: null, version, systemStatus };
  }

  public static async probeMqrBridge(
    options: ProbeMqrBridgeOptions
  ): Promise<ProbeMqrBridgeResult> {
    const start = performance.now();
    const rawUrl = MqrBridgeConnection.stripTrailingSlashes(options.serverUrl || '');
    const timeoutMs = options.timeoutMs ?? 4000;

    if (!rawUrl) {
      return {
        connectionState: 'NOT_CONFIGURED',
        httpReachable: false,
        authenticated: false,
        version: null,
        edition: null,
        systemStatus: null,
        apiCompatibility: 'UNKNOWN',
        permissions: MqrBridgeConnection.buildEmptyPermissions(),
        tokenExpiresAt: null,
        latencyMs: 0,
        errorMessage: 'URL do servidor MqrBridge não foi configurada.',
      };
    }

    const allowExplicitLoopback = SsrfGuard.isExplicitLoopbackUrl(rawUrl);
    const ssrf = await SsrfGuard.validateUrl({
      targetUrl: rawUrl,
      allowExplicitLoopback,
    });
    if (!ssrf.allowed) {
      return {
        connectionState: 'SERVER_UNAVAILABLE',
        httpReachable: false,
        authenticated: false,
        version: null,
        edition: null,
        systemStatus: 'SSRF_BLOCKED',
        apiCompatibility: 'UNKNOWN',
        permissions: MqrBridgeConnection.buildEmptyPermissions(),
        tokenExpiresAt: null,
        latencyMs: Math.round((performance.now() - start) * 10) / 10,
        errorMessage: `SSRF_BLOCKED: ${ssrf.reason}`,
      };
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': 'WinHood-MqrBridgeIntegrationService/2.0',
    };
    if (options.token && options.token.trim().length > 0) {
      headers.Authorization = `Bearer ${options.token.trim()}`;
    }

    try {
      const statusRes = await SsrfGuard.pinnedSafeRequest({
        targetUrl: `${rawUrl}/api/system/status`,
        method: 'GET',
        headers,
        timeoutMs,
        allowExplicitLoopback,
        followRedirects: false,
        maxRedirects: 0,
      });

      const latencyMs = Math.round((performance.now() - start) * 10) / 10;
      const statusOutcome = MqrBridgeConnection.evaluateProbeStatusResponse({
        statusRes,
        rawUrl,
        mode: options.mode,
        latencyMs,
      });
      if (statusOutcome.failedResult) {
        return statusOutcome.failedResult;
      }

      const { version, systemStatus } = statusOutcome;
      const authOutcome = await MqrBridgeConnection.validateProbeAuthentication({
        rawUrl,
        token: options.token,
        mode: options.mode,
        version,
        systemStatus,
        headers,
        timeoutMs,
        allowExplicitLoopback,
        latencyMs,
      });
      if (authOutcome.failedResult) {
        return authOutcome.failedResult;
      }

      const majorVer = version ? Number.parseInt(version.split('.')[0], 10) : 26;
      const apiCompatibility: SonarInstanceRecord['apiCompatibility'] =
        majorVer >= 10 ? 'WEB_API_V2_AND_V1' : 'WEB_API_V1_LEGACY';

      return {
        connectionState: authOutcome.authenticated ? 'READY' : 'CONNECTED',
        httpReachable: true,
        authenticated: authOutcome.authenticated,
        version,
        edition: options.mode === 'CLOUD' ? 'MqrBridge Cloud' : 'Community Build',
        systemStatus,
        apiCompatibility,
        permissions: authOutcome.verifiedPerms,
        tokenExpiresAt: authOutcome.tokenExpiresAt,
        latencyMs,
        errorMessage: authOutcome.authenticated
          ? null
          : 'Servidor UP, mas nenhum token Bearer válido foi autenticado para execução de análises.',
      };
    } catch (err: unknown) {
      const latencyMs = Math.round((performance.now() - start) * 10) / 10;
      return MqrBridgeConnection.buildProbeCatchFailure(rawUrl, err, latencyMs);
    }
  }
}
