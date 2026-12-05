import { csrfFetch, getCsrfTokenFromCookie, getGlobalSessionToken } from './csrfFetch';

export interface ApiFetchOptions extends RequestInit {
  timeoutMs?: number;
}

export class ApiHttpError extends Error {
  public readonly status: number;
  public readonly url: string;
  public readonly details?: unknown;

  constructor(message: string, status: number, url: string, details?: unknown) {
    super(message);
    this.name = 'ApiHttpError';
    this.status = status;
    this.url = url;
    this.details = details;
  }
}

export function enforceStrictHttpsUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('/') || trimmed.startsWith('./')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    const isLocalhost =
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname === '0.0.0.0';
    if (!isLocalhost && parsed.protocol === 'http:') {
      parsed.protocol = 'https:';
      return parsed.toString();
    }
    return parsed.toString();
  } catch {
    return trimmed;
  }
}

function dispatchTotpRequiredIfUnauthorized(response: Response, secureUrl: string): void {
  if (
    response.status === 401 &&
    typeof window !== 'undefined' &&
    !secureUrl.includes('/api/totp/') &&
    !secureUrl.includes('/api/security/totp/') &&
    !getGlobalSessionToken()
  ) {
    window.dispatchEvent(
      new CustomEvent('winhood:totp-required', { detail: { pathname: secureUrl, status: 401 } })
    );
  }
}

async function throwApiHttpErrorFromResponse(response: Response, url: string): Promise<never> {
  let errorDetails: unknown = undefined;
  let serverMessage = `HTTP ${response.status} (${response.statusText || 'Erro na requisição'})`;
  try {
    const parsed = (await response.json()) as { error?: string; message?: string };
    errorDetails = parsed;
    if (parsed?.error) {
      serverMessage = parsed.error;
    } else if (parsed?.message) {
      serverMessage = parsed.message;
    }
  } catch {
    // Ignore JSON parse fallback errors
  }
  throw new ApiHttpError(serverMessage, response.status, url, errorDetails);
}

function buildApiFetchHeaders(options?: ApiFetchOptions): Record<string, string> {
  const method = (options?.method || 'GET').toUpperCase();
  const csrf = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)
    ? getCsrfTokenFromCookie()
    : '';
  return {
    Accept: 'application/json',
    ...(options?.body ? { 'Content-Type': 'application/json' } : {}),
    ...(csrf ? { 'x-csrf-token': csrf } : {}),
    ...((options?.headers as Record<string, string> | undefined) ?? {}),
  };
}

function normalizeApiFetchError(err: unknown, effectiveTimeout: number, url: string): Error {
  if (err instanceof ApiHttpError) {
    return err;
  }
  if (err instanceof DOMException && err.name === 'AbortError') {
    return new Error(
      `Tempo limite de ${Math.round(effectiveTimeout / 1000)}s excedido ao conectar com ${url}`,
      { cause: err }
    );
  }
  return err instanceof Error ? err : new Error(String(err));
}

/**
 * Helper centralizado de requisição HTTP com AbortController, sessão híbrida (Cookie + Bearer) e CSRF.
 */
export async function apiFetchJson<T>(
  url: string,
  options?: ApiFetchOptions,
  timeoutMs: number = 15000
): Promise<T> {
  const secureUrl = enforceStrictHttpsUrl(url);
  const effectiveTimeout = options?.timeoutMs ?? timeoutMs;
  const controller = new AbortController();
  const timerId = globalThis.setTimeout(() => controller.abort(), effectiveTimeout);

  try {
    const response = await csrfFetch(secureUrl, {
      ...options,
      credentials: options?.credentials ?? 'include',
      signal: options?.signal ?? controller.signal,
      headers: buildApiFetchHeaders(options),
    });

    dispatchTotpRequiredIfUnauthorized(response, secureUrl);

    if (!response.ok) {
      await throwApiHttpErrorFromResponse(response, url);
    }

    return (await response.json()) as T;
  } catch (err) {
    throw normalizeApiFetchError(err, effectiveTimeout, url);
  } finally {
    globalThis.clearTimeout(timerId);
  }
}
