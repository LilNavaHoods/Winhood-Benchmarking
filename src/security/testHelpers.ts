import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createWinHoodApp } from '../../server';

export function extractResponseCookies(
  res: Response,
  existing: Record<string, string> = {}
): Record<string, string> {
  const updated = { ...existing };
  const anyHeaders = res.headers as unknown as { getSetCookie?: () => string[] };
  const rawList: string[] =
    typeof anyHeaders.getSetCookie === 'function'
      ? anyHeaders.getSetCookie()
      : res.headers.get('set-cookie')
        ? [res.headers.get('set-cookie') as string]
        : [];
  for (const line of rawList) {
    const pair = line.split(';')[0]?.trim();
    if (!pair) continue;
    const eq = pair.indexOf('=');
    if (eq > 0) {
      const k = pair.slice(0, eq).trim();
      const v = pair.slice(eq + 1).trim();
      if (!v || line.toLowerCase().includes('max-age=0')) {
        delete updated[k];
      } else {
        updated[k] = v;
      }
    }
  }
  return updated;
}

export async function startEphemeralWinHoodServer(tmpPrefix: string): Promise<{
  tmpDataDir: string;
  server: http.Server;
  port: number;
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), tmpPrefix));
  const { app } = await createWinHoodApp({ dataDir: tmpDataDir });
  const server = await new Promise<http.Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    tmpDataDir,
    server,
    port,
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(tmpDataDir, { recursive: true, force: true });
    },
  };
}
