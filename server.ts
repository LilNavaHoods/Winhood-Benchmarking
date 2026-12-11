import fs from 'node:fs';
import type http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { resolveWinHoodDataRoot } from './src/storage/WinHoodPaths';
import { KeyManagementService } from './src/security/KeyManagementService';
import {
  parseValidPortNumber,
  resolveDeploymentMode,
  resolveRuntimeEnv,
  resolveTrustProxyConfig,
  type DeploymentMode,
  type RuntimeEnv,
} from './src/server/securityMiddleware';
import { registerGracefulShutdown } from './src/server/gracefulShutdown';
import { EphemeralWorkspaceManager } from './src/execution/EphemeralWorkspaceManager';
import {
  PORT,
  attachWinHoodApiFallbacks,
  attachWinHoodCoreMiddlewares,
  createWinHoodServerContext,
  type CreateWinHoodAppOptions,
  type OperatorActor,
  type StartWinHoodServerOptions,
  type StartedWinHoodServer,
  type WinHoodServerContext,
} from './src/server/serverContext';
import { registerHealthAndSystemRoutes } from './src/server/routes/healthAndSystemRoutes';
import { registerSecurityAndTotpRoutes } from './src/server/routes/securityAndTotpRoutes';
import { registerProjectsAndBackupsRoutes } from './src/server/routes/projectsAndBackupsRoutes';
import { registerBenchmarksAndTriageRoutes } from './src/server/routes/benchmarksAndTriageRoutes';
import { registerScannerWorkerAndSonarRoutes } from './src/server/routes/scannerWorkerAndSonarRoutes';
import { registerSecurityHotspotsRoutes } from './src/server/routes/securityHotspotsRoutes';
import { registerOllamaTranslatorRoutes } from './src/server/routes/ollamaTranslatorRoutes';
import { registerAIAssistantRoutes } from './src/server/routes/aiAssistantRoutes';

export {
  resolveDeploymentMode,
  resolveRuntimeEnv,
  resolveTrustProxyConfig,
};
export type {
  CreateWinHoodAppOptions,
  DeploymentMode,
  OperatorActor,
  RuntimeEnv,
  StartWinHoodServerOptions,
  StartedWinHoodServer,
  WinHoodServerContext,
};

export async function createWinHoodApp(options?: CreateWinHoodAppOptions) {
  const app = express();
  const ctx = createWinHoodServerContext(app, options);

  attachWinHoodCoreMiddlewares(app, ctx);

  registerHealthAndSystemRoutes(app, ctx);
  registerSecurityAndTotpRoutes(app, ctx);
  registerProjectsAndBackupsRoutes(app, ctx);
  registerBenchmarksAndTriageRoutes(app, ctx);
  registerScannerWorkerAndSonarRoutes(app, ctx);
  registerSecurityHotspotsRoutes(app, ctx);
  registerOllamaTranslatorRoutes(app, ctx);
  registerAIAssistantRoutes(app, ctx);

  attachWinHoodApiFallbacks(app);

  return {
    app,
    dbManager: ctx.dbManager,
    totpService: ctx.totpService,
    scannerJobOrchestrator: ctx.scannerJobOrchestrator,
    deploymentMode: ctx.deploymentMode,
    runtimeEnv: ctx.runtimeEnv,
    trustProxyConfig: ctx.trustProxyConfig,
    registerAllowedLocalPort: ctx.registerAllowedLocalPort,
    getDb: () => ctx.db,
    flushPendingSave: ctx.flushPendingDatabaseSave,
    dispose: () => {
      ctx.scannerJobOrchestrator.cancelAllPendingAndRunning();
      ctx.flushPendingDatabaseSave();
      ctx.remoteAuthFailureTracker.dispose();
      EphemeralWorkspaceManager.cleanupAllActiveWorkspaces();
    },
  };
}

async function mountFrontendAssets(
  app: express.Express,
  options?: StartWinHoodServerOptions,
  isElectronDesktop = false
): Promise<void> {
  const shouldEnableVite =
    options?.enableVite !== undefined
      ? options.enableVite
      : process.env.NODE_ENV !== 'production' && !isElectronDesktop;

  if (shouldEnableVite) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
    return;
  }

  const distPath = options?.distPath || path.resolve(process.cwd(), 'dist');
  if (fs.existsSync(distPath)) {
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      if (req.path === '/api' || req.path.startsWith('/api/')) {
        return res.status(404).json({ error: 'ENDPOINT_NOT_FOUND' });
      }
      return res.sendFile(path.join(distPath, 'index.html'));
    });
  }
}

function resolveBindHost(
  options?: StartWinHoodServerOptions,
  isElectronDesktop = false
): string {
  if (options?.host) return options.host;
  if (isElectronDesktop) return '127.0.0.1';
  if (process.env.WINHOOD_ALLOW_NETWORK_BIND === 'true') {
    return process.env.WINHOOD_BIND_HOST || '0.0.0.0';
  }
  return '127.0.0.1';
}

function isElectronDesktopRuntime(options?: StartWinHoodServerOptions): boolean {
  return (
    options?.environment === 'ELECTRON_DESKTOP' ||
    options?.environment === 'WINDOWS_PACKAGED' ||
    process.env.WINHOOD_RUNTIME_ENV === 'ELECTRON_DESKTOP'
  );
}

async function bindWithElectronPortFallback(
  app: express.Express,
  bindHost: string,
  requestedPort: number,
  isElectronDesktop: boolean,
  dispose: () => void
): Promise<http.Server> {
  const listenOnPort = (portToTry: number): Promise<http.Server> =>
    new Promise((resolve, reject) => {
      const srv = app.listen(portToTry, bindHost, () => resolve(srv));
      srv.once('error', (err: NodeJS.ErrnoException) => reject(err));
    });

  try {
    return await listenOnPort(requestedPort);
  } catch (err: unknown) {
    const errCode = (err as NodeJS.ErrnoException | undefined)?.code;
    if (errCode === 'EADDRINUSE' && isElectronDesktop && requestedPort !== 0) {
      return listenOnPort(0);
    }
    dispose();
    throw err;
  }
}

export async function startServer(
  options?: StartWinHoodServerOptions
): Promise<StartedWinHoodServer> {
  const dataDir = resolveWinHoodDataRoot(options?.dataDir);
  const effectiveKeystorePath =
    process.env.WINHOOD_KEYSTORE_PATH || path.join(dataDir, 'keys', 'keystore.json');
  const preStartupCheck = KeyManagementService.verifyExistingKeystore({
    customPath: effectiveKeystorePath,
  });
  if (!preStartupCheck.canProceed) {
    const code = preStartupCheck.errorCode || preStartupCheck.state;
    throw new Error(
      `${code}: Verificação pré-inicialização do keystore bloqueou o startup (${preStartupCheck.state}). ${preStartupCheck.diagnostics.join(' ')}`
    );
  }
  const { app, dispose, registerAllowedLocalPort } = await createWinHoodApp({
    dataDir,
    deploymentMode: options?.deploymentMode,
    remoteApiToken: options?.remoteApiToken,
    trustProxy: options?.trustProxy,
    environment: options?.environment,
    host: options?.host,
    port: options?.port,
  });

  const isElectronDesktop = isElectronDesktopRuntime(options);
  await mountFrontendAssets(app, options, isElectronDesktop);

  const bindHost = resolveBindHost(options, isElectronDesktop);
  const requestedPort = options?.port !== undefined ? options.port : PORT;
  const server = await bindWithElectronPortFallback(
    app,
    bindHost,
    requestedPort,
    isElectronDesktop,
    dispose
  );

  const addr = server.address();
  const effectivePort =
    typeof addr === 'object' && addr !== null ? addr.port : requestedPort;
  registerAllowedLocalPort(effectivePort);
  const effectiveUrl = `http://${bindHost === '0.0.0.0' ? '127.0.0.1' : bindHost}:${effectivePort}`;

  const shutdownController = registerGracefulShutdown({
    server,
    onBeforeClose: () => {
      dispose();
    },
    onAfterClose: () => {
      EphemeralWorkspaceManager.cleanupAllActiveWorkspaces();
    },
    signals: isEntrypoint ? ['SIGINT', 'SIGTERM'] : [],
    exitProcess: isEntrypoint,
    enableIpcShutdown: isEntrypoint,
  });

  console.log(`WinHood Benchmark Server listening on http://${bindHost}:${effectivePort}`);

  return {
    app,
    server,
    host: bindHost,
    port: effectivePort,
    url: effectiveUrl,
    dataDir,
    close: async () => {
      shutdownController.unregister();
      await shutdownController.shutdown('SERVER_CLOSE');
    },
  };
}

function parseServerCliArgs(argv: string[]): Pick<StartWinHoodServerOptions, 'port' | 'host'> {
  const parsed: Pick<StartWinHoodServerOptions, 'port' | 'host'> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--port' && i + 1 < argv.length) {
      const portNum = parseValidPortNumber(argv[++i]);
      if (portNum !== null) parsed.port = portNum;
    } else if (token.startsWith('--port=')) {
      const portNum = parseValidPortNumber(token.slice('--port='.length));
      if (portNum !== null) parsed.port = portNum;
    } else if (token === '--host' && i + 1 < argv.length) {
      const hostVal = argv[++i].trim();
      if (hostVal && /^[a-zA-Z0-9.:-]+$/.test(hostVal)) parsed.host = hostVal;
    } else if (token.startsWith('--host=')) {
      const hostVal = token.slice('--host='.length).trim();
      if (hostVal && /^[a-zA-Z0-9.:-]+$/.test(hostVal)) parsed.host = hostVal;
    }
  }
  return parsed;
}

const isEntrypoint =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntrypoint) {
  const cliOptions = parseServerCliArgs(process.argv.slice(2));
  void startServer(cliOptions).catch((err) => {
    console.error('Failed to start WinHood server:', err);
    process.exit(1);
  });
}
