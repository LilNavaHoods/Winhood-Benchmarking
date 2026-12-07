#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(scriptDir, '..');
const compiledTool = path.join(rootDir, 'dist-server', 'keystore-tool.mjs');
const sourceTool = path.join(rootDir, 'src', 'security', 'keystoreToolCli.ts');
const args = process.argv.slice(2);

const rawCmd = (args[0] || '').toLowerCase();
const forwardedArgs =
  rawCmd === 'verify-keystore'
    ? ['verify', ...args.slice(1)]
    : rawCmd === 'rotate-master-secret' || rawCmd === 'verify' || rawCmd === 'vault'
      ? args
      : ['vault', ...args];

if (fs.existsSync(compiledTool)) {
  const res = spawnSync(process.execPath, [compiledTool, ...forwardedArgs], {
    stdio: 'inherit',
    shell: false,
  });
  process.exit(res.status ?? 1);
}

const localTsxBin = path.join(
  rootDir,
  'node_modules',
  '.bin',
  process.platform === 'win32' ? 'tsx.cmd' : 'tsx'
);
if (fs.existsSync(localTsxBin) && fs.existsSync(sourceTool)) {
  const res = spawnSync(localTsxBin, [sourceTool, ...forwardedArgs], {
    stdio: 'inherit',
    shell: false,
  });
  process.exit(res.status ?? 1);
}

process.stderr.write(
  'VAULT_CLI_NOT_BUILT: Execute npm run build:server para compilar dist-server/keystore-tool.mjs.\n'
);
process.exit(1);
