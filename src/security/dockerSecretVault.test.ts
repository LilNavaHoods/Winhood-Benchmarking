import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  KeyManagementService,
  decryptWithAes256GcmEnvelope,
  encryptWithAes256GcmEnvelope,
  type PersistedTrustStore,
} from './KeyManagementService';
import {
  DOCKER_VAULT_APP_ID,
  DOCKER_VAULT_SERVICE_NAME,
  DockerSecretVault,
  InMemoryTestVaultProvider,
  LinuxSecretServiceVaultProvider,
  MacosKeychainVaultProvider,
  WindowsDpapiVaultProvider,
  classifyDockerStartupFailure,
  computeNonSecretKeyId,
  createHostSecretVaultProvider,
  generateCryptographicHexSecret,
  parseEnvFileContent,
  reconcileDockerStartupSecrets,
  writeEnvFileAtomically,
} from './DockerSecretVault';
import { startServer } from '../../server';

function sha256File(filePath: string): string {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function withScopedEnv<T>(overrides: Record<string, string | undefined>, fn: () => T): T {
  const prev: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    return fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

async function withScopedEnvAsync<T>(
  overrides: Record<string, string | undefined>,
  fn: () => Promise<T>
): Promise<T> {
  const prev: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test('Cenários 1 e 2: primeira instalação gera e protege segredos; reinicialização normal reutiliza sem regenerar', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-vault-c12-'));
  try {
    const envFile = path.join(tmpRoot, '.env.docker');
    const storePath = path.join(tmpRoot, 'data', 'keys', 'keystore.json');
    const provider = new InMemoryTestVaultProvider({ available: true });
    const vault = new DockerSecretVault(provider);

    // Cenário 1: primeira instalação (sem volume, sem .env.docker, cofre vazio)
    const first = reconcileDockerStartupSecrets({
      envFilePath: envFile,
      volumeHasPersistedKeys: false,
      vault,
    });
    assert.equal(first.action, 'FIRST_INSTALL_GENERATED');
    assert.equal(first.canProceed, true);
    assert.equal(first.shouldPersistVaultAfterHealth, true);
    assert.equal(fs.existsSync(envFile), true);

    const env1 = parseEnvFileContent(fs.readFileSync(envFile, 'utf8'));
    assert.ok(env1.WINHOOD_KEYSTORE_MASTER_SECRET.length >= 64);
    assert.ok(env1.WINHOOD_SCANNER_WORKER_TOKEN.length >= 64);
    assert.notEqual(env1.WINHOOD_KEYSTORE_MASTER_SECRET, env1.WINHOOD_SCANNER_WORKER_TOKEN);

    // Antes do primeiro boot: verifyExistingKeystore -> NEW_INSTALLATION
    const preBoot = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret: env1.WINHOOD_KEYSTORE_MASTER_SECRET,
    });
    assert.equal(preBoot.state, 'NEW_INSTALLATION');
    assert.equal(preBoot.canProceed, true);

    // Inicializa keystore + Trust Store com o segredo gerado
    withScopedEnv(
      {
        NODE_ENV: 'production',
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_KEYSTORE_MASTER_SECRET: env1.WINHOOD_KEYSTORE_MASTER_SECRET,
        WINHOOD_SCANNER_WORKER_TOKEN: env1.WINHOOD_SCANNER_WORKER_TOKEN,
      },
      () => {
        const status = KeyManagementService.getStatus(storePath);
        assert.equal(status.integrityVerified, true);
        assert.equal(status.trustStoreSeparated, true);
      }
    );

    const trustPath = KeyManagementService.getTrustStorePath(storePath);
    const trustDoc = JSON.parse(fs.readFileSync(trustPath, 'utf8')) as PersistedTrustStore;
    assert.equal(trustDoc.integrityMacVersion, 'WINHOOD-TRUST-MAC-V3');
    assert.match(trustDoc.integrityKeyId || '', /^hkdf-master-[0-9a-f]{16}$/);

    // Etapa 8: somente após inicialização validada, registra segredos no cofre
    const storedMaster = vault.store('master', env1.WINHOOD_KEYSTORE_MASTER_SECRET);
    const storedWorker = vault.store('worker', env1.WINHOOD_SCANNER_WORKER_TOKEN);
    assert.equal(storedMaster.updated, true);
    assert.equal(storedWorker.updated, true);
    assert.equal(vault.verify('master', env1.WINHOOD_KEYSTORE_MASTER_SECRET).matches, true);
    assert.equal(vault.verify('worker', env1.WINHOOD_SCANNER_WORKER_TOKEN).matches, true);

    // Cenário 2: reinicialização normal (volume + .env.docker + cofre consistentes)
    const trustHashBefore = sha256File(trustPath);
    const second = reconcileDockerStartupSecrets({
      envFilePath: envFile,
      volumeHasPersistedKeys: true,
      vault,
    });
    assert.equal(second.action, 'REUSED_EXISTING_VALID');
    assert.equal(second.canProceed, true);
    assert.equal(second.shouldPersistVaultAfterHealth, false);
    assert.equal(second.masterKeyId, first.masterKeyId);
    assert.equal(second.workerKeyId, first.workerKeyId);

    const env2 = parseEnvFileContent(fs.readFileSync(envFile, 'utf8'));
    assert.equal(env2.WINHOOD_KEYSTORE_MASTER_SECRET, env1.WINHOOD_KEYSTORE_MASTER_SECRET);
    assert.equal(env2.WINHOOD_SCANNER_WORKER_TOKEN, env1.WINHOOD_SCANNER_WORKER_TOKEN);

    const verifyExisting = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret: env2.WINHOOD_KEYSTORE_MASTER_SECRET,
    });
    assert.equal(verifyExisting.state, 'VALID_EXISTING_INSTALLATION');
    assert.equal(verifyExisting.canProceed, true);
    assert.equal(verifyExisting.hmacVerified, true);
    assert.equal(verifyExisting.dekUnwrapVerified, true);
    assert.equal(sha256File(trustPath), trustHashBefore);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Cenários 3, 4 e 5: .env.docker removido, com placeholders ou divergente é restaurado do cofre sem alterar o Trust Store', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-vault-c345-'));
  try {
    const envFile = path.join(tmpRoot, '.env.docker');
    const storePath = path.join(tmpRoot, 'data', 'keys', 'keystore.json');
    const masterSecret = generateCryptographicHexSecret(32);
    const workerSecret = generateCryptographicHexSecret(32);
    const vault = new DockerSecretVault(
      new InMemoryTestVaultProvider({
        available: true,
        initialSecrets: { master: masterSecret, worker: workerSecret },
      })
    );

    withScopedEnv(
      {
        NODE_ENV: 'production',
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_KEYSTORE_MASTER_SECRET: masterSecret,
        WINHOOD_SCANNER_WORKER_TOKEN: workerSecret,
      },
      () => {
        KeyManagementService.getStatus(storePath);
      }
    );

    const trustPath = KeyManagementService.getTrustStorePath(storePath);
    const keystoreHashBefore = sha256File(storePath);
    const trustHashBefore = sha256File(trustPath);

    // Cenário 3: .env.docker removido
    const recoveredMissing = reconcileDockerStartupSecrets({
      envFilePath: envFile,
      volumeHasPersistedKeys: true,
      vault,
    });
    assert.equal(recoveredMissing.action, 'RECOVERED_MISSING_ENV');
    assert.equal(recoveredMissing.canProceed, true);
    const envAfterMissing = parseEnvFileContent(fs.readFileSync(envFile, 'utf8'));
    assert.equal(envAfterMissing.WINHOOD_KEYSTORE_MASTER_SECRET, masterSecret);
    assert.equal(envAfterMissing.WINHOOD_SCANNER_WORKER_TOKEN, workerSecret);

    const verifiedRecovered = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret: envAfterMissing.WINHOOD_KEYSTORE_MASTER_SECRET,
      secretRecoveredFromVault: true,
    });
    assert.equal(verifiedRecovered.state, 'SECRET_RECOVERED');
    assert.equal(verifiedRecovered.canProceed, true);

    // Cenário 4: .env.docker com placeholders (preservando WINHOOD_PORT customizado)
    fs.writeFileSync(
      envFile,
      [
        'WINHOOD_PORT=3099',
        'WINHOOD_KEYSTORE_MASTER_SECRET=replace-with-64-hex-chars-generated-by-docker-up-script-00000000',
        'WINHOOD_SCANNER_WORKER_TOKEN=replace-with-64-hex-chars-generated-by-docker-up-script-00000000',
      ].join('\n') + '\n',
      'utf8'
    );
    const recoveredPlaceholder = reconcileDockerStartupSecrets({
      envFilePath: envFile,
      volumeHasPersistedKeys: true,
      vault,
    });
    assert.equal(recoveredPlaceholder.action, 'RECOVERED_PLACEHOLDER_ENV');
    assert.equal(recoveredPlaceholder.canProceed, true);
    const envAfterPlaceholder = parseEnvFileContent(fs.readFileSync(envFile, 'utf8'));
    assert.equal(envAfterPlaceholder.WINHOOD_PORT, '3099');
    assert.equal(envAfterPlaceholder.WINHOOD_KEYSTORE_MASTER_SECRET, masterSecret);
    assert.equal(envAfterPlaceholder.WINHOOD_SCANNER_WORKER_TOKEN, workerSecret);

    // Cenário 5: .env.docker com segredo divergente
    const wrongMaster = generateCryptographicHexSecret(32);
    const mismatchReport = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret: wrongMaster,
    });
    assert.equal(mismatchReport.state, 'SECRET_MISMATCH');
    assert.equal(mismatchReport.canProceed, false);
    assert.equal(mismatchReport.errorCode, 'TRUST_STORE_SECRET_MISMATCH');
    assert.equal(mismatchReport.secretMatchesTrustStore, false);

    writeEnvFileAtomically(envFile, {
      WINHOOD_KEYSTORE_MASTER_SECRET: wrongMaster,
      WINHOOD_SCANNER_WORKER_TOKEN: workerSecret,
    });
    const restoredDivergent = reconcileDockerStartupSecrets({
      envFilePath: envFile,
      volumeHasPersistedKeys: true,
      vault,
    });
    assert.equal(restoredDivergent.action, 'RESTORED_DIVERGENT_ENV');
    assert.equal(restoredDivergent.canProceed, true);
    const envAfterDivergent = parseEnvFileContent(fs.readFileSync(envFile, 'utf8'));
    assert.equal(envAfterDivergent.WINHOOD_KEYSTORE_MASTER_SECRET, masterSecret);

    // Nenhuma alteração no volume persistido durante todos os cenários
    assert.equal(sha256File(storePath), keystoreHashBefore);
    assert.equal(sha256File(trustPath), trustHashBefore);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Cenários 6 e 7: Trust Store adulterado bloqueia startup e segredo indisponível em volume existente exige RECOVERY_REQUIRED sem gerar nova chave', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-vault-c67-'));
  try {
    const dataDir = path.join(tmpRoot, 'data');
    const storePath = path.join(dataDir, 'keys', 'keystore.json');
    const envFile = path.join(tmpRoot, '.env.docker');
    const masterSecret = generateCryptographicHexSecret(32);
    const workerSecret = generateCryptographicHexSecret(32);

    withScopedEnv(
      {
        NODE_ENV: 'production',
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_KEYSTORE_MASTER_SECRET: masterSecret,
        WINHOOD_SCANNER_WORKER_TOKEN: workerSecret,
      },
      () => {
        KeyManagementService.getStatus(storePath);
      }
    );

    const trustPath = KeyManagementService.getTrustStorePath(storePath);
    const keystoreHash = sha256File(storePath);
    const trustHashOriginal = sha256File(trustPath);

    // Cenário 7: volume existente sem .env.docker e sem cofre
    const emptyVault = new DockerSecretVault(new InMemoryTestVaultProvider({ available: false }));
    const blocked = reconcileDockerStartupSecrets({
      envFilePath: envFile,
      volumeHasPersistedKeys: true,
      vault: emptyVault,
    });
    assert.equal(blocked.action, 'RECOVERY_REQUIRED');
    assert.equal(blocked.canProceed, false);
    assert.equal(blocked.errorCode, 'SECRET_RECOVERY_REQUIRED');
    assert.equal(fs.existsSync(envFile), false, 'Nunca criar .env.docker com chave nova em volume existente');
    assert.equal(sha256File(storePath), keystoreHash);
    assert.equal(sha256File(trustPath), trustHashOriginal);

    const missingSecretCheck = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret: '',
    });
    assert.equal(missingSecretCheck.state, 'RECOVERY_REQUIRED');
    assert.equal(missingSecretCheck.canProceed, false);

    // Cenário 6: Trust Store adulterado com o MESMO segredo válido
    const tampered = JSON.parse(fs.readFileSync(trustPath, 'utf8')) as PersistedTrustStore;
    tampered.monotonicSequence = 9999; // altera corpo canônico mantendo integrityKeyId e integrityMacHex antigos
    fs.writeFileSync(trustPath, JSON.stringify(tampered, null, 2), 'utf8');
    const tamperedHash = sha256File(trustPath);

    const tamperedCheck = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret,
    });
    assert.equal(tamperedCheck.state, 'TRUST_STORE_TAMPERED');
    assert.equal(tamperedCheck.canProceed, false);
    assert.equal(tamperedCheck.errorCode, 'TRUST_STORE_INTEGRITY_VIOLATION');
    assert.equal(tamperedCheck.secretMatchesTrustStore, true);
    assert.equal(sha256File(trustPath), tamperedHash, 'Falha de validação nunca sobrescreve Trust Store');

    // startServer bloqueia antes de qualquer escrita
    await withScopedEnvAsync(
      {
        NODE_ENV: 'production',
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_KEYSTORE_MASTER_SECRET: masterSecret,
        WINHOOD_SCANNER_WORKER_TOKEN: workerSecret,
        WINHOOD_KEYSTORE_PATH: undefined,
      },
      async () => {
        await assert.rejects(
          () => startServer({ dataDir, port: 0, host: '127.0.0.1', enableVite: false }),
          /TRUST_STORE_INTEGRITY_VIOLATION/
        );
      }
    );

    // Classificador de logs fatais identifica todos os códigos obrigatórios sem timeout genérico
    for (const code of [
      'TRUST_STORE_SECRET_MISMATCH',
      'TRUST_STORE_INTEGRITY_VIOLATION',
      'TRUST_STORE_CORRUPTED',
      'KEYSTORE_INTEGRITY_VIOLATION',
      'KEYSTORE_PRODUCTION_PROVIDER_REQUIRED',
      'KEYSTORE_KEK_CORRUPTED',
    ]) {
      const diag = classifyDockerStartupFailure(`Error: ${code}: falha simulada no backend`);
      assert.ok(diag, `Expected diagnosis for ${code}`);
      assert.equal(diag?.fatal, true);
      assert.equal(diag?.errorCode, code);
      assert.match(diag?.preservedDataNotice || '', /preservados/i);
    }
    assert.equal(classifyDockerStartupFailure('WinHood listening on port 3000'), null);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Cenário 8: rotação criptográfica controlada preserva leitura de dados antigos e atualiza cofre, .env.docker e Trust Store', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-vault-c8-'));
  try {
    const storePath = path.join(tmpRoot, 'data', 'keys', 'keystore.json');
    const envFile = path.join(tmpRoot, '.env.docker');
    const oldMaster = generateCryptographicHexSecret(32);
    const workerToken = generateCryptographicHexSecret(32);
    const vault = new DockerSecretVault(
      new InMemoryTestVaultProvider({
        available: true,
        initialSecrets: { master: oldMaster, worker: workerToken },
      })
    );
    writeEnvFileAtomically(envFile, {
      WINHOOD_KEYSTORE_MASTER_SECRET: oldMaster,
      WINHOOD_SCANNER_WORKER_TOKEN: workerToken,
    });

    // Inicializa instalação e cifra um segredo de negócio usando a chave AES do cofre
    let encryptedRecord: ReturnType<typeof encryptWithAes256GcmEnvelope> | null = null;
    let originalVaultKeyId = '';
    withScopedEnv(
      {
        NODE_ENV: 'production',
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_KEYSTORE_MASTER_SECRET: oldMaster,
        WINHOOD_SCANNER_WORKER_TOKEN: workerToken,
      },
      () => {
        const vaultKey = KeyManagementService.getActiveVaultAesKey(storePath);
        originalVaultKeyId = vaultKey.keyId;
        encryptedRecord = encryptWithAes256GcmEnvelope(
          'dados-sensiveis-persistidos-antes-da-rotacao',
          vaultKey.keyBuffer,
          'winhood:test:data'
        );
      }
    );

    // Tentativa com segredo atual incorreto deve falhar sem alterar nada
    const storeHashBefore = sha256File(storePath);
    assert.throws(
      () =>
        KeyManagementService.rotateMasterSecret({
          currentMasterSecret: generateCryptographicHexSecret(32),
          storePath,
        }),
      /KEYSTORE_ROTATION_PRECHECK_FAILED/
    );
    assert.equal(sha256File(storePath), storeHashBefore);

    // Executa rotação controlada completa
    const rot = vault.rotateMasterSecretWithVault({
      storePath,
      envFilePath: envFile,
    });
    assert.equal(rot.rotated, true);
    assert.equal(rot.verifiedAfterRotation, true);
    assert.equal(rot.vaultUpdated, true);
    assert.equal(rot.envUpdated, true);
    assert.notEqual(rot.newMasterSecret, oldMaster);
    assert.notEqual(rot.previousIntegrityKeyId, rot.newIntegrityKeyId);
    assert.equal(fs.existsSync(path.join(rot.backupDir, 'keystore.json')), true);
    assert.equal(fs.existsSync(path.join(rot.backupDir, 'trust-store.json')), true);

    // Cofre e .env.docker possuem a nova chave
    assert.equal(vault.verify('master', rot.newMasterSecret).matches, true);
    assert.equal(
      parseEnvFileContent(fs.readFileSync(envFile, 'utf8')).WINHOOD_KEYSTORE_MASTER_SECRET,
      rot.newMasterSecret
    );

    // Segredo antigo agora retorna TRUST_STORE_SECRET_MISMATCH; novo retorna VALID_EXISTING_INSTALLATION
    const oldCheck = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret: oldMaster,
    });
    assert.equal(oldCheck.state, 'SECRET_MISMATCH');
    assert.equal(oldCheck.errorCode, 'TRUST_STORE_SECRET_MISMATCH');

    const newCheck = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret: rot.newMasterSecret,
    });
    assert.equal(newCheck.state, 'VALID_EXISTING_INSTALLATION');
    assert.equal(newCheck.canProceed, true);

    // Dados cifrados ANTES da rotação continuam 100% legíveis sob a nova chave mestra
    withScopedEnv(
      {
        NODE_ENV: 'production',
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_KEYSTORE_MASTER_SECRET: rot.newMasterSecret,
        WINHOOD_SCANNER_WORKER_TOKEN: workerToken,
      },
      () => {
        const keyBuf = KeyManagementService.getVaultKeyBufferByKeyId(originalVaultKeyId, storePath);
        assert.ok(keyBuf);
        const decrypted = decryptWithAes256GcmEnvelope(encryptedRecord!, keyBuf!, 'winhood:test:data');
        assert.equal(decrypted, 'dados-sensiveis-persistidos-antes-da-rotacao');
      }
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Cenário 9: persistência após restart real do servidor com remoção e reconstrução automática de .env.docker', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-vault-c9-'));
  try {
    const dataDir = path.join(tmpRoot, 'data');
    const envFile = path.join(tmpRoot, '.env.docker');
    const vault = new DockerSecretVault(new InMemoryTestVaultProvider({ available: true }));

    // 1. Primeira inicialização gera segredos
    const rec1 = reconcileDockerStartupSecrets({
      envFilePath: envFile,
      volumeHasPersistedKeys: false,
      vault,
    });
    assert.equal(rec1.action, 'FIRST_INSTALL_GENERATED');
    const env1 = parseEnvFileContent(fs.readFileSync(envFile, 'utf8'));

    let trustKeyIdBoot1 = '';
    let keystoreShaBoot1 = '';
    let trustShaBoot1 = '';
    await withScopedEnvAsync(
      {
        NODE_ENV: 'production',
        WINHOOD_DATA_DIR: dataDir,
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_DEPLOYMENT_MODE: 'LOCAL_WEB',
        WINHOOD_RUNTIME_ENV: 'DOCKER_LOCAL_WEB',
        WINHOOD_KEYSTORE_MASTER_SECRET: env1.WINHOOD_KEYSTORE_MASTER_SECRET,
        WINHOOD_SCANNER_WORKER_TOKEN: env1.WINHOOD_SCANNER_WORKER_TOKEN,
        WINHOOD_KEYSTORE_PATH: undefined,
      },
      async () => {
        const srv1 = await startServer({ dataDir, port: 0, host: '127.0.0.1', enableVite: false });
        try {
          const healthRes = await fetch(`${srv1.url}/api/health`);
          assert.equal(healthRes.status, 200);
          // Força criação do keystore/trust-store no volume
          KeyManagementService.getStatus(path.join(dataDir, 'keys', 'keystore.json'));
          const trustRaw = fs.readFileSync(path.join(dataDir, 'keys', 'trust-store.json'));
          const keystoreRaw = fs.readFileSync(path.join(dataDir, 'keys', 'keystore.json'));
          trustShaBoot1 = crypto.createHash('sha256').update(trustRaw).digest('hex');
          keystoreShaBoot1 = crypto.createHash('sha256').update(keystoreRaw).digest('hex');
          const trustDoc = JSON.parse(trustRaw.toString('utf8')) as PersistedTrustStore;
          trustKeyIdBoot1 = trustDoc.integrityKeyId || '';
          assert.ok(trustKeyIdBoot1.startsWith('hkdf-master-'));
        } finally {
          await srv1.close();
        }
      }
    );

    // Etapa 8: após healthcheck bem-sucedido, grava segredos no cofre
    vault.store('master', env1.WINHOOD_KEYSTORE_MASTER_SECRET);
    vault.store('worker', env1.WINHOOD_SCANNER_WORKER_TOKEN);

    // 2. Simula remoção do .env.docker antes do restart
    fs.unlinkSync(envFile);
    assert.equal(fs.existsSync(envFile), false);

    // Reconciliação recupera automaticamente do cofre
    const rec2 = reconcileDockerStartupSecrets({
      envFilePath: envFile,
      volumeHasPersistedKeys: true,
      vault,
    });
    assert.equal(rec2.action, 'RECOVERED_MISSING_ENV');
    assert.equal(rec2.canProceed, true);
    const env2 = parseEnvFileContent(fs.readFileSync(envFile, 'utf8'));
    assert.equal(env2.WINHOOD_KEYSTORE_MASTER_SECRET, env1.WINHOOD_KEYSTORE_MASTER_SECRET);

    // 3. Restart real do backend com .env.docker reconstruído
    await withScopedEnvAsync(
      {
        NODE_ENV: 'production',
        WINHOOD_DATA_DIR: dataDir,
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_DEPLOYMENT_MODE: 'LOCAL_WEB',
        WINHOOD_RUNTIME_ENV: 'DOCKER_LOCAL_WEB',
        WINHOOD_KEYSTORE_MASTER_SECRET: env2.WINHOOD_KEYSTORE_MASTER_SECRET,
        WINHOOD_SCANNER_WORKER_TOKEN: env2.WINHOOD_SCANNER_WORKER_TOKEN,
        WINHOOD_KEYSTORE_PATH: undefined,
      },
      async () => {
        const srv2 = await startServer({ dataDir, port: 0, host: '127.0.0.1', enableVite: false });
        try {
          const healthRes = await fetch(`${srv2.url}/api/health`);
          assert.equal(healthRes.status, 200);
          const trustRawAfter = fs.readFileSync(path.join(dataDir, 'keys', 'trust-store.json'));
          const keystoreRawAfter = fs.readFileSync(path.join(dataDir, 'keys', 'keystore.json'));
          assert.equal(
            crypto.createHash('sha256').update(trustRawAfter).digest('hex'),
            trustShaBoot1
          );
          assert.equal(
            crypto.createHash('sha256').update(keystoreRawAfter).digest('hex'),
            keystoreShaBoot1
          );
          const trustDocAfter = JSON.parse(trustRawAfter.toString('utf8')) as PersistedTrustStore;
          assert.equal(trustDocAfter.integrityKeyId, trustKeyIdBoot1);
        } finally {
          await srv2.close();
        }
      }
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Cenário 10: compatibilidade retroativa com Trust Stores legados sem integrityKeyId/integrityMacVersion', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-vault-c10-'));
  try {
    const storePath = path.join(tmpRoot, 'data', 'keys', 'keystore.json');
    const masterSecret = generateCryptographicHexSecret(32);
    const workerSecret = generateCryptographicHexSecret(32);

    withScopedEnv(
      {
        NODE_ENV: 'production',
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_KEYSTORE_MASTER_SECRET: masterSecret,
        WINHOOD_SCANNER_WORKER_TOKEN: workerSecret,
      },
      () => {
        KeyManagementService.getStatus(storePath);
      }
    );

    // Converte trust-store.json para formato legado v2 (sem integrityKeyId nem integrityMacVersion)
    const trustPath = KeyManagementService.getTrustStorePath(storePath);
    const doc = JSON.parse(fs.readFileSync(trustPath, 'utf8')) as PersistedTrustStore;
    delete doc.integrityKeyId;
    delete doc.integrityMacVersion;
    fs.writeFileSync(trustPath, JSON.stringify(doc, null, 2), 'utf8');

    // Com o segredo correto, o Trust Store legado continua 100% válido
    const legacyValid = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret,
    });
    assert.equal(legacyValid.state, 'VALID_EXISTING_INSTALLATION');
    assert.equal(legacyValid.canProceed, true);
    assert.equal(legacyValid.legacyTrustStoreWithoutKeyId, true);
    assert.equal(legacyValid.hmacVerified, true);

    // Com segredo errado em Trust Store legado, bloqueia e registra a limitação diagnóstica sem afirmar adulteração
    const legacyWrong = KeyManagementService.verifyExistingKeystore({
      customPath: storePath,
      masterSecret: generateCryptographicHexSecret(32),
    });
    assert.equal(legacyWrong.canProceed, false);
    assert.equal(legacyWrong.errorCode, 'TRUST_STORE_INTEGRITY_VIOLATION');
    assert.ok(
      legacyWrong.diagnostics.some((d) => d.includes('integrityKeyId ausente')),
      'Deve informar limitação diagnóstica para Trust Store legado'
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Segurança do Cofre, separação de domínios, provedores nativos e contratos PowerShell/Bash', () => {
  const master = generateCryptographicHexSecret(32);
  const worker = generateCryptographicHexSecret(32);
  const provider = new InMemoryTestVaultProvider({ available: true });
  const vault = new DockerSecretVault(provider);

  // Separação de domínios no KeyManagementService (master !== worker)
  withScopedEnv(
    {
      WINHOOD_KEYSTORE_MASTER_SECRET: master,
      WINHOOD_SCANNER_WORKER_TOKEN: master,
    },
    () => {
      assert.throws(() => KeyManagementService.assertSecretDomainSeparation(), /KEYSTORE_SECRET_DOMAIN_VIOLATION/);
    }
  );

  // Proteção contra sobrescrita silenciosa, placeholder e colisão master/worker no cofre
  vault.store('master', master);
  assert.throws(() => vault.store('master', generateCryptographicHexSecret(32)), /VAULT_OVERWRITE_BLOCKED/);
  assert.throws(() => vault.store('worker', master), /VAULT_SECRET_DOMAIN_VIOLATION/);
  assert.throws(
    () => vault.store('worker', 'replace-with-64-hex-chars-generated-by-docker-up-script-00000000'),
    /VAULT_WEAK_OR_PLACEHOLDER_SECRET/
  );
  vault.store('worker', worker);

  // Identificador não-secreto nunca contém o segredo
  const keyId = computeNonSecretKeyId('master', master);
  assert.ok(!keyId.includes(master.slice(0, 12)));
  assert.equal(DOCKER_VAULT_APP_ID, 'winhood-benchmarking');
  assert.equal(DOCKER_VAULT_SERVICE_NAME, 'winhood-benchmarking-docker');

  // Provedores nativos: caminhos, simulação de indisponibilidade e zero fallback em texto aberto
  withScopedEnv({ WINHOOD_SIMULATE_DPAPI_UNAVAILABLE: 'true', WINHOOD_SIMULATE_KEYRING_UNAVAILABLE: 'true' }, () => {
    const dpapi = new WindowsDpapiVaultProvider(path.join(os.tmpdir(), 'winhood-dpapi-test'));
    assert.equal(dpapi.isAvailable(), false);
    assert.equal(dpapi.getSecret('master'), null);
    assert.ok(dpapi.getSlotFilePath('master').endsWith('winhood-benchmarking.master.dpapi'));
    assert.ok(dpapi.getMetadataFilePath().endsWith('metadata.json'));
    assert.throws(() => dpapi.storeSecret('master', master), /VAULT_PROVIDER_UNAVAILABLE/);

    const macos = new MacosKeychainVaultProvider();
    assert.equal(macos.isAvailable(), false);
    assert.equal(macos.getSecret('master'), null);
    assert.ok(macos.getStorageLocation().includes(DOCKER_VAULT_SERVICE_NAME));
    assert.throws(() => macos.storeSecret('master', master), /VAULT_PROVIDER_UNAVAILABLE/);

    const linux = new LinuxSecretServiceVaultProvider();
    assert.equal(linux.isAvailable(), false);
    assert.equal(linux.getSecret('master'), null);
    assert.ok(linux.getStorageLocation().includes(DOCKER_VAULT_APP_ID));
    assert.throws(() => linux.storeSecret('master', master), /VAULT_PROVIDER_UNAVAILABLE/);

    const hostProvider = createHostSecretVaultProvider();
    assert.ok(['WINDOWS_DPAPI', 'MACOS_KEYCHAIN', 'LINUX_SECRET_SERVICE'].includes(hostProvider.providerId));
  });

  // Validação de sintaxe Bash e contratos obrigatórios PowerShell/Bash
  const rootDir = process.cwd();
  if (process.platform !== 'win32') {
    execFileSync('bash', ['-n', path.join(rootDir, 'scripts', 'docker-secret-vault.sh')], { encoding: 'utf8' });
    execFileSync('bash', ['-n', path.join(rootDir, 'scripts', 'docker-up.sh')], { encoding: 'utf8' });
  }

  const vaultPs1 = fs.readFileSync(path.join(rootDir, 'scripts', 'docker-secret-vault.ps1'), 'utf8');
  assert.match(vaultPs1, /System\.Security\.Cryptography\.ProtectedData/);
  assert.match(vaultPs1, /DataProtectionScope\]::CurrentUser/);
  assert.match(vaultPs1, /icacls\.exe/);
  assert.match(vaultPs1, /metadata\.json/);

  const upPs1 = fs.readFileSync(path.join(rootDir, 'scripts', 'docker-up.ps1'), 'utf8');
  assert.match(upPs1, /docker-secret-vault\.ps1/);
  assert.match(upPs1, /SECRET_RECOVERY_REQUIRED/);
  assert.match(upPs1, /\[switch\]\$RotateKeystoreSecret/);
  assert.match(upPs1, /TRUST_STORE_SECRET_MISMATCH/);
  assert.match(upPs1, /TRUST_STORE_INTEGRITY_VIOLATION/);
  assert.doesNotMatch(upPs1, /down\s+-v/i, 'docker-up.ps1 nunca pode executar docker compose down -v');

  const upSh = fs.readFileSync(path.join(rootDir, 'scripts', 'docker-up.sh'), 'utf8');
  assert.match(upSh, /docker-secret-vault\.sh/);
  assert.match(upSh, /SECRET_RECOVERY_REQUIRED/);
  assert.match(upSh, /--rotate-keystore-secret/);
  assert.match(upSh, /TRUST_STORE_SECRET_MISMATCH/);
  assert.match(upSh, /TRUST_STORE_INTEGRITY_VIOLATION/);
  assert.doesNotMatch(upSh, /down\s+-v/i, 'docker-up.sh nunca pode executar docker compose down -v');
});

test('keystoreToolCli executa verify, rotate-master-secret e subcomandos do cofre sem vazar segredos', async () => {
  const { runKeystoreToolCli } = await import('./keystoreToolCli');
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-cli-vault-'));
  try {
    const dataDir = path.join(tmpRoot, 'data');
    const storePath = path.join(dataDir, 'keys', 'keystore.json');
    const envFile = path.join(tmpRoot, '.env.docker');
    const provider = new InMemoryTestVaultProvider({ available: true });
    const master1 = generateCryptographicHexSecret(32);
    const master2 = generateCryptographicHexSecret(32);
    const worker1 = generateCryptographicHexSecret(32);

    // vault store/get/verify/status/restore/reconcile/diagnose-logs
    const st1 = runKeystoreToolCli(['vault', 'store', '--slot', 'master'], {
      stdinText: master1,
      vaultProvider: provider,
    });
    assert.equal(st1.exitCode, 0);
    assert.ok(!st1.stdout.includes(master1), 'store nunca deve imprimir o segredo em stdout');

    const st2 = runKeystoreToolCli(['vault', 'store', '--slot', 'worker'], {
      stdinText: worker1,
      vaultProvider: provider,
    });
    assert.equal(st2.exitCode, 0);

    const statusRes = runKeystoreToolCli(['vault', 'status'], { vaultProvider: provider });
    assert.equal(statusRes.exitCode, 0);
    assert.equal(JSON.parse(statusRes.stdout).hasMaster, true);

    const getRes = runKeystoreToolCli(['vault', 'get', 'master'], { vaultProvider: provider });
    assert.equal(getRes.exitCode, 0);
    assert.equal(getRes.stdout, master1);

    const verOk = runKeystoreToolCli(['vault', 'verify', 'master'], {
      stdinText: master1,
      vaultProvider: provider,
    });
    assert.equal(verOk.exitCode, 0);

    const verBad = runKeystoreToolCli(['vault', 'verify', 'master'], {
      stdinText: master2,
      vaultProvider: provider,
    });
    assert.equal(verBad.exitCode, 2);

    const restoreRes = runKeystoreToolCli(['vault', 'restore', '--env-file', envFile, '--port', '3055'], {
      vaultProvider: provider,
    });
    assert.equal(restoreRes.exitCode, 0);
    assert.equal(parseEnvFileContent(fs.readFileSync(envFile, 'utf8')).WINHOOD_PORT, '3055');

    const recRes = runKeystoreToolCli(['vault', 'reconcile', '--env-file', envFile, '--volume-has-keys'], {
      vaultProvider: provider,
    });
    assert.equal(recRes.exitCode, 0);

    const diagRes = runKeystoreToolCli(['vault', 'diagnose-logs'], {
      stdinText: 'TRUST_STORE_SECRET_MISMATCH: falha simulada',
    });
    assert.equal(diagRes.exitCode, 0);
    assert.equal(JSON.parse(diagRes.stdout).errorCode, 'TRUST_STORE_SECRET_MISMATCH');

    // verify + rotate-master-secret via CLI
    withScopedEnv(
      {
        NODE_ENV: 'production',
        WINHOOD_KEYSTORE_MODE: 'PRODUCTION_SECURE',
        WINHOOD_KEYSTORE_MASTER_SECRET: master1,
        WINHOOD_SCANNER_WORKER_TOKEN: worker1,
      },
      () => {
        KeyManagementService.getStatus(storePath);
        const verifyCli = runKeystoreToolCli(['verify', '--data-dir', dataDir]);
        assert.equal(verifyCli.exitCode, 0);
        assert.equal(JSON.parse(verifyCli.stdout).state, 'VALID_EXISTING_INSTALLATION');

        const rotateCli = runKeystoreToolCli(['rotate-master-secret', '--data-dir', dataDir], {
          stdinText: JSON.stringify({ currentMasterSecret: master1, newMasterSecret: master2 }),
        });
        assert.equal(rotateCli.exitCode, 0);
        const parsedRot = JSON.parse(rotateCli.stdout);
        assert.equal(parsedRot.rotated, true);
        assert.equal(parsedRot.verifiedAfterRotation, true);
        assert.ok(!rotateCli.stdout.includes(master2), 'CLI de rotação nunca imprime o novo segredo em stdout');
      }
    );

    const badCmd = runKeystoreToolCli(['unknown-command']);
    assert.equal(badCmd.exitCode, 2);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
