import crypto from 'node:crypto';
import type express from 'express';
import QRCode from 'qrcode';
import { computeSha256 } from '../../engine/scoringEngine';
import { MqrBridgeConnection } from '../../integrations/mqr-bridge/SonarConnection';
import { KeyManagementService } from '../../security/KeyManagementService';
import { EncryptedArtifactStore } from '../../storage/EncryptedArtifactStore';
import {
  DEFAULT_LOCAL_OPERATOR,
  appendAuditLog,
  type WinHoodServerContext,
} from '../serverContext';

function formatErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return fallback;
}

export function registerSecurityAndTotpRoutes(
  app: express.Express,
  ctx: WinHoodServerContext
): void {
  const {
    db,
    dataDir,
    isolatedArtifactsDir,
    storeFile,
    dbManager,
    totpService,
    analysisRateLimiter,
    sonarService,
    gitarAdapter,
    saveDatabase,
    getRequestActor,
    setTotpUnlockCookies,
    clearTotpUnlockCookies,
    extractTotpUnlockTokenFromRequest,
    requireWritePermission,
  } = ctx;

  app.get(['/api/totp/status', '/api/security/totp/status'], (req, res) => {
    const extracted = extractTotpUnlockTokenFromRequest(req);
    return res.json(totpService.getStatus(extracted.token));
  });

  app.post(['/api/totp/setup', '/api/security/totp/setup'], async (_req, res) => {
    try {
      const setup = totpService.beginSetup();
      const qrDataUrl = await QRCode.toDataURL(setup.otpauthUrl, {
        width: 220,
        margin: 2,
      });
      return res.json({
        ...setup,
        qrDataUrl,
      });
    } catch (err: unknown) {
      return res.status(500).json({
        error: 'TOTP_SETUP_FAILED',
        message: formatErrorMessage(err, 'Falha ao iniciar configuração TOTP 2FA.'),
      });
    }
  });

  app.post(['/api/totp/confirm', '/api/security/totp/confirm'], (req, res) => {
    try {
      const body = (req.body || {}) as { code?: string; totpCode?: string };
      const code = String(body.code || body.totpCode || '').trim();
      const result = totpService.confirmSetup(code, req.ip || 'local');
      const { isCrossSiteIframe } = setTotpUnlockCookies(res, result.unlockToken, result.csrfToken);
      appendAuditLog(
        db,
        'TOTP_2FA_ENABLED',
        'SECURITY',
        'optional-totp',
        'Proteção opcional TOTP 2FA (RFC-6238) ativada para o workspace local.',
        DEFAULT_LOCAL_OPERATOR
      );
      saveDatabase(db);
      return res.json({
        ok: true,
        enabled: true,
        unlocked: true,
        remainingRecoveryCodes: result.remainingRecoveryCodes,
        csrfToken: result.csrfToken,
        ...(isCrossSiteIframe ? { unlockToken: result.unlockToken } : {}),
      });
    } catch (err: unknown) {
      const msg = formatErrorMessage(err, 'Código TOTP inválido.');
      const statusCode = msg.includes('TOTP_RATE_LIMITED') ? 429 : 400;
      return res.status(statusCode).json({ error: msg, message: msg });
    }
  });

  app.post(['/api/totp/verify', '/api/security/totp/verify'], (req, res) => {
    try {
      const body = (req.body || {}) as {
        code?: string;
        totpCode?: string;
        recoveryCode?: string;
      };
      const result = totpService.verifyUnlock({
        code: body.code,
        totpCode: body.totpCode,
        recoveryCode: body.recoveryCode,
        ipKey: req.ip || 'local',
      });
      const { isCrossSiteIframe } = setTotpUnlockCookies(res, result.unlockToken, result.csrfToken);
      appendAuditLog(
        db,
        result.usedRecoveryCode ? 'TOTP_2FA_UNLOCKED_RECOVERY' : 'TOTP_2FA_UNLOCKED',
        'SECURITY',
        'optional-totp',
        result.usedRecoveryCode
          ? 'Workspace local desbloqueado com código de recuperação de uso único.'
          : 'Workspace local desbloqueado com código TOTP RFC-6238.',
        DEFAULT_LOCAL_OPERATOR
      );
      saveDatabase(db);
      return res.json({
        ok: true,
        enabled: true,
        unlocked: true,
        usedRecoveryCode: result.usedRecoveryCode,
        remainingRecoveryCodes: result.remainingRecoveryCodes,
        csrfToken: result.csrfToken,
        ...(isCrossSiteIframe ? { unlockToken: result.unlockToken } : {}),
      });
    } catch (err: unknown) {
      const msg = formatErrorMessage(err, 'Código TOTP ou código de recuperação inválido.');
      const statusCode = msg.includes('TOTP_RATE_LIMITED') ? 429 : 401;
      return res.status(statusCode).json({ error: msg, message: msg });
    }
  });

  app.post(['/api/totp/lock', '/api/security/totp/lock'], (req, res) => {
    const extracted = extractTotpUnlockTokenFromRequest(req);
    const result = totpService.lock(extracted.token);
    clearTotpUnlockCookies(res);
    appendAuditLog(
      db,
      'TOTP_2FA_LOCKED',
      'SECURITY',
      'optional-totp',
      'Workspace local bloqueado manualmente pelo operador.',
      DEFAULT_LOCAL_OPERATOR
    );
    saveDatabase(db);
    return res.json(result);
  });

  app.post(['/api/totp/disable', '/api/security/totp/disable'], (req, res) => {
    try {
      const body = (req.body || {}) as {
        code?: string;
        totpCode?: string;
        recoveryCode?: string;
      };
      const result = totpService.disable({
        code: body.code,
        totpCode: body.totpCode,
        recoveryCode: body.recoveryCode,
        ipKey: req.ip || 'local',
      });
      clearTotpUnlockCookies(res);
      appendAuditLog(
        db,
        'TOTP_2FA_DISABLED',
        'SECURITY',
        'optional-totp',
        'Proteção opcional TOTP 2FA desativada; acesso local irrestrito restaurado.',
        DEFAULT_LOCAL_OPERATOR
      );
      saveDatabase(db);
      return res.json(result);
    } catch (err: unknown) {
      const msg = formatErrorMessage(err, 'Código TOTP ou código de recuperação inválido.');
      const statusCode = msg.includes('TOTP_RATE_LIMITED') ? 429 : 401;
      return res.status(statusCode).json({ error: msg, message: msg });
    }
  });

  app.get('/api/security/storage-encryption-status', (_req, res) => {
    const status = dbManager.inspectEncryptionAtRest(storeFile);
    res.json(status);
  });

  app.get('/api/security/keys/status', (_req, res) => {
    res.json({ keys: KeyManagementService.getStatus() });
  });

  app.post('/api/security/keys/rotate', (req, res) => {
    if (!requireWritePermission(res, req, 'keys:rotate')) return;
    const actor = getRequestActor(req, res);
    const { purpose } = (req.body || {}) as {
      purpose?:
        | 'evidence-hmac'
        | 'evidence-ed25519'
        | 'sonar-vault-aes'
        | 'EVIDENCE_HMAC'
        | 'EVIDENCE_ED25519'
        | 'TOKEN_VAULT_AES256';
    };
    const purposeMap: Record<
      string,
      'EVIDENCE_HMAC' | 'EVIDENCE_ED25519' | 'TOKEN_VAULT_AES256'
    > = {
      'evidence-hmac': 'EVIDENCE_HMAC',
      EVIDENCE_HMAC: 'EVIDENCE_HMAC',
      'evidence-ed25519': 'EVIDENCE_ED25519',
      EVIDENCE_ED25519: 'EVIDENCE_ED25519',
      'sonar-vault-aes': 'TOKEN_VAULT_AES256',
      TOKEN_VAULT_AES256: 'TOKEN_VAULT_AES256',
    };
    const mappedPurpose = purpose ? purposeMap[purpose] : undefined;
    if (!mappedPurpose) {
      return res.status(400).json({
        error:
          'Informe purpose: "EVIDENCE_HMAC" ("evidence-hmac"), "EVIDENCE_ED25519" ("evidence-ed25519") ou "TOKEN_VAULT_AES256" ("sonar-vault-aes").',
      });
    }

    let reencryptedCount = 0;
    const newRecord = KeyManagementService.rotateKey(mappedPurpose, undefined, (rotCtx) => {
      if (Array.isArray(db.savedSonarProjects)) {
        for (const proj of db.savedSonarProjects) {
          if (proj.encryptedToken) {
            const reenc = MqrBridgeConnection.reencryptToken(proj.encryptedToken, rotCtx);
            if (reenc) {
              proj.encryptedToken = reenc;
              reencryptedCount += 1;
            }
          }
        }
      }
      reencryptedCount += sonarService.reencryptAllTokens(rotCtx);
      if (gitarAdapter.getConnection().reencryptStoredToken(rotCtx)) {
        reencryptedCount += 1;
      }
      reencryptedCount += totpService.reencryptTotpSecrets(rotCtx);
    });

    let reencryptedArtifactBundlesCount = 0;
    if (mappedPurpose === 'TOKEN_VAULT_AES256') {
      const reencResult = EncryptedArtifactStore.reencryptAllBundles(isolatedArtifactsDir);
      reencryptedArtifactBundlesCount = reencResult.reencryptedCount;
    }

    appendAuditLog(
      db,
      'CRYPTO_KEY_ROTATED',
      'KEY_MANAGEMENT',
      newRecord.keyId,
      `Chave criptográfica para ${mappedPurpose} rotacionada com sucesso (novo keyId: ${newRecord.keyId}; re-criptografados=${reencryptedCount}; bundles=${reencryptedArtifactBundlesCount}; chaves anteriores mantidas para verificação histórica).`,
      actor
    );
    saveDatabase(db, true);
    return res.json({
      rotated: true,
      newKeyId: newRecord.keyId,
      purpose: newRecord.purpose,
      algorithm: newRecord.algorithm,
      reencryptedTokensCount: reencryptedCount,
      reencryptedArtifactBundlesCount,
      createdAt: newRecord.createdAt,
      keys: KeyManagementService.getStatus(),
    });
  });

  app.post('/api/security/keys/verify', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'security:ops')) return;
    const actor = getRequestActor(req, res);
    const probePayload = `winhood-keystore-self-test:${Date.now()}:${actor.email}`;
    const testPayloadSha256 = computeSha256(probePayload);

    const hmacKey = KeyManagementService.getActiveEvidenceHmacKey();
    const hmacDigest = crypto.createHmac('sha256', hmacKey.secret).update(probePayload, 'utf8').digest('hex');
    const resolvedHmacSecret = KeyManagementService.getEvidenceSecretByKeyId(hmacKey.keyId);
    const hmacExpected = resolvedHmacSecret
      ? crypto.createHmac('sha256', resolvedHmacSecret).update(probePayload, 'utf8').digest('hex')
      : '';
    const hmacValid = Boolean(hmacDigest && hmacDigest === hmacExpected);

    const edKey = KeyManagementService.getActiveEvidenceEd25519Key();
    const edSignature = crypto.sign(null, Buffer.from(probePayload, 'utf8'), edKey.privateKeyPem);
    const resolvedPub = KeyManagementService.getEd25519PublicKeyByKeyId(edKey.keyId) || edKey.publicKeyPem;
    const ed25519Valid = crypto.verify(null, Buffer.from(probePayload, 'utf8'), resolvedPub, edSignature);

    const encryptedProbe = MqrBridgeConnection.encryptToken(probePayload);
    const decryptedProbe = MqrBridgeConnection.decryptToken(encryptedProbe);
    const aesGcmValid = decryptedProbe === probePayload;

    const verified = hmacValid && ed25519Valid && aesGcmValid;
    appendAuditLog(
      db,
      'KEYSTORE_SELF_TEST_VERIFIED',
      'KEY_MANAGEMENT',
      hmacKey.keyId,
      `Autoteste criptográfico executado (verified=${verified}, Ed25519=${ed25519Valid}, HMAC-SHA256=${hmacValid}, AES-256-GCM=${aesGcmValid}).`,
      actor
    );
    saveDatabase(db);

    return res.json({
      verified,
      ed25519Valid,
      hmacValid,
      aesGcmValid,
      testPayloadSha256,
      ed25519SignatureHex: edSignature.toString('hex').slice(0, 32),
      hmacDigestHex: hmacDigest.slice(0, 32),
      testedAt: new Date().toISOString(),
      keys: KeyManagementService.getStatus(),
    });
  });

  app.get('/api/storage/plaintext-audit', (_req, res) => {
    const scan = EncryptedArtifactStore.auditNoPlaintextOnDisk(isolatedArtifactsDir);
    const persistentVolumeAudit = EncryptedArtifactStore.auditPersistentDataDir(dataDir);
    return res.json({
      ...scan,
      clean: scan.clean && persistentVolumeAudit.clean,
      persistentVolumeAudit,
    });
  });

  app.post('/api/storage/migrate-legacy-plaintext', (req, res) => {
    if (!requireWritePermission(res, req, 'storage:migrate')) return;
    const report = EncryptedArtifactStore.migrateLegacyPlaintextArtifacts(isolatedArtifactsDir);
    if (report.migratedSlugs > 0) {
      appendAuditLog(
        db,
        'LEGACY_PLAINTEXT_ARTIFACTS_MIGRATED',
        'STORAGE_SECURITY',
        isolatedArtifactsDir,
        `Migração manual executada: ${report.migratedSlugs} slug(s) migrado(s), ${report.plaintextFilesRemovedTotal} arquivo(s) em texto plano removido(s).`,
        getRequestActor(req, res)
      );
      saveDatabase(db, true);
    }
    return res.json(report);
  });
}
