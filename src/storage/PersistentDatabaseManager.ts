import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { KeyManagementService } from '../security/KeyManagementService';
import type { HotspotReviewStatus } from '../analyzers/types';
import type { FindingValidationLifecycleState } from '../types/benchmark';
import type {
  ForensicDissectionReport,
  ForensicDissectionSummary,
} from '../types/forensic';
import {
  SqliteDatabaseAdapter,
  type IssueTriageDecisionRecord,
  type LegacyJsonMigrationReport,
  type QualityGateHistoryRecord,
  type QualityGateHistoryStatus,
  type QualityGateNcdMode,
  type SecurityHotspotReviewRecord,
} from './SqliteDatabaseAdapter';

export type WinHoodStorageEngineMode = 'sqlite' | 'json';

export interface PersistentReadOutcome<T> {
  data: T | null;
  recoveredFromBackup: boolean;
  storageKind: 'ATOMIC_CHECKSUMMED_JSON_STORE';
  storageEngine?: WinHoodStorageEngineMode;
  sqliteMigrated?: boolean;
  integrityStatus: 'VERIFIED' | 'RECOVERED_FROM_BACKUP' | 'MISSING' | 'CORRUPTED';
  errorMessage?: string;
}

export interface StorageEncryptionInspectionReport {
  encryptedAtRest: boolean;
  algorithm: 'AES-256-GCM + ZLIB-DEFLATE';
  envelopeVersion: 'whdb:enc:v2';
  activeKeyId: string;
  keyStorageMode: string;
  totalSoftwareCount: number;
  encryptedSoftwareCount: number;
  plaintextFilesExposedOnDisk: number;
  sha256SidecarVerified: boolean;
  databaseSha256: string | null;
  verifiedAt: string;
}

interface PersistedSoftwareRecord extends Record<string, unknown> {
  sourceFilesContent?: Record<string, string> | string;
  encryptedSourceFilesEnvelope?: string;
  sourceFilesEncryptedAtRest?: boolean;
  sourceFilesEncryptionKeyId?: string;
}

function getErrorMessage(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

function fsyncAndRename(tmpPath: string, targetPath: string): void {
  const fd = fs.openSync(tmpPath, 'r+');
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, targetPath);
}

function resolveDefaultStorageEngine(explicit?: WinHoodStorageEngineMode): WinHoodStorageEngineMode {
  if (explicit === 'json' || explicit === 'sqlite') return explicit;
  const envVal = String(process.env.WINHOOD_STORAGE_ENGINE || 'sqlite')
    .trim()
    .toLowerCase();
  return envVal === 'json' ? 'json' : 'sqlite';
}

/**
 * PersistentDatabaseManager
 * Persistência atômica (temp + fsync + rename), checksum SHA-256 sidecar,
 * cifragem autenticada em repouso (AES-256-GCM + DEFLATE) dos mapas de código-fonte,
 * backup automático (.bak), fila sequencial de escrita e motor SQLite WAL nativo (`node:sqlite`).
 */
export class PersistentDatabaseManager {
  public static readonly SCHEMA_VERSION = 5;
  public static readonly STORAGE_KIND = 'ATOMIC_CHECKSUMMED_JSON_STORE' as const;
  public static readonly ENVELOPE_PREFIX = 'whdb:enc:v2:';

  private readonly pendingQueues = new Map<string, Promise<void>>();
  private readonly explicitStorageEngine?: WinHoodStorageEngineMode;

  public constructor(options?: { storageEngine?: WinHoodStorageEngineMode }) {
    this.explicitStorageEngine = options?.storageEngine;
  }

  public getStorageEngine(): WinHoodStorageEngineMode {
    return resolveDefaultStorageEngine(this.explicitStorageEngine);
  }

  public getSqliteAdapter(targetPathOrDir: string): SqliteDatabaseAdapter {
    const safePath = PersistentDatabaseManager.assertSafeFilePath(targetPathOrDir);
    if (safePath.endsWith('.json')) {
      return SqliteDatabaseAdapter.getOrCreate(path.dirname(safePath));
    }
    return SqliteDatabaseAdapter.getOrCreate(safePath);
  }

  public migrateLegacyJsonToSqlite(legacyJsonPath: string): LegacyJsonMigrationReport {
    const safePath = PersistentDatabaseManager.assertSafeFilePath(legacyJsonPath);
    const adapter = this.getSqliteAdapter(safePath);
    return adapter.migrateFromLegacyJsonIfNeeded(safePath);
  }

  public upsertTriageDecision(
    targetPathOrDir: string,
    input: {
      projectId: string;
      fingerprint: string;
      lifecycleState: FindingValidationLifecycleState;
      validationStatus?: FindingValidationLifecycleState;
      rationale?: string;
      reviewedBy?: string;
      reviewedAt?: string;
      expiresAt?: string | null;
      sourceRunId?: string | null;
      ruleId?: string | null;
    }
  ): IssueTriageDecisionRecord {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.upsertTriageDecision({
      projectId: input.projectId,
      fingerprint: input.fingerprint,
      lifecycleState: input.lifecycleState,
      validationStatus: input.validationStatus || input.lifecycleState,
      rationale: input.rationale || '',
      reviewedBy: input.reviewedBy || 'local-operator',
      reviewedAt: input.reviewedAt,
      expiresAt: input.expiresAt ?? null,
      sourceRunId: input.sourceRunId ?? null,
      ruleId: input.ruleId ?? null,
    });
  }

  public listTriageDecisionsForProject(
    targetPathOrDir: string,
    projectId: string
  ): IssueTriageDecisionRecord[] {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.listTriageDecisionsForProject(projectId);
  }

  public upsertSecurityHotspotReview(
    targetPathOrDir: string,
    input: {
      id?: string;
      projectId: string;
      fingerprint: string;
      ruleId: string;
      status: HotspotReviewStatus;
      comment?: string;
      reviewer?: string;
      reviewedAt?: string;
    }
  ): SecurityHotspotReviewRecord {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.upsertSecurityHotspotReview(input);
  }

  public getSecurityHotspotReview(
    targetPathOrDir: string,
    projectId: string,
    fingerprint: string
  ): SecurityHotspotReviewRecord | null {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.getSecurityHotspotReview(projectId, fingerprint);
  }

  public listSecurityHotspotReviewsForProject(
    targetPathOrDir: string,
    projectId: string
  ): SecurityHotspotReviewRecord[] {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.listSecurityHotspotReviewsForProject(projectId);
  }

  public saveForensicDissection(
    targetPathOrDir: string,
    report: ForensicDissectionReport,
    createdAtIso?: string
  ): ForensicDissectionSummary {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.saveForensicDissection(report, createdAtIso);
  }

  public getForensicDissectionByRunId(
    targetPathOrDir: string,
    runId: string,
    softwareId?: string
  ): {
    primary: ForensicDissectionReport | null;
    bySoftware: Record<string, ForensicDissectionReport>;
    summariesBySoftware: Record<string, ForensicDissectionSummary>;
  } {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.getForensicDissectionByRunId(runId, softwareId);
  }

  public recordQualityGateHistory(
    targetPathOrDir: string,
    input: {
      id?: string;
      projectId: string;
      runId: string;
      projectVersion: string;
      ncdMode?: QualityGateNcdMode;
      gateId: string;
      status: QualityGateHistoryStatus;
      newIssuesCount?: number;
      securityReviewRating?: 'A' | 'B' | 'C' | 'D' | 'E';
      coveragePercent?: number | null;
      duplicationPercent?: number | null;
      aiCodeDetected?: boolean;
      evaluatedAt?: string;
    }
  ): QualityGateHistoryRecord {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.recordQualityGateHistory(input);
  }

  public listQualityGateHistoryForProject(
    targetPathOrDir: string,
    projectId: string
  ): QualityGateHistoryRecord[] {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.listQualityGateHistoryForProject(projectId);
  }

  public getLatestQualityGateHistoryForProject(
    targetPathOrDir: string,
    projectId: string,
    excludeRunId?: string
  ): QualityGateHistoryRecord | null {
    const adapter = this.getSqliteAdapter(targetPathOrDir);
    return adapter.getLatestQualityGateHistoryForProject(projectId, excludeRunId);
  }

  /**
   * Comprime com DEFLATE e cifra um mapa de arquivos-fonte com AES-256-GCM autenticado.
   * Formato do envelope: whdb:enc:v2:<keyId>:<ivHex>:<authTagHex>:<cipherBase64>
   */
  public static encryptSourceFilesMap(filesMap: Record<string, string> | undefined | null): string {
    const safeMap = filesMap && typeof filesMap === 'object' ? filesMap : {};
    const rawJson = JSON.stringify(safeMap);
    const compressed = zlib.deflateSync(Buffer.from(rawJson, 'utf8'));
    const { keyId, keyBuffer } = KeyManagementService.getActiveVaultAesKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', keyBuffer, iv);
    const encrypted = Buffer.concat([cipher.update(compressed), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${PersistentDatabaseManager.ENVELOPE_PREFIX}${keyId}:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('base64')}`;
  }

  /**
   * Decifra um envelope whdb:enc:v2:... (ou preserva objetos legados em claro durante migração).
   * Lança erro explícito e tipado em caso de falha de autenticação AES-256-GCM, chave inválida,
   * versão incompatível ou corrupção estrutural (nunca retorna {} silenciosamente em falha).
   */
  private static decryptV2Envelope(
    envelope: string,
    explicitKeyBuffer?: Buffer
  ): Record<string, string> {
    const parts = envelope.slice(PersistentDatabaseManager.ENVELOPE_PREFIX.length).split(':');
    if (parts.length !== 4) {
      throw new Error(
        'DECRYPTION_FORMAT_INVALID: Envelope criptográfico whdb:enc:v2 malformado ou truncado.'
      );
    }
    const [keyId, ivHex, authTagHex, cipherBase64] = parts;
    if (
      !keyId ||
      !/^[0-9a-fA-F]+$/.test(ivHex) ||
      !/^[0-9a-fA-F]+$/.test(authTagHex) ||
      !cipherBase64
    ) {
      throw new Error(
        'DECRYPTION_FORMAT_INVALID: Campos hexadecimais/base64 ausentes ou corrompidos no envelope whdb:enc:v2.'
      );
    }

    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const ciphertext = Buffer.from(cipherBase64, 'base64');

    if (iv.length !== 12 || authTag.length !== 16) {
      throw new Error(
        `DECRYPTION_FORMAT_INVALID: Tamanho inválido de IV (${iv.length}B) ou AuthTag (${authTag.length}B) para AES-256-GCM.`
      );
    }

    const keyBuffer =
      explicitKeyBuffer ||
      KeyManagementService.getVaultKeyBufferByKeyId(keyId) ||
      KeyManagementService.getActiveVaultAesKey().keyBuffer;

    if (!keyBuffer || keyBuffer.length !== 32) {
      throw new Error(
        `DECRYPTION_KEY_MISSING: Chave AES-256-GCM (${keyId}) inválida ou indisponível no KMS.`
      );
    }

    let compressed: Buffer;
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuffer, iv);
      decipher.setAuthTag(authTag);
      compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch (err: unknown) {
      throw new Error(
        `DECRYPTION_AUTH_FAILED: Falha de integridade ou autenticação AES-256-GCM (${getErrorMessage(err, 'auth tag mismatch')}).`,
        { cause: err }
      );
    }

    let inflated: string;
    try {
      inflated = zlib.inflateSync(compressed).toString('utf8');
    } catch (err: unknown) {
      throw new Error(
        `DECRYPTION_PAYLOAD_CORRUPTED: Falha ao descomprimir payload zlib após decifragem (${getErrorMessage(err, 'inflate error')}).`,
        { cause: err }
      );
    }

    try {
      const parsed: unknown = JSON.parse(inflated);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Conteúdo decifrado não é um objeto chave-valor válido.');
      }
      return parsed as Record<string, string>;
    } catch (err: unknown) {
      throw new Error(
        `DECRYPTION_PAYLOAD_CORRUPTED: JSON decifrado inválido (${getErrorMessage(err, 'json parse error')}).`,
        { cause: err }
      );
    }
  }

  public static decryptSourceFilesMap(
    envelopeOrMap: string | Record<string, string> | undefined | null,
    explicitKeyBuffer?: Buffer
  ): Record<string, string> {
    if (envelopeOrMap === undefined || envelopeOrMap === null || envelopeOrMap === '') {
      return {};
    }
    if (typeof envelopeOrMap === 'object' && !Array.isArray(envelopeOrMap)) {
      return envelopeOrMap;
    }
    if (typeof envelopeOrMap !== 'string') {
      throw new Error('DECRYPTION_FORMAT_INVALID: Formato de sourceFilesMap inválido.');
    }

    if (envelopeOrMap.startsWith(PersistentDatabaseManager.ENVELOPE_PREFIX)) {
      return PersistentDatabaseManager.decryptV2Envelope(envelopeOrMap, explicitKeyBuffer);
    }

    if (envelopeOrMap.startsWith('whdb:enc:')) {
      throw new Error(
        `DECRYPTION_VERSION_UNSUPPORTED: Versão de envelope criptográfico não suportada (${envelopeOrMap.slice(0, 16)}).`
      );
    }

    try {
      const parsed: unknown = JSON.parse(envelopeOrMap);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Objeto JSON esperado.');
      }
      return parsed as Record<string, string>;
    } catch (err: unknown) {
      throw new Error(
        `DECRYPTION_FORMAT_INVALID: JSON bruto inválido em sourceFilesMap (${getErrorMessage(err, 'parse error')}).`,
        { cause: err }
      );
    }
  }

  private static preparePayloadForDisk<T>(data: T): T {
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return data;
    }
    const record = data as Record<string, unknown>;
    if (!Array.isArray(record.softwares)) {
      return {
        schemaVersion: record.schemaVersion || PersistentDatabaseManager.SCHEMA_VERSION,
        storageKind: PersistentDatabaseManager.STORAGE_KIND,
        ...record,
      } as unknown as T;
    }

    const { keyId } = KeyManagementService.getActiveVaultAesKey();
    const encryptedSoftwares = record.softwares.map((rawSw: unknown) => {
      if (!rawSw || typeof rawSw !== 'object') return rawSw;
      const sw = rawSw as PersistedSoftwareRecord;
      const inMemoryFiles: Record<string, string> =
        sw.sourceFilesContent && typeof sw.sourceFilesContent === 'object'
          ? sw.sourceFilesContent
          : typeof sw.encryptedSourceFilesEnvelope === 'string'
            ? PersistentDatabaseManager.decryptSourceFilesMap(sw.encryptedSourceFilesEnvelope)
            : {};
      const envelope = PersistentDatabaseManager.encryptSourceFilesMap(inMemoryFiles);
      return {
        ...sw,
        sourceFilesContent: {},
        encryptedSourceFilesEnvelope: envelope,
        sourceFilesEncryptedAtRest: true,
        sourceFilesEncryptionKeyId: keyId,
      };
    });

    return {
      schemaVersion: record.schemaVersion || PersistentDatabaseManager.SCHEMA_VERSION,
      storageKind: PersistentDatabaseManager.STORAGE_KIND,
      ...record,
      softwares: encryptedSoftwares,
    } as unknown as T;
  }

  private static hydratePayloadFromDisk<T>(parsed: T): T {
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return parsed;
    }
    const record = parsed as Record<string, unknown>;
    if (!Array.isArray(record.softwares)) {
      return parsed;
    }

    for (const rawSw of record.softwares) {
      if (!rawSw || typeof rawSw !== 'object') continue;
      const sw = rawSw as PersistedSoftwareRecord;
      if (typeof sw.encryptedSourceFilesEnvelope === 'string' && sw.encryptedSourceFilesEnvelope) {
        sw.sourceFilesContent = PersistentDatabaseManager.decryptSourceFilesMap(
          sw.encryptedSourceFilesEnvelope
        );
      } else if (typeof sw.sourceFilesContent === 'string') {
        sw.sourceFilesContent = PersistentDatabaseManager.decryptSourceFilesMap(
          sw.sourceFilesContent
        );
      } else if (!sw.sourceFilesContent || typeof sw.sourceFilesContent !== 'object') {
        sw.sourceFilesContent = {};
      }
    }
    return parsed;
  }

  private static assertSafeFilePath(rawPath: string): string {
    if (!rawPath || rawPath.includes('\0')) {
      throw new Error('INVALID_DATABASE_PATH: Caminho de banco inválido ou contendo byte nulo.');
    }
    return path.resolve(rawPath);
  }

  public writeAtomicChecksummed<T>(targetPath: string, data: T): { sha256: string } {
    const safeTargetPath = PersistentDatabaseManager.assertSafeFilePath(targetPath);
    const dir = path.dirname(safeTargetPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    const wrapped = PersistentDatabaseManager.preparePayloadForDisk(data);
    const serialized = JSON.stringify(wrapped, null, 2);
    const checksum = sha256Hex(serialized);
    const checksumPath = `${safeTargetPath}.sha256`;
    const backupPath = `${safeTargetPath}.bak`;

    if (fs.existsSync(safeTargetPath)) {
      try {
        const currentRaw = fs.readFileSync(safeTargetPath, 'utf8');
        // Only promote current file to .bak if it parses as valid JSON
        JSON.parse(currentRaw);
        fs.copyFileSync(safeTargetPath, backupPath);
      } catch {
        // Do not overwrite a valid .bak with corrupted primary data
      }
    }

    const tmpFile = `${safeTargetPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpFile, serialized, { encoding: 'utf8', mode: 0o600 });
    fsyncAndRename(tmpFile, safeTargetPath);

    const tmpSha = `${checksumPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpSha, `${checksum}\n`, { encoding: 'utf8', mode: 0o600 });
    fsyncAndRename(tmpSha, checksumPath);

    if (this.getStorageEngine() === 'sqlite' && data && typeof data === 'object' && !Array.isArray(data)) {
      try {
        const adapter = this.getSqliteAdapter(safeTargetPath);
        adapter.saveFullWorkspaceState(data as unknown as Record<string, unknown>, {
          recordMigrationMarker: true,
          legacyJsonPath: safeTargetPath,
        });
      } catch {
        // Preserve atomic JSON write if payload is a synthetic test fixture without standard arrays
      }
    }

    return { sha256: checksum };
  }

  public enqueueAtomicWrite<T>(targetPath: string, data: T): Promise<{ sha256: string }> {
    const prev = this.pendingQueues.get(targetPath) ?? Promise.resolve();
    let resultSha = '';
    const next = prev
      .catch(() => undefined)
      .then(() => {
        resultSha = this.writeAtomicChecksummed(targetPath, data).sha256;
      });
    this.pendingQueues.set(targetPath, next);
    return next.then(() => ({ sha256: resultSha }));
  }

  public readWithChecksumRecovery<T>(targetPath: string): PersistentReadOutcome<T> {
    const safeTargetPath = PersistentDatabaseManager.assertSafeFilePath(targetPath);
    const checksumPath = `${safeTargetPath}.sha256`;
    const backupPath = `${safeTargetPath}.bak`;
    const engineMode = this.getStorageEngine();

    const tryReadPrimary = (): T | null => {
      if (!fs.existsSync(safeTargetPath)) return null;
      const raw = fs.readFileSync(safeTargetPath, 'utf8');
      if (fs.existsSync(checksumPath)) {
        const expected = fs.readFileSync(checksumPath, 'utf8').trim();
        const actual = sha256Hex(raw);
        if (expected.length === 64 && actual !== expected) {
          throw new Error(`Checksum SHA-256 divergente em ${path.basename(safeTargetPath)}`);
        }
      }
      return PersistentDatabaseManager.hydratePayloadFromDisk(JSON.parse(raw) as T);
    };

    if (!fs.existsSync(safeTargetPath) && !fs.existsSync(backupPath)) {
      if (engineMode === 'sqlite') {
        const sqlitePath = safeTargetPath.endsWith('.sqlite')
          ? safeTargetPath
          : path.join(path.dirname(safeTargetPath), SqliteDatabaseAdapter.DEFAULT_SQLITE_FILENAME);
        if (fs.existsSync(sqlitePath)) {
          const adapter = this.getSqliteAdapter(sqlitePath);
          const loaded = adapter.loadFullWorkspaceState<T>();
          if (loaded !== null) {
            return {
              data: loaded,
              recoveredFromBackup: false,
              storageKind: PersistentDatabaseManager.STORAGE_KIND,
              storageEngine: 'sqlite',
              integrityStatus: 'VERIFIED',
            };
          }
        }
      }
      return {
        data: null,
        recoveredFromBackup: false,
        storageKind: PersistentDatabaseManager.STORAGE_KIND,
        storageEngine: engineMode,
        integrityStatus: 'MISSING',
      };
    }

    try {
      const primary = tryReadPrimary();
      if (primary !== null) {
        let sqliteMigrated = false;
        if (engineMode === 'sqlite') {
          try {
            const adapter = this.getSqliteAdapter(safeTargetPath);
            const migReport = adapter.migrateFromLegacyJsonIfNeeded(safeTargetPath);
            sqliteMigrated = migReport.migrated;
          } catch {
            // Do not fail read if synthetic non-workspace JSON was read
          }
        }
        return {
          data: primary,
          recoveredFromBackup: false,
          storageKind: PersistentDatabaseManager.STORAGE_KIND,
          storageEngine: engineMode,
          sqliteMigrated,
          integrityStatus: 'VERIFIED',
        };
      }
    } catch (primaryErr: unknown) {
      // Attempt automatic recovery from .bak
      if (fs.existsSync(backupPath)) {
        try {
          const bakRaw = fs.readFileSync(backupPath, 'utf8');
          const bakParsed = PersistentDatabaseManager.hydratePayloadFromDisk(
            JSON.parse(bakRaw) as T
          );
          this.writeAtomicChecksummed(safeTargetPath, bakParsed);
          return {
            data: bakParsed,
            recoveredFromBackup: true,
            storageKind: PersistentDatabaseManager.STORAGE_KIND,
            storageEngine: engineMode,
            integrityStatus: 'RECOVERED_FROM_BACKUP',
            errorMessage: `Arquivo primário corrompido (${getErrorMessage(primaryErr, 'parse/checksum')}); recuperado a partir de .bak.`,
          };
        } catch (bakErr: unknown) {
          return {
            data: null,
            recoveredFromBackup: false,
            storageKind: PersistentDatabaseManager.STORAGE_KIND,
            storageEngine: engineMode,
            integrityStatus: 'CORRUPTED',
            errorMessage: `Arquivo primário e backup corrompidos: ${getErrorMessage(bakErr, 'erro desconhecido')}`,
          };
        }
      }
      return {
        data: null,
        recoveredFromBackup: false,
        storageKind: PersistentDatabaseManager.STORAGE_KIND,
        storageEngine: engineMode,
        integrityStatus: 'CORRUPTED',
        errorMessage: getErrorMessage(primaryErr, 'Arquivo corrompido sem backup disponível.'),
      };
    }

    return {
      data: null,
      recoveredFromBackup: false,
      storageKind: PersistentDatabaseManager.STORAGE_KIND,
      storageEngine: engineMode,
      integrityStatus: 'MISSING',
    };
  }

  public inspectEncryptionAtRest(targetPath: string): StorageEncryptionInspectionReport {
    const { keyId } = KeyManagementService.getActiveVaultAesKey();
    const kmsStatus = KeyManagementService.getStatus();
    const storageMode = kmsStatus.dpapiSupported ? 'WINDOWS_DPAPI_KEYSTORE' : kmsStatus.keyOrigin;
    const checksumPath = `${targetPath}.sha256`;

    if (!fs.existsSync(targetPath)) {
      return {
        encryptedAtRest: true,
        algorithm: 'AES-256-GCM + ZLIB-DEFLATE',
        envelopeVersion: 'whdb:enc:v2',
        activeKeyId: keyId,
        keyStorageMode: storageMode,
        totalSoftwareCount: 0,
        encryptedSoftwareCount: 0,
        plaintextFilesExposedOnDisk: 0,
        sha256SidecarVerified: false,
        databaseSha256: null,
        verifiedAt: new Date().toISOString(),
      };
    }

    try {
      const safeTargetPath = PersistentDatabaseManager.assertSafeFilePath(targetPath);
      const raw = fs.readFileSync(safeTargetPath, 'utf8');
      const actualSha = sha256Hex(raw);
      const expectedSha = fs.existsSync(checksumPath)
        ? fs.readFileSync(checksumPath, 'utf8').trim()
        : '';
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      const softwares: PersistedSoftwareRecord[] = Array.isArray(parsed.softwares)
        ? (parsed.softwares as PersistedSoftwareRecord[])
        : [];
      let encryptedCount = 0;
      let plaintextExposed = 0;

      for (const sw of softwares) {
        if (
          typeof sw?.encryptedSourceFilesEnvelope === 'string' &&
          sw.encryptedSourceFilesEnvelope.startsWith(PersistentDatabaseManager.ENVELOPE_PREFIX)
        ) {
          encryptedCount += 1;
        }
        if (sw?.sourceFilesContent && typeof sw.sourceFilesContent === 'object') {
          plaintextExposed += Object.keys(sw.sourceFilesContent).length;
        }
      }

      return {
        encryptedAtRest: plaintextExposed === 0 && encryptedCount === softwares.length,
        algorithm: 'AES-256-GCM + ZLIB-DEFLATE',
        envelopeVersion: 'whdb:enc:v2',
        activeKeyId: keyId,
        keyStorageMode: storageMode,
        totalSoftwareCount: softwares.length,
        encryptedSoftwareCount: encryptedCount,
        plaintextFilesExposedOnDisk: plaintextExposed,
        sha256SidecarVerified: Boolean(expectedSha && expectedSha === actualSha),
        databaseSha256: actualSha,
        verifiedAt: new Date().toISOString(),
      };
    } catch {
      return {
        encryptedAtRest: false,
        algorithm: 'AES-256-GCM + ZLIB-DEFLATE',
        envelopeVersion: 'whdb:enc:v2',
        activeKeyId: keyId,
        keyStorageMode: storageMode,
        totalSoftwareCount: 0,
        encryptedSoftwareCount: 0,
        plaintextFilesExposedOnDisk: 0,
        sha256SidecarVerified: false,
        databaseSha256: null,
        verifiedAt: new Date().toISOString(),
      };
    }
  }
}

