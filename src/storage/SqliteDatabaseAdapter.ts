import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';
import { KeyManagementService } from '../security/KeyManagementService';
import type { HotspotReviewStatus } from '../analyzers/types';
import type {
  FindingValidationLifecycleState,
  NormalizedFinding,
} from '../types/benchmark';
import type {
  ForensicDissectionReport,
  ForensicDissectionSummary,
} from '../types/forensic';
import { WINHOOD_SQLITE_SCHEMA_SQL } from './SqliteMigrationPlan';

export const WHDB_ENVELOPE_PREFIX = 'whdb:enc:v2:';

export function encryptSourceFilesEnvelopeMap(
  filesMap: Record<string, string> | undefined | null
): string {
  const safeMap = filesMap && typeof filesMap === 'object' ? filesMap : {};
  const rawJson = JSON.stringify(safeMap);
  const compressed = zlib.deflateSync(Buffer.from(rawJson, 'utf8'));
  const { keyId, keyBuffer } = KeyManagementService.getActiveVaultAesKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuffer, iv);
  const encrypted = Buffer.concat([cipher.update(compressed), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${WHDB_ENVELOPE_PREFIX}${keyId}:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('base64')}`;
}

export function decryptSourceFilesEnvelopeMap(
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
  if (!envelopeOrMap.startsWith(WHDB_ENVELOPE_PREFIX)) {
    const parsed: unknown = JSON.parse(envelopeOrMap);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, string>)
      : {};
  }
  const parts = envelopeOrMap.slice(WHDB_ENVELOPE_PREFIX.length).split(':');
  if (parts.length !== 4) {
    throw new Error('DECRYPTION_FORMAT_INVALID: Envelope criptográfico whdb:enc:v2 malformado.');
  }
  const [keyId, ivHex, authTagHex, cipherBase64] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const ciphertext = Buffer.from(cipherBase64, 'base64');
  const keyBuffer =
    explicitKeyBuffer ||
    KeyManagementService.getVaultKeyBufferByKeyId(keyId) ||
    KeyManagementService.getActiveVaultAesKey().keyBuffer;
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuffer, iv);
  decipher.setAuthTag(authTag);
  const compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const inflated = zlib.inflateSync(compressed).toString('utf8');
  return JSON.parse(inflated) as Record<string, string>;
}

export interface IssueTriageDecisionRecord {
  projectId: string;
  fingerprint: string;
  lifecycleState: FindingValidationLifecycleState;
  validationStatus: FindingValidationLifecycleState;
  rationale: string;
  reviewedBy: string;
  reviewedAt: string;
  expiresAt: string | null;
  sourceRunId: string | null;
  ruleId: string | null;
}

export const VALID_HOTSPOT_REVIEW_STATUSES: readonly HotspotReviewStatus[] = [
  'TO_REVIEW',
  'ACKNOWLEDGED',
  'FIXED',
  'SAFE',
] as const;

export function isValidHotspotReviewStatus(value: unknown): value is HotspotReviewStatus {
  return (
    typeof value === 'string' &&
    (VALID_HOTSPOT_REVIEW_STATUSES as readonly string[]).includes(value)
  );
}

export interface SecurityHotspotReviewRecord {
  id: string;
  projectId: string;
  fingerprint: string;
  ruleId: string;
  status: HotspotReviewStatus;
  comment: string;
  reviewer: string;
  reviewedAt: string;
}

export type QualityGateNcdMode = 'PREVIOUS_VERSION' | 'NUMBER_OF_DAYS' | 'SPECIFIC_DATE';

export type QualityGateHistoryStatus =
  | 'PASSED'
  | 'BLOCKED'
  | 'APPROVED_WITH_RESERVATIONS'
  | 'NOT_COMPUTED';

export interface QualityGateHistoryRecord {
  id: string;
  projectId: string;
  runId: string;
  projectVersion: string;
  ncdMode: QualityGateNcdMode;
  gateId: string;
  status: QualityGateHistoryStatus;
  newIssuesCount: number;
  securityReviewRating: 'A' | 'B' | 'C' | 'D' | 'E';
  coveragePercent: number | null;
  duplicationPercent: number | null;
  aiCodeDetected: boolean;
  evaluatedAt: string;
}

export interface LegacyJsonMigrationReport {
  migrated: boolean;
  alreadyMigrated: boolean;
  sqliteDbPath: string;
  legacyJsonPath: string;
  migratedBackupPath: string | null;
  projectsImported: number;
  softwaresImported: number;
  runsImported: number;
  findingsImported: number;
  triageDecisionsImported: number;
  auditLogsImported: number;
}

export interface ProjectTriageEvaluationSnapshot {
  activeByFingerprint: Map<string, IssueTriageDecisionRecord>;
  expiredByFingerprint: Map<string, IssueTriageDecisionRecord>;
  all: IssueTriageDecisionRecord[];
}

const TRIAGED_EXEMPT_STATES = new Set<string>([
  'FALSE_POSITIVE',
  'FALSE_POSITIVE_REVIEWED',
  'ACCEPTED_RISK',
  'ACCEPTED',
  'WONT_FIX',
  'NOT_REPRODUCIBLE',
  'VERIFIED_RESOLVED',
]);

const WORKSPACE_KV_PLAIN_KEYS = [
  'profiles',
  'adapters',
  'toolsDb',
  'authorizedTargets',
  'telemetry',
  'customQualityGates',
] as const;

const WORKSPACE_KV_ENCRYPTED_KEYS = ['savedSonarProjects'] as const;

/**
 * Computes a deterministic, run-independent SHA-256 fingerprint for a finding
 * so triage decisions (FALSE_POSITIVE, ACCEPTED_RISK, WONT_FIX) persist across
 * consecutive benchmark runs of the same project.
 */
export function computeCanonicalFindingFingerprint(
  finding: Partial<NormalizedFinding> & {
    filePath?: string;
    lineNumber?: number;
    originalRuleId?: string;
    category?: string;
    cve?: string;
    cwe?: string;
    fingerprint?: string;
  }
): string {
  if (typeof finding.fingerprint === 'string' && finding.fingerprint.trim().length >= 16) {
    return finding.fingerprint.trim();
  }
  const normalizedPath = String(finding.filePath || 'unknown')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .trim()
    .toLowerCase();
  const lineNumber = Number.isFinite(finding.lineNumber) ? Number(finding.lineNumber) : 0;
  const ruleKey = String(finding.originalRuleId || 'rule')
    .trim()
    .toLowerCase();
  const cveKey = String(finding.cve || '')
    .trim()
    .toUpperCase();
  const cweKey = String(finding.cwe || '')
    .trim()
    .toUpperCase();
  const categoryKey = String(finding.category || 'CODE_QUALITY')
    .trim()
    .toUpperCase();
  const discriminator = cveKey || cweKey || `${categoryKey}:${ruleKey}`;
  const canonicalPayload = JSON.stringify({
    filePath: normalizedPath,
    lineNumber,
    ruleId: ruleKey,
    discriminator,
  });
  return crypto.createHash('sha256').update(canonicalPayload, 'utf8').digest('hex').slice(0, 32);
}

export function isTriagedExemptState(state: string | undefined | null): boolean {
  if (!state) return false;
  return TRIAGED_EXEMPT_STATES.has(state);
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw || typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function encryptSensitiveText(plainText: string | undefined | null): string | null {
  if (!plainText) return null;
  return encryptSourceFilesEnvelopeMap({ __val: plainText });
}

function decryptSensitiveText(envelope: string | undefined | null): string {
  if (!envelope) return '';
  try {
    const map = decryptSourceFilesEnvelopeMap(envelope);
    return typeof map.__val === 'string' ? map.__val : '';
  } catch {
    return '';
  }
}

export class SqliteDatabaseAdapter {
  public static readonly DEFAULT_SQLITE_FILENAME = 'winhood.sqlite';
  public static readonly MIGRATION_MARKER_KEY = 'legacy_json_migration_v1';

  private static readonly activeAdaptersByPath = new Map<string, SqliteDatabaseAdapter>();
  private static readonly inMemoryTriageCache = new Map<
    string,
    Map<string, IssueTriageDecisionRecord>
  >();
  private static readonly inMemoryHotspotReviewCache = new Map<
    string,
    Map<string, SecurityHotspotReviewRecord>
  >();

  public readonly sqliteDbPath: string;
  public readonly dataDir: string;
  private readonly db: DatabaseSync;
  private closed = false;

  public constructor(sqlitePathOrDataDir: string) {
    const resolved = path.resolve(sqlitePathOrDataDir);
    if (resolved.endsWith('.sqlite') || resolved.endsWith('.db')) {
      this.sqliteDbPath = resolved;
      this.dataDir = path.dirname(resolved);
    } else {
      this.dataDir = resolved;
      this.sqliteDbPath = path.join(resolved, SqliteDatabaseAdapter.DEFAULT_SQLITE_FILENAME);
    }

    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }

    this.db = new DatabaseSync(this.sqliteDbPath);
    this.initializeSchema();
    SqliteDatabaseAdapter.activeAdaptersByPath.set(this.sqliteDbPath, this);
  }

  public static getOrCreate(sqlitePathOrDataDir: string): SqliteDatabaseAdapter {
    const resolved = path.resolve(sqlitePathOrDataDir);
    const dbPath =
      resolved.endsWith('.sqlite') || resolved.endsWith('.db')
        ? resolved
        : path.join(resolved, SqliteDatabaseAdapter.DEFAULT_SQLITE_FILENAME);
    const existing = SqliteDatabaseAdapter.activeAdaptersByPath.get(dbPath);
    if (existing && !existing.isClosed()) {
      return existing;
    }
    return new SqliteDatabaseAdapter(dbPath);
  }

  public isClosed(): boolean {
    return this.closed;
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    SqliteDatabaseAdapter.activeAdaptersByPath.delete(this.sqliteDbPath);
    try {
      this.db.close();
    } catch {
      // ignore close errors
    }
  }

  private initializeSchema(): void {
    this.db.exec(WINHOOD_SQLITE_SCHEMA_SQL);
    this.ensureSchemaColumns();
    this.warmTriageCacheFromSqlite();
    this.warmHotspotReviewCacheFromSqlite();
  }

  private ensureSchemaColumns(): void {
    const alterStatements = [
      'ALTER TABLE projects ADD COLUMN payload_json TEXT',
      'ALTER TABLE softwares ADD COLUMN payload_json TEXT',
      'ALTER TABLE benchmark_runs ADD COLUMN payload_json TEXT',
      'ALTER TABLE findings ADD COLUMN inherited_from_run_id TEXT',
      'ALTER TABLE findings ADD COLUMN payload_json TEXT',
      'ALTER TABLE audit_logs ADD COLUMN payload_json TEXT',
    ];
    for (const sql of alterStatements) {
      try {
        this.db.exec(sql);
      } catch {
        // Column already exists
      }
    }
  }

  private warmTriageCacheFromSqlite(): void {
    try {
      const stmt = this.db.prepare(`
        SELECT
          project_id,
          fingerprint,
          lifecycle_state,
          validation_status,
          rationale,
          reviewed_by,
          reviewed_at,
          expires_at,
          source_run_id,
          rule_id
        FROM issue_triage_decisions
      `);
      const rows = stmt.all() as Array<Record<string, unknown>>;
      for (const row of rows) {
        const record = this.mapRowToTriageDecision(row);
        SqliteDatabaseAdapter.cacheTriageDecisionInMemory(record);
      }
    } catch {
      // ignore if table not ready
    }
  }

  private warmHotspotReviewCacheFromSqlite(): void {
    try {
      const stmt = this.db.prepare(`
        SELECT
          id,
          project_id,
          fingerprint,
          rule_id,
          status,
          comment,
          reviewer,
          reviewed_at
        FROM security_hotspot_reviews
      `);
      const rows = stmt.all() as Array<Record<string, unknown>>;
      for (const row of rows) {
        const record = this.mapRowToHotspotReview(row);
        SqliteDatabaseAdapter.cacheHotspotReviewInMemory(record);
      }
    } catch {
      // ignore if table not ready
    }
  }

  private static cacheTriageDecisionInMemory(record: IssueTriageDecisionRecord): void {
    let projectMap = SqliteDatabaseAdapter.inMemoryTriageCache.get(record.projectId);
    if (!projectMap) {
      projectMap = new Map<string, IssueTriageDecisionRecord>();
      SqliteDatabaseAdapter.inMemoryTriageCache.set(record.projectId, projectMap);
    }
    projectMap.set(record.fingerprint, record);
  }

  private static cacheHotspotReviewInMemory(record: SecurityHotspotReviewRecord): void {
    let projectMap = SqliteDatabaseAdapter.inMemoryHotspotReviewCache.get(record.projectId);
    if (!projectMap) {
      projectMap = new Map<string, SecurityHotspotReviewRecord>();
      SqliteDatabaseAdapter.inMemoryHotspotReviewCache.set(record.projectId, projectMap);
    }
    projectMap.set(record.fingerprint, record);
  }

  private mapRowToHotspotReview(row: Record<string, unknown>): SecurityHotspotReviewRecord {
    const rawStatus = String(row.status || 'TO_REVIEW');
    const status: HotspotReviewStatus = isValidHotspotReviewStatus(rawStatus)
      ? rawStatus
      : 'TO_REVIEW';
    return {
      id: String(row.id || ''),
      projectId: String(row.project_id || ''),
      fingerprint: String(row.fingerprint || ''),
      ruleId: String(row.rule_id || 'security-hotspot'),
      status,
      comment: String(row.comment || ''),
      reviewer: String(row.reviewer || 'local-operator'),
      reviewedAt: String(row.reviewed_at || new Date().toISOString()),
    };
  }

  private mapRowToTriageDecision(row: Record<string, unknown>): IssueTriageDecisionRecord {
    const lifecycleState = String(
      row.lifecycle_state || 'VALIDATED'
    ) as FindingValidationLifecycleState;
    const validationStatus = String(
      row.validation_status || lifecycleState
    ) as FindingValidationLifecycleState;
    return {
      projectId: String(row.project_id || ''),
      fingerprint: String(row.fingerprint || ''),
      lifecycleState,
      validationStatus,
      rationale: String(row.rationale || ''),
      reviewedBy: String(row.reviewed_by || 'local-operator'),
      reviewedAt: String(row.reviewed_at || new Date().toISOString()),
      expiresAt: typeof row.expires_at === 'string' && row.expires_at ? row.expires_at : null,
      sourceRunId:
        typeof row.source_run_id === 'string' && row.source_run_id ? row.source_run_id : null,
      ruleId: typeof row.rule_id === 'string' && row.rule_id ? row.rule_id : null,
    };
  }

  public getJournalMode(): string {
    const row = this.db.prepare('PRAGMA journal_mode').get() as
      | { journal_mode?: string }
      | undefined;
    return String(row?.journal_mode || '').toLowerCase();
  }

  /**
   * Idempotent automatic migration from `winhood_persistent_db.json` to `winhood.sqlite`.
   * Preserves `winhood_persistent_db.json.migrated.bak` and encrypts sensitive fields at rest.
   */
  public migrateFromLegacyJsonIfNeeded(explicitLegacyJsonPath?: string): LegacyJsonMigrationReport {
    const legacyJsonPath = explicitLegacyJsonPath
      ? path.resolve(explicitLegacyJsonPath)
      : path.join(this.dataDir, 'winhood_persistent_db.json');
    const migratedBackupPath = `${legacyJsonPath}.migrated.bak`;

    const existingMarker = this.db
      .prepare('SELECT plain_json FROM workspace_kv_store WHERE key = ?')
      .get(SqliteDatabaseAdapter.MIGRATION_MARKER_KEY) as { plain_json?: string } | undefined;

    if (existingMarker?.plain_json) {
      if (fs.existsSync(legacyJsonPath) && !fs.existsSync(migratedBackupPath)) {
        fs.copyFileSync(legacyJsonPath, migratedBackupPath);
        try {
          fs.chmodSync(migratedBackupPath, 0o600);
        } catch {
          // ignore on Windows
        }
      }
      return {
        migrated: false,
        alreadyMigrated: true,
        sqliteDbPath: this.sqliteDbPath,
        legacyJsonPath,
        migratedBackupPath: fs.existsSync(migratedBackupPath) ? migratedBackupPath : null,
        projectsImported: 0,
        softwaresImported: 0,
        runsImported: 0,
        findingsImported: 0,
        triageDecisionsImported: 0,
        auditLogsImported: 0,
      };
    }

    if (!fs.existsSync(legacyJsonPath)) {
      return {
        migrated: false,
        alreadyMigrated: false,
        sqliteDbPath: this.sqliteDbPath,
        legacyJsonPath,
        migratedBackupPath: null,
        projectsImported: 0,
        softwaresImported: 0,
        runsImported: 0,
        findingsImported: 0,
        triageDecisionsImported: 0,
        auditLogsImported: 0,
      };
    }

    let legacyData: Record<string, unknown> | null = null;
    try {
      const rawJson = fs.readFileSync(legacyJsonPath, 'utf8');
      const parsed: unknown = JSON.parse(rawJson);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        legacyData = parsed as Record<string, unknown>;
      }
    } catch {
      try {
        const bakRaw = fs.readFileSync(`${legacyJsonPath}.bak`, 'utf8');
        const parsedBak: unknown = JSON.parse(bakRaw);
        if (parsedBak && typeof parsedBak === 'object' && !Array.isArray(parsedBak)) {
          legacyData = parsedBak as Record<string, unknown>;
        }
      } catch {
        legacyData = null;
      }
    }
    if (!legacyData) {
      return {
        migrated: false,
        alreadyMigrated: false,
        sqliteDbPath: this.sqliteDbPath,
        legacyJsonPath,
        migratedBackupPath: null,
        projectsImported: 0,
        softwaresImported: 0,
        runsImported: 0,
        findingsImported: 0,
        triageDecisionsImported: 0,
        auditLogsImported: 0,
      };
    }

    const counts = this.saveFullWorkspaceState(legacyData, {
      recordMigrationMarker: true,
      legacyJsonPath,
    });

    fs.copyFileSync(legacyJsonPath, migratedBackupPath);
    try {
      fs.chmodSync(migratedBackupPath, 0o600);
    } catch {
      // ignore chmod on Windows
    }

    return {
      migrated: true,
      alreadyMigrated: false,
      sqliteDbPath: this.sqliteDbPath,
      legacyJsonPath,
      migratedBackupPath,
      ...counts,
    };
  }

  public upsertTriageDecision(
    input: Omit<IssueTriageDecisionRecord, 'reviewedAt' | 'expiresAt' | 'sourceRunId' | 'ruleId'> & {
      reviewedAt?: string;
      expiresAt?: string | null;
      sourceRunId?: string | null;
      ruleId?: string | null;
    }
  ): IssueTriageDecisionRecord {
    const record: IssueTriageDecisionRecord = {
      projectId: input.projectId,
      fingerprint: input.fingerprint,
      lifecycleState: input.lifecycleState,
      validationStatus: input.validationStatus || input.lifecycleState,
      rationale: input.rationale || '',
      reviewedBy: input.reviewedBy || 'local-operator',
      reviewedAt: input.reviewedAt || new Date().toISOString(),
      expiresAt: input.expiresAt ?? null,
      sourceRunId: input.sourceRunId ?? null,
      ruleId: input.ruleId ?? null,
    };

    const stmt = this.db.prepare(`
      INSERT INTO issue_triage_decisions (
        project_id,
        fingerprint,
        lifecycle_state,
        validation_status,
        rationale,
        reviewed_by,
        reviewed_at,
        expires_at,
        source_run_id,
        rule_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(project_id, fingerprint) DO UPDATE SET
        lifecycle_state = excluded.lifecycle_state,
        validation_status = excluded.validation_status,
        rationale = excluded.rationale,
        reviewed_by = excluded.reviewed_by,
        reviewed_at = excluded.reviewed_at,
        expires_at = excluded.expires_at,
        source_run_id = excluded.source_run_id,
        rule_id = excluded.rule_id
    `);

    stmt.run(
      record.projectId,
      record.fingerprint,
      record.lifecycleState,
      record.validationStatus,
      record.rationale,
      record.reviewedBy,
      record.reviewedAt,
      record.expiresAt,
      record.sourceRunId,
      record.ruleId
    );

    SqliteDatabaseAdapter.cacheTriageDecisionInMemory(record);
    return record;
  }

  public listTriageDecisionsForProject(projectId: string): IssueTriageDecisionRecord[] {
    if (!projectId) return [];
    const stmt = this.db.prepare(`
      SELECT
        project_id,
        fingerprint,
        lifecycle_state,
        validation_status,
        rationale,
        reviewed_by,
        reviewed_at,
        expires_at,
        source_run_id,
        rule_id
      FROM issue_triage_decisions
      WHERE project_id = ?
      ORDER BY reviewed_at DESC
    `);
    const rows = stmt.all(projectId) as Array<Record<string, unknown>>;
    const results = rows.map((row) => this.mapRowToTriageDecision(row));
    for (const item of results) {
      SqliteDatabaseAdapter.cacheTriageDecisionInMemory(item);
    }
    return results;
  }

  public evaluateTriageDecisionsForProject(
    projectId: string,
    referenceTimestampIso?: string
  ): ProjectTriageEvaluationSnapshot {
    const decisions = this.listTriageDecisionsForProject(projectId);
    return SqliteDatabaseAdapter.classifyTriageDecisions(decisions, referenceTimestampIso);
  }

  public static classifyTriageDecisions(
    decisions: IssueTriageDecisionRecord[],
    referenceTimestampIso?: string
  ): ProjectTriageEvaluationSnapshot {
    const nowMs = referenceTimestampIso ? Date.parse(referenceTimestampIso) : Date.now();
    const effectiveNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
    const activeByFingerprint = new Map<string, IssueTriageDecisionRecord>();
    const expiredByFingerprint = new Map<string, IssueTriageDecisionRecord>();

    for (const dec of decisions) {
      if (!dec.fingerprint) continue;
      if (dec.expiresAt) {
        const expMs = Date.parse(dec.expiresAt);
        if (Number.isFinite(expMs) && expMs < effectiveNowMs) {
          expiredByFingerprint.set(dec.fingerprint, dec);
          continue;
        }
      }
      activeByFingerprint.set(dec.fingerprint, dec);
    }

    return {
      activeByFingerprint,
      expiredByFingerprint,
      all: decisions,
    };
  }

  /**
   * Resolves all triage decisions for `projectId` across active SQLite adapters
   * and the in-memory triage index. Used by `benchmarkOrchestrator` before
   * scoring and QualityGateEngine evaluation.
   */
  public static resolveProjectTriageDecisions(
    projectId: string,
    referenceTimestampIso?: string,
    explicitDataDir?: string
  ): ProjectTriageEvaluationSnapshot {
    if (!projectId) {
      return {
        activeByFingerprint: new Map(),
        expiredByFingerprint: new Map(),
        all: [],
      };
    }

    const mergedByFingerprint = new Map<string, IssueTriageDecisionRecord>();

    const cachedMap = SqliteDatabaseAdapter.inMemoryTriageCache.get(projectId);
    if (cachedMap) {
      for (const [fp, rec] of cachedMap.entries()) {
        mergedByFingerprint.set(fp, rec);
      }
    }

    if (explicitDataDir) {
      try {
        const adapter = SqliteDatabaseAdapter.getOrCreate(explicitDataDir);
        for (const rec of adapter.listTriageDecisionsForProject(projectId)) {
          mergedByFingerprint.set(rec.fingerprint, rec);
        }
      } catch {
        // ignore if explicit dir cannot be opened
      }
    }

    for (const adapter of SqliteDatabaseAdapter.activeAdaptersByPath.values()) {
      if (adapter.isClosed()) continue;
      try {
        for (const rec of adapter.listTriageDecisionsForProject(projectId)) {
          mergedByFingerprint.set(rec.fingerprint, rec);
        }
      } catch {
        // ignore closed adapter errors
      }
    }

    return SqliteDatabaseAdapter.classifyTriageDecisions(
      Array.from(mergedByFingerprint.values()),
      referenceTimestampIso
    );
  }

  public static clearInMemoryTriageCacheForProject(projectId?: string): void {
    if (projectId) {
      SqliteDatabaseAdapter.inMemoryTriageCache.delete(projectId);
    } else {
      SqliteDatabaseAdapter.inMemoryTriageCache.clear();
    }
  }

  public upsertSecurityHotspotReview(input: {
    id?: string;
    projectId: string;
    fingerprint: string;
    ruleId: string;
    status: HotspotReviewStatus;
    comment?: string;
    reviewer?: string;
    reviewedAt?: string;
  }): SecurityHotspotReviewRecord {
    const projectId = String(input.projectId || '').trim();
    const fingerprint = String(input.fingerprint || '').trim();
    const ruleId = String(input.ruleId || 'security-hotspot').trim();
    if (!projectId) {
      throw new Error('HOTSPOT_REVIEW_INVALID: projectId é obrigatório.');
    }
    if (!fingerprint) {
      throw new Error('HOTSPOT_REVIEW_INVALID: fingerprint é obrigatório.');
    }
    if (!isValidHotspotReviewStatus(input.status)) {
      throw new Error(
        `HOTSPOT_REVIEW_INVALID: status inválido "${String(input.status)}". Valores permitidos: ${VALID_HOTSPOT_REVIEW_STATUSES.join(', ')}.`
      );
    }
    const comment = typeof input.comment === 'string' ? input.comment.trim() : '';
    if (input.status === 'SAFE' && comment.length === 0) {
      throw new Error(
        'HOTSPOT_SAFE_COMMENT_REQUIRED: Comentário justificativo obrigatório ao marcar um Security Hotspot como SAFE.'
      );
    }

    const existing = this.getSecurityHotspotReview(projectId, fingerprint);
    const id = existing?.id || (input.id && input.id.trim()) || `hsr-${crypto.randomUUID().slice(0, 12)}`;
    const reviewer =
      typeof input.reviewer === 'string' && input.reviewer.trim().length > 0
        ? input.reviewer.trim()
        : 'local-operator';
    const reviewedAt =
      typeof input.reviewedAt === 'string' && input.reviewedAt.trim().length > 0
        ? input.reviewedAt.trim()
        : new Date().toISOString();

    const record: SecurityHotspotReviewRecord = {
      id,
      projectId,
      fingerprint,
      ruleId,
      status: input.status,
      comment,
      reviewer,
      reviewedAt,
    };

    const stmt = this.db.prepare(`
      INSERT INTO security_hotspot_reviews (
        id,
        project_id,
        fingerprint,
        rule_id,
        status,
        comment,
        reviewer,
        reviewed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(project_id, fingerprint) DO UPDATE SET
        rule_id = excluded.rule_id,
        status = excluded.status,
        comment = excluded.comment,
        reviewer = excluded.reviewer,
        reviewed_at = excluded.reviewed_at
    `);

    stmt.run(
      record.id,
      record.projectId,
      record.fingerprint,
      record.ruleId,
      record.status,
      record.comment,
      record.reviewer,
      record.reviewedAt
    );

    SqliteDatabaseAdapter.cacheHotspotReviewInMemory(record);
    return record;
  }

  public getSecurityHotspotReview(
    projectId: string,
    fingerprint: string
  ): SecurityHotspotReviewRecord | null {
    if (!projectId || !fingerprint) return null;
    const stmt = this.db.prepare(`
      SELECT
        id,
        project_id,
        fingerprint,
        rule_id,
        status,
        comment,
        reviewer,
        reviewed_at
      FROM security_hotspot_reviews
      WHERE project_id = ? AND fingerprint = ?
      LIMIT 1
    `);
    const row = stmt.get(projectId, fingerprint) as Record<string, unknown> | undefined;
    if (!row) return null;
    const record = this.mapRowToHotspotReview(row);
    SqliteDatabaseAdapter.cacheHotspotReviewInMemory(record);
    return record;
  }

  public listSecurityHotspotReviewsForProject(projectId: string): SecurityHotspotReviewRecord[] {
    if (!projectId) return [];
    const stmt = this.db.prepare(`
      SELECT
        id,
        project_id,
        fingerprint,
        rule_id,
        status,
        comment,
        reviewer,
        reviewed_at
      FROM security_hotspot_reviews
      WHERE project_id = ?
      ORDER BY reviewed_at DESC
    `);
    const rows = stmt.all(projectId) as Array<Record<string, unknown>>;
    const results = rows.map((row) => this.mapRowToHotspotReview(row));
    for (const item of results) {
      SqliteDatabaseAdapter.cacheHotspotReviewInMemory(item);
    }
    return results;
  }

  public applySecurityHotspotCarryOver<T extends Partial<NormalizedFinding>>(
    projectId: string,
    findings: T[]
  ): {
    carriedOverCount: number;
    reviewsByFingerprint: Map<string, SecurityHotspotReviewRecord>;
  } {
    const reviews = this.listSecurityHotspotReviewsForProject(projectId);
    const reviewsByFingerprint = new Map<string, SecurityHotspotReviewRecord>();
    for (const review of reviews) {
      reviewsByFingerprint.set(review.fingerprint, review);
    }
    let carriedOverCount = 0;
    for (const finding of findings) {
      const fp = computeCanonicalFindingFingerprint(finding);
      finding.fingerprint = fp;
      const review = reviewsByFingerprint.get(fp);
      if (review) {
        finding.hotspotReviewStatus = review.status;
        carriedOverCount += 1;
      } else if (finding.issueKind === 'SECURITY_HOTSPOT' && !finding.hotspotReviewStatus) {
        finding.hotspotReviewStatus = 'TO_REVIEW';
      }
    }
    return { carriedOverCount, reviewsByFingerprint };
  }

  public static resolveProjectHotspotReviews(
    projectId: string,
    explicitDataDir?: string
  ): Map<string, SecurityHotspotReviewRecord> {
    const merged = new Map<string, SecurityHotspotReviewRecord>();
    if (!projectId) return merged;

    const cached = SqliteDatabaseAdapter.inMemoryHotspotReviewCache.get(projectId);
    if (cached) {
      for (const [fp, rec] of cached.entries()) {
        merged.set(fp, rec);
      }
    }

    if (explicitDataDir) {
      try {
        const adapter = SqliteDatabaseAdapter.getOrCreate(explicitDataDir);
        for (const rec of adapter.listSecurityHotspotReviewsForProject(projectId)) {
          merged.set(rec.fingerprint, rec);
        }
      } catch {
        // ignore if explicit dir cannot be opened
      }
    }

    for (const adapter of SqliteDatabaseAdapter.activeAdaptersByPath.values()) {
      if (adapter.isClosed()) continue;
      try {
        for (const rec of adapter.listSecurityHotspotReviewsForProject(projectId)) {
          merged.set(rec.fingerprint, rec);
        }
      } catch {
        // ignore closed adapter errors
      }
    }

    return merged;
  }

  public static clearInMemoryHotspotReviewCacheForProject(projectId?: string): void {
    if (projectId) {
      SqliteDatabaseAdapter.inMemoryHotspotReviewCache.delete(projectId);
    } else {
      SqliteDatabaseAdapter.inMemoryHotspotReviewCache.clear();
    }
  }

  private static summarizeForensicReport(report: ForensicDissectionReport): ForensicDissectionSummary {
    return {
      runId: report.runId,
      softwareId: report.softwareId,
      softwareName: report.softwareName,
      forensicReportSha256: report.custodyDigest.forensicReportSha256,
      entrypointsCount: report.attackSurface.summary.entrypointsCount,
      criticalSinksCount: report.attackSurface.summary.criticalSinksCount,
      confirmedPathsCount: report.attackSurface.summary.confirmedPathsCount,
      circularDependenciesCount: report.architectureGraph.summary.circularDependenciesCount,
      godFilesCount: report.architectureGraph.summary.godFilesCount,
      duplicatedBlocksCount: report.duplicationAndDebt.duplicatedBlocksCount,
      duplicatedLinesDensity: report.duplicationAndDebt.duplicatedLinesDensity,
      sqaleDebtMinutes: report.duplicationAndDebt.sqaleDebtMinutes,
      sqaleDebtRatio: report.duplicationAndDebt.sqaleDebtRatio,
      sqaleRating: report.duplicationAndDebt.sqaleRating,
      commentLinesDensity: report.duplicationAndDebt.commentLinesDensity,
      scaTotalCves: report.scaReachability.summary.totalCves,
      scaDirectReachableCount: report.scaReachability.summary.directReachableCount,
      scaImportedCount: report.scaReachability.summary.importedCount,
      scaTransitiveUnreachedCount: report.scaReachability.summary.transitiveUnreachedCount,
      filesCount: report.custodyDigest.filesCount,
    };
  }

  public saveForensicDissection(
    report: ForensicDissectionReport,
    createdAtIso?: string
  ): ForensicDissectionSummary {
    const summary = SqliteDatabaseAdapter.summarizeForensicReport(report);
    const id = `fdis-${report.runId}-${report.softwareId}`;
    const createdAt = createdAtIso || new Date().toISOString();
    this.db
      .prepare(`
        INSERT OR REPLACE INTO forensic_dissections (
          id, run_id, software_id, software_name, forensic_report_sha256, summary_json, report_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        id,
        report.runId,
        report.softwareId,
        report.softwareName,
        report.custodyDigest.forensicReportSha256,
        JSON.stringify(summary),
        JSON.stringify(report),
        createdAt
      );
    return summary;
  }

  public getForensicDissectionByRunId(
    runId: string,
    softwareId?: string
  ): {
    primary: ForensicDissectionReport | null;
    bySoftware: Record<string, ForensicDissectionReport>;
    summariesBySoftware: Record<string, ForensicDissectionSummary>;
  } {
    const rows = this.db
      .prepare(
        'SELECT software_id, summary_json, report_json FROM forensic_dissections WHERE run_id = ? ORDER BY software_id ASC'
      )
      .all(runId) as Array<Record<string, unknown>>;

    const bySoftware: Record<string, ForensicDissectionReport> = {};
    const summariesBySoftware: Record<string, ForensicDissectionSummary> = {};
    for (const row of rows) {
      const swId = String(row.software_id || '');
      if (!swId) continue;
      const report = safeJsonParse<ForensicDissectionReport | null>(
        String(row.report_json || ''),
        null
      );
      if (!report) continue;
      bySoftware[swId] = report;
      summariesBySoftware[swId] = safeJsonParse<ForensicDissectionSummary>(
        String(row.summary_json || ''),
        SqliteDatabaseAdapter.summarizeForensicReport(report)
      );
    }

    const keys = Object.keys(bySoftware);
    const primary =
      (softwareId && bySoftware[softwareId]) || (keys.length > 0 ? bySoftware[keys[0]] : null);
    return { primary, bySoftware, summariesBySoftware };
  }

  private mapRowToQualityGateHistory(row: Record<string, unknown>): QualityGateHistoryRecord {
    const validRatings = new Set<QualityGateHistoryRecord['securityReviewRating']>([
      'A',
      'B',
      'C',
      'D',
      'E',
    ]);
    const rawRating = String(row.security_review_rating || 'A').toUpperCase() as QualityGateHistoryRecord['securityReviewRating'];
    const rating = validRatings.has(rawRating) ? rawRating : 'A';

    const validNcds = new Set<QualityGateNcdMode>([
      'PREVIOUS_VERSION',
      'NUMBER_OF_DAYS',
      'SPECIFIC_DATE',
    ]);
    const rawNcd = String(row.ncd_mode || 'PREVIOUS_VERSION') as QualityGateNcdMode;
    const ncdMode = validNcds.has(rawNcd) ? rawNcd : 'PREVIOUS_VERSION';

    const validStatuses = new Set<QualityGateHistoryStatus>([
      'PASSED',
      'BLOCKED',
      'APPROVED_WITH_RESERVATIONS',
      'NOT_COMPUTED',
    ]);
    const rawStatus = String(row.status || 'NOT_COMPUTED') as QualityGateHistoryStatus;
    const status = validStatuses.has(rawStatus) ? rawStatus : 'NOT_COMPUTED';

    const toNullableNum = (v: unknown): number | null =>
      v === null || v === undefined ? null : Number(v);

    return {
      id: String(row.id || ''),
      projectId: String(row.project_id || ''),
      runId: String(row.run_id || ''),
      projectVersion: String(row.project_version || '1.0.0'),
      ncdMode,
      gateId: String(row.gate_id || 'winhood-standard-v2'),
      status,
      newIssuesCount: Number(row.new_issues_count ?? 0),
      securityReviewRating: rating,
      coveragePercent: toNullableNum(row.coverage_percent),
      duplicationPercent: toNullableNum(row.duplication_percent),
      aiCodeDetected: Number(row.ai_code_detected ?? 0) === 1,
      evaluatedAt: String(row.evaluated_at || ''),
    };
  }

  public recordQualityGateHistory(input: {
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
  }): QualityGateHistoryRecord {
    const id =
      (input.id && input.id.trim()) ||
      `qgh-${input.projectId}-${input.runId}-${crypto.randomUUID().slice(0, 8)}`;
    const record: QualityGateHistoryRecord = {
      id,
      projectId: input.projectId,
      runId: input.runId,
      projectVersion: input.projectVersion || '1.0.0',
      ncdMode: input.ncdMode || 'PREVIOUS_VERSION',
      gateId: input.gateId || 'winhood-standard-v2',
      status: input.status,
      newIssuesCount: Math.max(0, Math.floor(input.newIssuesCount ?? 0)),
      securityReviewRating: input.securityReviewRating || 'A',
      coveragePercent:
        input.coveragePercent === undefined || input.coveragePercent === null
          ? null
          : Number(input.coveragePercent),
      duplicationPercent:
        input.duplicationPercent === undefined || input.duplicationPercent === null
          ? null
          : Number(input.duplicationPercent),
      aiCodeDetected: Boolean(input.aiCodeDetected),
      evaluatedAt: input.evaluatedAt || new Date().toISOString(),
    };

    this.db
      .prepare(`
        INSERT OR REPLACE INTO quality_gate_history (
          id,
          project_id,
          run_id,
          project_version,
          ncd_mode,
          gate_id,
          status,
          new_issues_count,
          security_review_rating,
          coverage_percent,
          duplication_percent,
          ai_code_detected,
          evaluated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        record.id,
        record.projectId,
        record.runId,
        record.projectVersion,
        record.ncdMode,
        record.gateId,
        record.status,
        record.newIssuesCount,
        record.securityReviewRating,
        record.coveragePercent,
        record.duplicationPercent,
        record.aiCodeDetected ? 1 : 0,
        record.evaluatedAt
      );

    return record;
  }

  public listQualityGateHistoryForProject(projectId: string): QualityGateHistoryRecord[] {
    if (!projectId) return [];
    const rows = this.db
      .prepare(`
        SELECT
          id,
          project_id,
          run_id,
          project_version,
          ncd_mode,
          gate_id,
          status,
          new_issues_count,
          security_review_rating,
          coverage_percent,
          duplication_percent,
          ai_code_detected,
          evaluated_at
        FROM quality_gate_history
        WHERE project_id = ?
        ORDER BY evaluated_at DESC, rowid DESC
      `)
      .all(projectId) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRowToQualityGateHistory(r));
  }

  public getLatestQualityGateHistoryForProject(
    projectId: string,
    excludeRunId?: string
  ): QualityGateHistoryRecord | null {
    const history = this.listQualityGateHistoryForProject(projectId);
    for (const item of history) {
      if (excludeRunId && item.runId === excludeRunId) continue;
      return item;
    }
    return null;
  }

  private persistRunForensicDissectionsTx(
    run: Record<string, unknown>,
    runId: string,
    nowIso: string
  ): void {
    const bySw =
      run.forensicDissectionsBySoftware &&
      typeof run.forensicDissectionsBySoftware === 'object' &&
      !Array.isArray(run.forensicDissectionsBySoftware)
        ? (run.forensicDissectionsBySoftware as Record<string, ForensicDissectionReport>)
        : {};
    const entries = Object.values(bySw).filter(
      (rep): rep is ForensicDissectionReport => Boolean(rep && typeof rep === 'object' && rep.softwareId)
    );
    if (
      entries.length === 0 &&
      run.forensicDissection &&
      typeof run.forensicDissection === 'object'
    ) {
      entries.push(run.forensicDissection as ForensicDissectionReport);
    }
    for (const report of entries) {
      this.saveForensicDissection({ ...report, runId }, nowIso);
    }
  }

  private persistProjectsTx(
    projects: Array<Record<string, unknown>>,
    projectIdsSet: Set<string>,
    nowIso: string
  ): number {
    const insertProjectStmt = this.db.prepare(`
      INSERT INTO projects (
        id, name, category, objective, default_quality_gate_id, payload_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    let count = 0;
    for (const proj of projects) {
      if (!proj || typeof proj !== 'object') continue;
      const id = String(proj.id || `proj-${count + 1}`);
      projectIdsSet.add(id);
      insertProjectStmt.run(
        id,
        String(proj.name || 'Projeto Sem Nome'),
        proj.category ? String(proj.category) : null,
        proj.objective ? String(proj.objective) : null,
        proj.defaultQualityGateId ? String(proj.defaultQualityGateId) : null,
        JSON.stringify(proj),
        String(proj.createdAt || nowIso),
        String(proj.updatedAt || proj.createdAt || nowIso)
      );
      count += 1;
    }
    return count;
  }

  private ensureFallbackProjectTx(
    projectId: string,
    projectIdsSet: Set<string>,
    nowIso: string
  ): string {
    const effectiveId = projectId || 'proj-default';
    if (!projectIdsSet.has(effectiveId)) {
      projectIdsSet.add(effectiveId);
      this.db
        .prepare(`
          INSERT INTO projects (
            id, name, category, objective, default_quality_gate_id, payload_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          effectiveId,
          effectiveId,
          null,
          null,
          null,
          JSON.stringify({
            id: effectiveId,
            name: effectiveId,
            objective: '',
            description: '',
            owner: 'local-operator',
            createdAt: nowIso,
            updatedAt: nowIso,
            history: [],
            __syntheticPlaceholder: true,
          }),
          nowIso,
          nowIso
        );
    }
    return effectiveId;
  }

  private persistSoftwaresTx(
    softwares: Array<Record<string, unknown>>,
    projectIdsSet: Set<string>,
    keyId: string,
    nowIso: string
  ): number {
    const insertSoftwareStmt = this.db.prepare(`
      INSERT INTO softwares (
        id, project_id, name, version, encrypted_source_envelope, encryption_key_id, payload_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    let count = 0;
    for (const sw of softwares) {
      if (!sw || typeof sw !== 'object') continue;
      const id = String(sw.id || `sw-${count + 1}`);
      const projectId = this.ensureFallbackProjectTx(
        String(sw.projectId || 'proj-default'),
        projectIdsSet,
        nowIso
      );

      const rawMap = sw.sourceFilesContent;
      const hasInMemoryMap =
        rawMap &&
        typeof rawMap === 'object' &&
        !Array.isArray(rawMap) &&
        Object.keys(rawMap as Record<string, string>).length > 0;
      const existingEnvelope =
        typeof sw.encryptedSourceFilesEnvelope === 'string'
          ? sw.encryptedSourceFilesEnvelope
          : '';
      const inMemoryFiles: Record<string, string> = hasInMemoryMap
        ? (rawMap as Record<string, string>)
        : existingEnvelope
          ? decryptSourceFilesEnvelopeMap(existingEnvelope)
          : {};

      const encryptedEnvelope =
        existingEnvelope.startsWith(WHDB_ENVELOPE_PREFIX) && !hasInMemoryMap
          ? existingEnvelope
          : encryptSourceFilesEnvelopeMap(inMemoryFiles);

      const sanitizedSwPayload = {
        ...sw,
        sourceFilesContent: {},
        encryptedSourceFilesEnvelope: encryptedEnvelope,
        sourceFilesEncryptedAtRest: true,
        sourceFilesEncryptionKeyId: keyId,
      };

      insertSoftwareStmt.run(
        id,
        projectId,
        String(sw.name || 'Software'),
        sw.version ? String(sw.version) : null,
        encryptedEnvelope,
        keyId,
        JSON.stringify(sanitizedSwPayload),
        String(sw.createdAt || sw.releaseDate || nowIso)
      );
      count += 1;
    }
    return count;
  }

  private persistMigratedTriageFromFinding(
    rawFinding: Record<string, unknown>,
    projectId: string,
    fingerprint: string,
    triageStatus: FindingValidationLifecycleState,
    inheritedFromRunId: string | null,
    runId: string,
    nowIso: string
  ): void {
    const retestHistory = Array.isArray(rawFinding.retestHistory)
      ? (rawFinding.retestHistory as Array<Record<string, unknown>>)
      : [];
    const lastHistory =
      retestHistory.length > 0 ? retestHistory[retestHistory.length - 1] : undefined;
    this.upsertTriageDecision({
      projectId,
      fingerprint,
      lifecycleState: triageStatus,
      validationStatus:
        (rawFinding.validationStatus as FindingValidationLifecycleState) || triageStatus,
      rationale: String(lastHistory?.notes || 'Migrated triage decision'),
      reviewedBy: String(lastHistory?.actor || 'local-operator'),
      reviewedAt: String(lastHistory?.timestamp || rawFinding.collectedAt || nowIso),
      expiresAt: typeof rawFinding.triageExpiresAt === 'string' ? rawFinding.triageExpiresAt : null,
      sourceRunId: inheritedFromRunId || runId,
      ruleId: String(rawFinding.originalRuleId || 'rule'),
    });
  }

  private persistSingleFindingTx(
    insertFindingStmt: ReturnType<DatabaseSync['prepare']>,
    rawFinding: Record<string, unknown>,
    runId: string,
    projectId: string,
    findingIndex: number,
    fallbackCreatedAt: string,
    nowIso: string
  ): { triageImported: number } {
    const findingId = String(rawFinding.id || `${runId}-fnd-${findingIndex}`);
    const fingerprint = computeCanonicalFindingFingerprint(
      rawFinding as Partial<NormalizedFinding>
    );
    const encryptedSnippet = encryptSensitiveText(
      typeof rawFinding.snippet === 'string' ? rawFinding.snippet : ''
    );
    const triageStatus = String(
      rawFinding.lifecycleState || rawFinding.validationStatus || 'OPEN'
    ) as FindingValidationLifecycleState;
    const inheritedFromRunId =
      typeof rawFinding.inheritedFromRunId === 'string' ? rawFinding.inheritedFromRunId : null;

    insertFindingStmt.run(
      findingId,
      runId,
      projectId,
      fingerprint,
      String(rawFinding.originalRuleId || 'rule'),
      rawFinding.cwe ? String(rawFinding.cwe) : null,
      String(rawFinding.category || 'CODE_QUALITY'),
      String(rawFinding.severity || 'MEDIUM'),
      String(rawFinding.filePath || 'unknown'),
      Number(rawFinding.lineNumber || 0),
      rawFinding.isNewCode === false ? 0 : 1,
      triageStatus,
      encryptedSnippet,
      inheritedFromRunId,
      JSON.stringify({ ...rawFinding, fingerprint, snippet: '[ENCRYPTED_AT_REST]' }),
      String(rawFinding.collectedAt || fallbackCreatedAt)
    );

    if (!isTriagedExemptState(triageStatus)) {
      return { triageImported: 0 };
    }

    this.persistMigratedTriageFromFinding(
      rawFinding,
      projectId,
      fingerprint,
      triageStatus,
      inheritedFromRunId,
      runId,
      nowIso
    );
    return { triageImported: 1 };
  }

  private persistRunsAndFindingsTx(
    runs: Array<Record<string, unknown>>,
    projectIdsSet: Set<string>,
    nowIso: string
  ): { runsImported: number; findingsImported: number; triageDecisionsImported: number } {
    const insertRunStmt = this.db.prepare(`
      INSERT INTO benchmark_runs (
        id, project_id, branch_name, commit_sha, status, quality_gate_passed, new_code_gate_passed,
        signed_manifest_json, payload_json, started_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertFindingStmt = this.db.prepare(`
      INSERT OR REPLACE INTO findings (
        id, run_id, project_id, fingerprint, rule_id, cwe_id, category, severity,
        file_path, line_number, is_new_code, triage_status, encrypted_snippet,
        inherited_from_run_id, payload_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    let runsImported = 0;
    let findingsImported = 0;
    let triageDecisionsImported = 0;

    for (const run of runs) {
      if (!run || typeof run !== 'object') continue;
      const runId = String(run.id || `run-${runsImported + 1}`);
      const projectId = this.ensureFallbackProjectTx(
        String(run.projectId || 'proj-default'),
        projectIdsSet,
        nowIso
      );
      const runFindings = Array.isArray(run.findings)
        ? (run.findings as Array<Record<string, unknown>>)
        : [];
      const scoreCards = Array.isArray(run.scoreCards)
        ? (run.scoreCards as Array<Record<string, unknown>>)
        : [];
      const qgPassed =
        scoreCards.length > 0 &&
        scoreCards.every(
          (sc) => sc?.qualityGateStatus === 'PASSED' || sc?.qualityGateStatus === 'WARN'
        )
          ? 1
          : 0;

      insertRunStmt.run(
        runId,
        projectId,
        run.branchName ? String(run.branchName) : 'main',
        run.commitSha ? String(run.commitSha) : null,
        String(run.status || 'COMPLETED'),
        qgPassed,
        null,
        run.signedManifest ? JSON.stringify(run.signedManifest) : null,
        JSON.stringify({ ...run, findings: [] }),
        String(run.startedAt || nowIso),
        run.completedAt ? String(run.completedAt) : null
      );
      runsImported += 1;

      for (const rawFinding of runFindings) {
        if (!rawFinding || typeof rawFinding !== 'object') continue;
        findingsImported += 1;
        const { triageImported } = this.persistSingleFindingTx(
          insertFindingStmt,
          rawFinding,
          runId,
          projectId,
          findingsImported,
          String(run.startedAt || nowIso),
          nowIso
        );
        triageDecisionsImported += triageImported;
      }

      this.persistRunForensicDissectionsTx(run, runId, nowIso);
    }

    return { runsImported, findingsImported, triageDecisionsImported };
  }

  private pickFirstString(
    record: Record<string, unknown>,
    keys: string[],
    fallback = ''
  ): string {
    for (const k of keys) {
      const val = record[k];
      if (typeof val === 'string' && val.length > 0) return val;
    }
    return fallback;
  }

  private normalizeExplicitTriageDecisionRow(
    rawDecision: Record<string, unknown>,
    nowIso: string
  ): IssueTriageDecisionRecord | null {
    const projectId = this.pickFirstString(rawDecision, ['projectId', 'project_id']);
    const fingerprint = this.pickFirstString(rawDecision, ['fingerprint']);
    if (!projectId || !fingerprint) return null;
    const lifecycleState = this.pickFirstString(
      rawDecision,
      ['lifecycleState', 'lifecycle_state'],
      'FALSE_POSITIVE'
    ) as FindingValidationLifecycleState;
    const validationStatus = this.pickFirstString(
      rawDecision,
      ['validationStatus', 'validation_status'],
      lifecycleState
    ) as FindingValidationLifecycleState;
    const expiresAt = this.pickFirstString(rawDecision, ['expiresAt', 'expires_at']);
    const sourceRunId = this.pickFirstString(rawDecision, ['sourceRunId', 'source_run_id']);
    const ruleId = this.pickFirstString(rawDecision, ['ruleId', 'rule_id']);
    return {
      projectId,
      fingerprint,
      lifecycleState,
      validationStatus,
      rationale: this.pickFirstString(rawDecision, ['rationale']),
      reviewedBy: this.pickFirstString(
        rawDecision,
        ['reviewedBy', 'reviewed_by'],
        'local-operator'
      ),
      reviewedAt: this.pickFirstString(rawDecision, ['reviewedAt', 'reviewed_at'], nowIso),
      expiresAt: expiresAt || null,
      sourceRunId: sourceRunId || null,
      ruleId: ruleId || null,
    };
  }

  private persistExplicitTriageDecisionsTx(
    explicitTriageDecisions: Array<Record<string, unknown>>,
    nowIso: string
  ): number {
    let count = 0;
    for (const rawDecision of explicitTriageDecisions) {
      if (!rawDecision || typeof rawDecision !== 'object') continue;
      const normalized = this.normalizeExplicitTriageDecisionRow(rawDecision, nowIso);
      if (!normalized) continue;
      this.upsertTriageDecision(normalized);
      count += 1;
    }
    return count;
  }

  private persistAuditLogsAndKvTx(
    state: Record<string, unknown>,
    auditLogs: Array<Record<string, unknown>>,
    nowIso: string,
    migrationMeta?: Record<string, unknown>
  ): number {
    const insertAuditStmt = this.db.prepare(`
      INSERT INTO audit_logs (
        timestamp, action, domain, actor_id, target, details, payload_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `);

    let auditLogsImported = 0;
    for (const log of auditLogs) {
      if (!log || typeof log !== 'object') continue;
      insertAuditStmt.run(
        String(log.timestamp || nowIso),
        String(log.action || 'EVENT'),
        String(log.domain || 'SYSTEM'),
        log.actor ? String(log.actor) : null,
        log.projectId ? String(log.projectId) : null,
        log.details ? String(log.details) : null,
        JSON.stringify(log)
      );
      auditLogsImported += 1;
    }

    const upsertKvStmt = this.db.prepare(`
      INSERT INTO workspace_kv_store (key, encrypted_envelope, plain_json, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET
        encrypted_envelope = excluded.encrypted_envelope,
        plain_json = excluded.plain_json,
        updated_at = excluded.updated_at
    `);

    for (const key of WORKSPACE_KV_PLAIN_KEYS) {
      if (state[key] !== undefined) {
        upsertKvStmt.run(key, null, JSON.stringify(state[key]), nowIso);
      }
    }

    for (const key of WORKSPACE_KV_ENCRYPTED_KEYS) {
      if (state[key] !== undefined) {
        const encrypted = encryptSensitiveText(JSON.stringify(state[key]));
        upsertKvStmt.run(key, encrypted, null, nowIso);
      }
    }

    if (migrationMeta) {
      upsertKvStmt.run(
        SqliteDatabaseAdapter.MIGRATION_MARKER_KEY,
        null,
        JSON.stringify(migrationMeta),
        nowIso
      );
    }

    return auditLogsImported;
  }

  /**
   * Saves the full workspace state atomically inside a SQLite WAL transaction,
   * encrypting source code envelopes, finding snippets, and sensitive KV entries via KMS.
   */
  public saveFullWorkspaceState(
    state: Record<string, unknown>,
    options?: { recordMigrationMarker?: boolean; legacyJsonPath?: string }
  ): {
    projectsImported: number;
    softwaresImported: number;
    runsImported: number;
    findingsImported: number;
    triageDecisionsImported: number;
    auditLogsImported: number;
  } {
    const projects = Array.isArray(state.projects)
      ? (state.projects as Array<Record<string, unknown>>)
      : [];
    const softwares = Array.isArray(state.softwares)
      ? (state.softwares as Array<Record<string, unknown>>)
      : [];
    const runs = Array.isArray(state.runs) ? (state.runs as Array<Record<string, unknown>>) : [];
    const auditLogs = Array.isArray(state.auditLogs)
      ? (state.auditLogs as Array<Record<string, unknown>>)
      : [];
    const explicitTriageDecisions = Array.isArray(state.triageDecisions)
      ? (state.triageDecisions as Array<Record<string, unknown>>)
      : [];

    const { keyId } = KeyManagementService.getActiveVaultAesKey();
    const nowIso = new Date().toISOString();
    const projectIdsSet = new Set<string>();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.exec('DELETE FROM forensic_dissections');
      this.db.exec('DELETE FROM findings');
      this.db.exec('DELETE FROM benchmark_runs');
      this.db.exec('DELETE FROM softwares');
      this.db.exec('DELETE FROM projects');
      this.db.exec('DELETE FROM audit_logs');

      const projectsImported = this.persistProjectsTx(projects, projectIdsSet, nowIso);
      const softwaresImported = this.persistSoftwaresTx(softwares, projectIdsSet, keyId, nowIso);
      const runResult = this.persistRunsAndFindingsTx(runs, projectIdsSet, nowIso);
      const runsImported = runResult.runsImported;
      const findingsImported = runResult.findingsImported;
      const triageDecisionsImported =
        runResult.triageDecisionsImported +
        this.persistExplicitTriageDecisionsTx(explicitTriageDecisions, nowIso);

      const auditLogsImported = this.persistAuditLogsAndKvTx(
        state,
        auditLogs,
        nowIso,
        options?.recordMigrationMarker
          ? {
              migratedAt: nowIso,
              legacyJsonPath: options.legacyJsonPath || null,
              projectsImported,
              softwaresImported,
              runsImported,
              findingsImported,
              triageDecisionsImported,
              auditLogsImported: auditLogs.length,
            }
          : undefined
      );

      this.db.exec('COMMIT');
      return {
        projectsImported,
        softwaresImported,
        runsImported,
        findingsImported,
        triageDecisionsImported,
        auditLogsImported,
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  private hydrateSoftwaresFromRows(
    softwareRows: Array<Record<string, unknown>>
  ): Array<Record<string, unknown>> {
    const softwares: Array<Record<string, unknown>> = [];
    for (const row of softwareRows) {
      const parsed = safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: row.id,
        projectId: row.project_id,
        name: row.name,
        version: row.version || '1.0.0',
      });
      const envelope =
        typeof row.encrypted_source_envelope === 'string' && row.encrypted_source_envelope
          ? row.encrypted_source_envelope
          : typeof parsed.encryptedSourceFilesEnvelope === 'string'
            ? parsed.encryptedSourceFilesEnvelope
            : '';
      const decryptedFiles = envelope
        ? decryptSourceFilesEnvelopeMap(envelope)
        : {};
      softwares.push({
        ...parsed,
        sourceFilesContent: decryptedFiles,
        encryptedSourceFilesEnvelope: envelope || undefined,
        sourceFilesEncryptedAtRest: true,
        sourceFilesEncryptionKeyId:
          typeof row.encryption_key_id === 'string' ? row.encryption_key_id : undefined,
      });
    }
    return softwares;
  }

  private hydrateFindingsByRunIdFromRows(
    findingRows: Array<Record<string, unknown>>
  ): Map<string, Array<Record<string, unknown>>> {
    const findingsByRunId = new Map<string, Array<Record<string, unknown>>>();
    for (const row of findingRows) {
      const runId = String(row.run_id || '');
      const parsed = safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: row.id,
        runId,
      });
      const decryptedSnippet = decryptSensitiveText(
        typeof row.encrypted_snippet === 'string' ? row.encrypted_snippet : null
      );
      const triageStatus = String(row.triage_status || parsed.validationStatus || 'VALIDATED');
      const hydratedFinding: Record<string, unknown> = {
        ...parsed,
        fingerprint: String(row.fingerprint || parsed.fingerprint || ''),
        snippet:
          decryptedSnippet ||
          (parsed.snippet !== '[ENCRYPTED_AT_REST]' ? String(parsed.snippet || '') : ''),
        validationStatus: parsed.validationStatus || triageStatus,
        ...(parsed.lifecycleState || isTriagedExemptState(triageStatus)
          ? { lifecycleState: parsed.lifecycleState || triageStatus }
          : {}),
        ...(typeof row.inherited_from_run_id === 'string' && row.inherited_from_run_id
          ? { inheritedFromRunId: row.inherited_from_run_id }
          : {}),
      };
      let list = findingsByRunId.get(runId);
      if (!list) {
        list = [];
        findingsByRunId.set(runId, list);
      }
      list.push(hydratedFinding);
    }
    return findingsByRunId;
  }

  private hydrateProjectsFromRows(
    projectRows: Array<Record<string, unknown>>
  ): Array<Record<string, unknown>> {
    const projects: Array<Record<string, unknown>> = [];
    for (const row of projectRows) {
      const parsed = safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: row.id,
        name: row.name,
        category: row.category || undefined,
        objective: row.objective || '',
        description: '',
        owner: 'local-operator',
        defaultQualityGateId: row.default_quality_gate_id || undefined,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        history: [],
      });
      if (parsed.__syntheticPlaceholder) continue;
      projects.push(parsed);
    }
    return projects;
  }

  private hydrateRunsFromRows(
    runRows: Array<Record<string, unknown>>,
    findingsByRunId: Map<string, Array<Record<string, unknown>>>
  ): Array<Record<string, unknown>> {
    const runs: Array<Record<string, unknown>> = [];
    for (const row of runRows) {
      const runId = String(row.id || '');
      const parsed = safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: runId,
        projectId: row.project_id,
        status: row.status,
        startedAt: row.started_at,
        completedAt: row.completed_at,
      });
      const persistedForensics = this.getForensicDissectionByRunId(runId);
      const hasPersistedForensics = Object.keys(persistedForensics.bySoftware).length > 0;
      const hydratedRun: Record<string, unknown> = {
        ...parsed,
        findings: findingsByRunId.get(runId) || [],
      };
      if (hasPersistedForensics) {
        hydratedRun.forensicDissection =
          (parsed.forensicDissection as ForensicDissectionReport | undefined) ||
          persistedForensics.primary ||
          undefined;
        hydratedRun.forensicDissectionsBySoftware =
          (parsed.forensicDissectionsBySoftware as
            | Record<string, ForensicDissectionReport>
            | undefined) || persistedForensics.bySoftware;
      }
      runs.push(hydratedRun);
    }
    return runs;
  }

  /**
   * Loads and decrypts the full workspace state from `winhood.sqlite`.
   * Returns `null` if the database has no persisted state yet.
   */
  public loadFullWorkspaceState<T = Record<string, unknown>>(): T | null {
    const projectRows = this.db
      .prepare('SELECT id, name, category, objective, default_quality_gate_id, payload_json, created_at, updated_at FROM projects ORDER BY rowid ASC')
      .all() as Array<Record<string, unknown>>;

    const softwareRows = this.db
      .prepare('SELECT id, project_id, name, version, encrypted_source_envelope, encryption_key_id, payload_json, created_at FROM softwares ORDER BY rowid ASC')
      .all() as Array<Record<string, unknown>>;

    const runRows = this.db
      .prepare('SELECT id, project_id, status, signed_manifest_json, payload_json, started_at, completed_at FROM benchmark_runs ORDER BY rowid ASC')
      .all() as Array<Record<string, unknown>>;

    const kvRows = this.db
      .prepare('SELECT key, encrypted_envelope, plain_json FROM workspace_kv_store')
      .all() as Array<Record<string, unknown>>;

    if (
      projectRows.length === 0 &&
      softwareRows.length === 0 &&
      runRows.length === 0 &&
      kvRows.length === 0
    ) {
      return null;
    }

    const projects = this.hydrateProjectsFromRows(projectRows);
    const softwares = this.hydrateSoftwaresFromRows(softwareRows);

    const findingRows = this.db
      .prepare('SELECT id, run_id, project_id, fingerprint, triage_status, encrypted_snippet, inherited_from_run_id, payload_json FROM findings ORDER BY rowid ASC')
      .all() as Array<Record<string, unknown>>;
    const findingsByRunId = this.hydrateFindingsByRunIdFromRows(findingRows);
    const runs = this.hydrateRunsFromRows(runRows, findingsByRunId);

    const auditRows = this.db
      .prepare('SELECT timestamp, action, domain, actor_id, target, details, payload_json FROM audit_logs ORDER BY id ASC')
      .all() as Array<Record<string, unknown>>;

    const auditLogs: Array<Record<string, unknown>> = auditRows.map((row, idx) =>
      safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: `aud-${idx + 1}`,
        timestamp: row.timestamp,
        actor: row.actor_id || 'system',
        action: row.action,
        domain: row.domain,
        projectId: row.target || undefined,
        details: row.details || '',
      })
    );

    const state: Record<string, unknown> = {
      projects,
      softwares,
      runs,
      auditLogs,
    };

    for (const kv of kvRows) {
      const key = String(kv.key || '');
      if (!key || key === SqliteDatabaseAdapter.MIGRATION_MARKER_KEY) continue;
      if (typeof kv.encrypted_envelope === 'string' && kv.encrypted_envelope) {
        const plain = decryptSensitiveText(kv.encrypted_envelope);
        state[key] = safeJsonParse(plain, []);
      } else if (typeof kv.plain_json === 'string' && kv.plain_json) {
        state[key] = safeJsonParse(kv.plain_json, null);
      }
    }

    return state as unknown as T;
  }

  public getDatabaseHandle(): DatabaseSync {
    return this.db;
  }
}
