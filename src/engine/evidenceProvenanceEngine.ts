import crypto from 'crypto';
import { KeyManagementService } from '../security/KeyManagementService';
import { compareFindingsCanonically } from './scoringEngine';
import {
  EvidenceRecord,
  ManifestVerificationState,
  NormalizedFinding,
  SignedEvidenceManifest,
  Software,
  ToolExecutionRecord,
  VeracityCheckResult,
} from '../types/benchmark';

export const GENESIS_EVIDENCE_HASH = '0'.repeat(64);

export function computeEvidenceChainHash(evidenceChain: EvidenceRecord[]): string {
  return evidenceChain.length > 0
    ? evidenceChain[evidenceChain.length - 1]!.sha256
    : GENESIS_EVIDENCE_HASH;
}

function sha256Hex(payload: string): string {
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

function hmacSha256Hex(payload: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
}

export function computeCanonicalEvidenceHash(
  record: Omit<EvidenceRecord, 'sha256'>,
  previousRecordSha256: string
): string {
  const canonicalPayload = JSON.stringify({
    id: record.id,
    runId: record.runId,
    softwareId: record.softwareId,
    softwareName: record.softwareName,
    version: record.version,
    commitHash: record.commitHash || '',
    sourceHash: record.sourceHash || '',
    criterionId: record.criterionId || '',
    evidenceType: record.evidenceType || 'STATIC_AST_FINDING',
    origin: record.origin || 'WINHOOD_ENGINE',
    responsibleActor: record.responsibleActor || 'system',
    category: record.category,
    toolName: record.toolName,
    toolVersion: record.toolVersion,
    timestamp: record.timestamp,
    resultSummary: record.resultSummary,
    severity: record.severity,
    fileOrComponent: record.fileOrComponent,
    validationStatus: record.validationStatus,
    rawPayloadPreview: record.rawPayloadPreview,
    immutableIndex: record.immutableIndex,
    previousRecordSha256,
  });
  return sha256Hex(canonicalPayload);
}

interface EvidenceChainCursor {
  evidenceChain: EvidenceRecord[];
  previousHash: string;
  immutableIndex: number;
}

function pushChainedEvidenceRecord(
  cursor: EvidenceChainCursor,
  baseWithoutChain: Omit<EvidenceRecord, 'sha256' | 'immutableIndex' | 'previousRecordSha256'>
): void {
  const baseRecord: Omit<EvidenceRecord, 'sha256'> = {
    ...baseWithoutChain,
    immutableIndex: cursor.immutableIndex,
    previousRecordSha256: cursor.previousHash,
  };
  const recordHash = computeCanonicalEvidenceHash(baseRecord, cursor.previousHash);
  cursor.evidenceChain.push({ ...baseRecord, sha256: recordHash });
  cursor.previousHash = recordHash;
  cursor.immutableIndex += 1;
}

function buildVeracityEvidenceBase(
  vr: VeracityCheckResult,
  sw: Software | undefined,
  runId: string,
  immutableIndex: number,
  responsibleActor: string,
  deterministicTimestamp?: string
): Omit<EvidenceRecord, 'sha256' | 'immutableIndex' | 'previousRecordSha256'> {
  return {
    id: `ev-veracity-${runId}-${vr.softwareId}-${immutableIndex}`,
    runId,
    softwareId: vr.softwareId,
    softwareName: vr.softwareName,
    version: sw?.version || 'unknown',
    commitHash: sw?.commitHash || 'NOT_DECLARED',
    sourceHash: sw?.packageSha256 || 'UNVERIFIED',
    criterionId: 'VERACITY-19-CHECKS',
    evidenceType: 'VERACITY_ATTESTATION',
    origin: sw?.dataOrigin || 'USER_SOURCE',
    responsibleActor,
    category: 'VERACITY_AUDIT',
    toolName: 'WinHood Veracity & Provenance Auditor',
    toolVersion: '4.4.0',
    timestamp: deterministicTimestamp || vr.auditedAt,
    resultSummary: `Classificação=${vr.overallClassification} | Cobertura=${vr.overallCoveragePercent}% | Elegível=${vr.checks.eligibleForScoring}`,
    severity: vr.checks.eligibleForScoring ? 'INFO' : 'HIGH',
    fileOrComponent: 'SOURCE_MANIFEST',
    validationStatus: vr.overallClassification,
    rawPayloadPreview: JSON.stringify({
      overallClassification: vr.overallClassification,
      eligibleForScoring: vr.checks.eligibleForScoring,
      warnings: vr.warnings,
      blockingReasons: vr.blockingReasons,
    }),
  };
}

function resolveToolExecutionStatus(exec: ToolExecutionRecord): string {
  if (exec.executionStatus) return exec.executionStatus;
  if (exec.exitCode === 0) return 'MEASURED';
  return exec.exitCode === null ? 'NOT_MEASURED' : 'FAILED';
}

function buildToolExecutionEvidenceBase(
  exec: ToolExecutionRecord,
  sw: Software | undefined,
  runId: string,
  immutableIndex: number,
  responsibleActor: string,
  deterministicTimestamp?: string
): Omit<EvidenceRecord, 'sha256' | 'immutableIndex' | 'previousRecordSha256'> {
  const resolvedExecStatus = resolveToolExecutionStatus(exec);
  const execMethod = exec.executionMethod || 'NATIVE_AST_ENGINE';
  const rawHashPrefix = (exec.rawOutputSha256 || '').slice(0, 16);
  return {
    id: `ev-exec-${runId}-${exec.id}-${immutableIndex}`,
    runId,
    softwareId: exec.softwareId,
    softwareName: sw?.name || exec.softwareId,
    version: sw?.version || 'unknown',
    commitHash: exec.commitHash || sw?.commitHash || 'NOT_DECLARED',
    sourceHash: exec.sourceHash || sw?.packageSha256 || 'UNVERIFIED',
    criterionId: `TOOL-${exec.toolId}`,
    evidenceType: 'TOOL_RAW_OUTPUT',
    origin: execMethod,
    responsibleActor,
    category: exec.canonicalFormat,
    toolName: exec.toolName,
    toolVersion: exec.toolVersion,
    timestamp: deterministicTimestamp || exec.completedAt,
    resultSummary: `Status=${exec.veracityStatus} | ExecStatus=${resolvedExecStatus} | Método=${execMethod} | Arquivos=${exec.analyzedFilesCount}/${exec.eligibleFilesCount} | Exit=${exec.exitCode} | RawOutputSHA256=${rawHashPrefix}`,
    severity: exec.veracityStatus === 'SUCCESS_VALIDATED' ? 'INFO' : 'LOW',
    fileOrComponent: exec.workingDirectory || sw?.inventory?.isolatedStoragePath || 'workspace',
    validationStatus: exec.veracityStatus,
    rawPayloadPreview: (exec.stdout || exec.logs.join(' | ')).slice(0, 400),
  };
}

function buildFindingEvidenceBase(
  f: NormalizedFinding,
  sw: Software | undefined,
  runId: string,
  immutableIndex: number,
  responsibleActor: string,
  deterministicTimestamp?: string
): Omit<EvidenceRecord, 'sha256' | 'immutableIndex' | 'previousRecordSha256'> {
  const inheritedSuffix = f.inheritedFromRunId
    ? ` [inheritedFromRunId=${f.inheritedFromRunId}]`
    : '';
  return {
    id: `ev-finding-${runId}-${f.id}-${immutableIndex}`,
    runId,
    softwareId: f.softwareId,
    softwareName: f.softwareName,
    version: f.softwareVersion,
    commitHash: sw?.commitHash || 'NOT_DECLARED',
    sourceHash: sw?.packageSha256 || 'UNVERIFIED',
    criterionId: f.originalRuleId,
    evidenceType: 'STATIC_AST_FINDING',
    origin: f.originType || 'WINHOOD_NATIVE_STATIC',
    responsibleActor,
    category: f.category,
    toolName: f.toolName,
    toolVersion: f.toolVersion,
    timestamp: deterministicTimestamp || f.collectedAt,
    resultSummary: `[${f.severity}] ${f.originalRuleId}: ${f.title} (${f.filePath}:${f.lineNumber})${inheritedSuffix}`,
    severity: f.severity,
    fileOrComponent: `${f.filePath}:${f.lineNumber}`,
    validationStatus: 'SUCCESS_VALIDATED',
    rawPayloadPreview: f.snippet.slice(0, 320),
    ...(f.inheritedFromRunId ? { inheritedFromRunId: f.inheritedFromRunId } : {}),
  };
}

export function buildVerifiableEvidenceChain(params: {
  runId: string;
  softwares: Software[];
  findings: NormalizedFinding[];
  toolExecutions: ToolExecutionRecord[];
  veracityResults: VeracityCheckResult[];
  responsibleActor?: string;
  deterministicTimestamp?: string;
}): EvidenceRecord[] {
  const {
    runId,
    softwares,
    findings,
    toolExecutions,
    veracityResults,
    responsibleActor = 'winhood-audit-engine',
    deterministicTimestamp,
  } = params;

  const softwareById = new Map<string, Software>(softwares.map((sw) => [sw.id, sw]));
  const sortedVeracityResults = [...veracityResults].sort((a, b) =>
    a.softwareId.localeCompare(b.softwareId)
  );
  const sortedToolExecutions = [...toolExecutions].sort(
    (a, b) =>
      a.softwareId.localeCompare(b.softwareId) ||
      a.toolId.localeCompare(b.toolId) ||
      a.id.localeCompare(b.id)
  );
  const sortedFindings = [...findings].sort(compareFindingsCanonically);

  const cursor: EvidenceChainCursor = {
    evidenceChain: [],
    previousHash: GENESIS_EVIDENCE_HASH,
    immutableIndex: 0,
  };

  for (const vr of sortedVeracityResults) {
    pushChainedEvidenceRecord(
      cursor,
      buildVeracityEvidenceBase(
        vr,
        softwareById.get(vr.softwareId),
        runId,
        cursor.immutableIndex,
        responsibleActor,
        deterministicTimestamp
      )
    );
  }

  for (const exec of sortedToolExecutions) {
    pushChainedEvidenceRecord(
      cursor,
      buildToolExecutionEvidenceBase(
        exec,
        softwareById.get(exec.softwareId),
        runId,
        cursor.immutableIndex,
        responsibleActor,
        deterministicTimestamp
      )
    );
  }

  for (const f of sortedFindings) {
    pushChainedEvidenceRecord(
      cursor,
      buildFindingEvidenceBase(
        f,
        softwareById.get(f.softwareId),
        runId,
        cursor.immutableIndex,
        responsibleActor,
        deterministicTimestamp
      )
    );
  }

  return cursor.evidenceChain;
}

export const DEFAULT_CRYPTOGRAPHIC_SCOPE_DISCLAIMER =
  'A assinatura criptográfica (HMAC-SHA256 + Ed25519) comprova integridade contra adulteração e rastreabilidade dos insumos e saídas registrados nesta execução. Ela NÃO constitui certificação de ausência de vulnerabilidades nem equivalência a testes em ambiente produtivo real.';

interface ManifestExtendedGovernance {
  engineVersion?: string;
  rulePackVersions?: Record<string, string>;
  ruleCatalogSha256?: string;
  artifactHashes?: Record<string, string>;
  gateDecision?: string;
  gateVersion?: string;
  gateHash?: string;
  provenanceMetadata?: SignedEvidenceManifest['provenanceMetadata'];
}

function normalizeExtendedGovernance(ext?: ManifestExtendedGovernance): Record<string, unknown> | null {
  if (!ext) return null;
  const hasAny = Boolean(
    ext.engineVersion ||
      ext.rulePackVersions ||
      ext.ruleCatalogSha256 ||
      ext.artifactHashes ||
      ext.gateDecision ||
      ext.gateVersion ||
      ext.gateHash ||
      ext.provenanceMetadata
  );
  if (!hasAny) return null;

  const sortRecord = (rec?: Record<string, string>) =>
    rec
      ? Object.fromEntries(Object.entries(rec).sort(([a], [b]) => a.localeCompare(b)))
      : undefined;

  return {
    engineVersion: ext.engineVersion || null,
    rulePackVersions: sortRecord(ext.rulePackVersions) || null,
    ruleCatalogSha256: ext.ruleCatalogSha256 || null,
    artifactHashes: sortRecord(ext.artifactHashes) || null,
    gateDecision: ext.gateDecision || null,
    gateVersion: ext.gateVersion || null,
    gateHash: ext.gateHash || null,
    ...(ext.provenanceMetadata ? { provenanceMetadata: ext.provenanceMetadata } : {}),
  };
}

function buildManifestPayloadSha256(params: {
  runId: string;
  algorithmVersion: string;
  evidenceChain: EvidenceRecord[];
  extendedGovernance?: ManifestExtendedGovernance;
}): { merkleOrChainRootSha256: string; manifestPayloadSha256: string; sourceHashes: string[]; toolsHash: string; resultsHash: string } {
  const { runId, algorithmVersion, evidenceChain, extendedGovernance } = params;
  const merkleOrChainRootSha256 =
    evidenceChain.length > 0
      ? evidenceChain[evidenceChain.length - 1]!.sha256
      : GENESIS_EVIDENCE_HASH;

  const sourceHashes = Array.from(
    new Set(evidenceChain.map((e) => e.sourceHash).filter((h): h is string => Boolean(h && h !== 'UNVERIFIED')))
  );
  const toolsHash = sha256Hex(
    JSON.stringify(
      evidenceChain
        .filter((e) => e.evidenceType === 'TOOL_RAW_OUTPUT')
        .map((e) => ({ toolName: e.toolName, toolVersion: e.toolVersion, sha256: e.sha256 }))
    )
  );
  const resultsHash = sha256Hex(
    JSON.stringify(
      evidenceChain
        .filter((e) => e.evidenceType !== 'TOOL_RAW_OUTPUT')
        .map((e) => ({ id: e.id, sha256: e.sha256 }))
    )
  );

  const normalizedExt = normalizeExtendedGovernance(extendedGovernance);
  const baseBody: Record<string, unknown> = {
    runId,
    algorithmVersion,
    recordsCount: evidenceChain.length,
    genesisHash: GENESIS_EVIDENCE_HASH,
    merkleOrChainRootSha256,
    recordHashes: evidenceChain.map((r) => ({
      index: r.immutableIndex,
      id: r.id,
      sha256: r.sha256,
      prev: r.previousRecordSha256,
    })),
  };
  if (normalizedExt) {
    baseBody.extendedGovernance = normalizedExt;
  }

  const manifestCanonicalBody = JSON.stringify(baseBody);

  return {
    merkleOrChainRootSha256,
    manifestPayloadSha256: sha256Hex(manifestCanonicalBody),
    sourceHashes,
    toolsHash,
    resultsHash,
  };
}

/**
 * Gera e assina o manifesto com HMAC-SHA256 + Ed25519 assimétrico.
 * IMPORTANTE (AC-13): Um manifesto recém-assinado recebe verificationState = 'SIGNED' e verified = false
 * até que verifyEvidenceChainAndManifest() execute e valide a cadeia + assinaturas criptográficas.
 */
export function signEvidenceManifestHmacSha256(params: {
  runId: string;
  algorithmVersion: string;
  evidenceChain: EvidenceRecord[];
  signingKeyId?: string;
  generatedAt?: string;
  secret?: string;
  includeEd25519?: boolean;
  engineVersion?: string;
  rulePackVersions?: Record<string, string>;
  ruleCatalogSha256?: string;
  artifactHashes?: Record<string, string>;
  gateDecision?: string;
  gateVersion?: string;
  gateHash?: string;
  provenanceMetadata?: Omit<
    NonNullable<SignedEvidenceManifest['provenanceMetadata']>,
    'cryptographicScopeDisclaimer'
  > & { cryptographicScopeDisclaimer?: string };
}): SignedEvidenceManifest {
  const activeKey = KeyManagementService.getActiveEvidenceHmacKey();
  const {
    runId,
    algorithmVersion,
    evidenceChain,
    signingKeyId = activeKey.keyId,
    generatedAt = new Date().toISOString(),
    secret = activeKey.secret,
    includeEd25519 = true,
    engineVersion,
    rulePackVersions,
    ruleCatalogSha256,
    artifactHashes,
    gateDecision,
    gateVersion,
    gateHash,
    provenanceMetadata: rawProvenance,
  } = params;

  const normalizedProvenance: SignedEvidenceManifest['provenanceMetadata'] = rawProvenance
    ? {
        ...rawProvenance,
        cryptographicScopeDisclaimer:
          rawProvenance.cryptographicScopeDisclaimer || DEFAULT_CRYPTOGRAPHIC_SCOPE_DISCLAIMER,
      }
    : undefined;

  const extendedGovernance: ManifestExtendedGovernance = {
    engineVersion,
    rulePackVersions,
    ruleCatalogSha256,
    artifactHashes,
    gateDecision,
    gateVersion,
    gateHash,
    provenanceMetadata: normalizedProvenance,
  };

  const {
    merkleOrChainRootSha256,
    manifestPayloadSha256,
    sourceHashes,
    toolsHash,
    resultsHash,
  } = buildManifestPayloadSha256({ runId, algorithmVersion, evidenceChain, extendedGovernance });

  const digitalSignatureHmacSha256 = hmacSha256Hex(manifestPayloadSha256, secret);

  let ed25519Signature: string | undefined;
  let ed25519PublicKeyPem: string | undefined;
  let ed25519KeyId: string | undefined;

  if (includeEd25519) {
    try {
      const edKey = KeyManagementService.getActiveEvidenceEd25519Key();
      const sigBuf = crypto.sign(null, Buffer.from(manifestPayloadSha256, 'utf8'), edKey.privateKeyPem);
      ed25519Signature = sigBuf.toString('base64');
      ed25519PublicKeyPem = edKey.publicKeyPem;
      ed25519KeyId = edKey.keyId;
    } catch {
      // If Ed25519 keystore read failed, omit rather than fabricating
    }
  }

  return {
    manifestId: `manifest-${runId}`,
    runId,
    algorithmVersion,
    generatedAt,
    recordsCount: evidenceChain.length,
    genesisHash: GENESIS_EVIDENCE_HASH,
    merkleOrChainRootSha256,
    rootChainSha256: merkleOrChainRootSha256,
    manifestPayloadSha256,
    sourceHashes,
    toolsHash,
    resultsHash,
    ...(engineVersion ? { engineVersion } : {}),
    ...(rulePackVersions ? { rulePackVersions } : {}),
    ...(ruleCatalogSha256 ? { ruleCatalogSha256 } : {}),
    ...(artifactHashes ? { artifactHashes } : {}),
    ...(gateDecision ? { gateDecision } : {}),
    ...(gateVersion ? { gateVersion } : {}),
    ...(gateHash ? { gateHash } : {}),
    ...(normalizedProvenance ? { provenanceMetadata: normalizedProvenance } : {}),
    digitalSignatureHmacSha256,
    hmacSignature: digitalSignatureHmacSha256,
    ed25519Signature,
    ed25519PublicKeyPem,
    ed25519KeyId,
    signatureAlgorithm: ed25519Signature ? 'HMAC-SHA256+ED25519' : 'HMAC-SHA256',
    signingKeyId,
    keyId: signingKeyId,
    authenticityProofType: ed25519Signature
      ? 'HMAC_SHA256_AND_ED25519_ASYMMETRIC'
      : 'HMAC_SHA256_PROTECTED_SERVER_KEY',
    integrityNote:
      'Hash SHA-256 encadeado protege a cadeia de evidências; manifesto assinado com HMAC-SHA256 + Ed25519 aguarda verificação formal.',
    verificationState: 'SIGNED',
    verified: false,
  };
}

export interface EvidenceChainVerificationResult {
  valid: boolean;
  verificationState: ManifestVerificationState;
  chainIntegrityValid: boolean;
  manifestSignatureValid: boolean;
  signatureValid: boolean;
  ed25519SignatureValid: boolean | null;
  recordsChecked: number;
  tamperedRecordIds: string[];
  tamperedIndices: number[];
  brokenLinkIndices: number[];
  expectedRootHash: string;
  actualRootHash: string;
  verificationTimestamp: string;
  message: string;
  details: string[];
}

function verifyEvidenceChainLinks(
  evidenceChain: EvidenceRecord[],
  details: string[]
): {
  tamperedRecordIds: string[];
  tamperedIndicesSet: Set<number>;
  brokenLinkIndices: number[];
  actualRootHash: string;
  chainIntegrityValid: boolean;
} {
  const tamperedRecordIds: string[] = [];
  const tamperedIndicesSet = new Set<number>();
  const brokenLinkIndices: number[] = [];
  let expectedPrevHash = GENESIS_EVIDENCE_HASH;

  for (let i = 0; i < evidenceChain.length; i++) {
    const rec = evidenceChain[i]!;
    if (rec.immutableIndex !== i) {
      brokenLinkIndices.push(i);
      tamperedIndicesSet.add(i);
      tamperedIndicesSet.add(i + 1);
      details.push(
        `Índice fora de sequência na posição ${i}: esperado ${i}, encontrado ${rec.immutableIndex}.`
      );
    }
    if (rec.previousRecordSha256 !== expectedPrevHash) {
      brokenLinkIndices.push(i);
      tamperedIndicesSet.add(i);
      tamperedIndicesSet.add(i + 1);
      details.push(
        `Quebra de encadeamento no registro ${rec.id} (índice ${i}): previousRecordSha256 diverge do hash anterior.`
      );
    }

    const { sha256, ...rest } = rec;
    const recomputedHash = computeCanonicalEvidenceHash(rest, rec.previousRecordSha256);
    if (recomputedHash !== sha256) {
      tamperedRecordIds.push(rec.id);
      tamperedIndicesSet.add(i);
      tamperedIndicesSet.add(i + 1);
      details.push(
        `Adulteração detectada no registro ${rec.id} (índice ${i}): SHA-256 recalculado (${recomputedHash.slice(0, 12)}...) difere do armazenado (${sha256.slice(0, 12)}...).`
      );
    }
    expectedPrevHash = sha256;
  }

  const actualRootHash =
    evidenceChain.length > 0
      ? evidenceChain[evidenceChain.length - 1]!.sha256
      : GENESIS_EVIDENCE_HASH;

  return {
    tamperedRecordIds,
    tamperedIndicesSet,
    brokenLinkIndices,
    actualRootHash,
    chainIntegrityValid: tamperedRecordIds.length === 0 && brokenLinkIndices.length === 0,
  };
}

function verifyManifestEd25519Signature(
  signedManifest: SignedEvidenceManifest,
  manifestPayloadSha256: string,
  details: string[]
): boolean | null {
  if (!signedManifest.ed25519Signature) return null;
  const trustCheck = KeyManagementService.verifyTrustedEd25519PublicKey(
    signedManifest.ed25519KeyId ?? undefined,
    signedManifest.ed25519PublicKeyPem ?? undefined,
    signedManifest.generatedAt
  );
  if (!trustCheck.trusted || !trustCheck.publicKeyPem) {
    details.push(`Falha de confiança na chave Ed25519: ${trustCheck.reason}`);
    return false;
  }
  try {
    const valid = crypto.verify(
      null,
      Buffer.from(manifestPayloadSha256, 'utf8'),
      trustCheck.publicKeyPem,
      Buffer.from(signedManifest.ed25519Signature, 'base64')
    );
    if (!valid) {
      details.push('Assinatura criptográfica Ed25519 inválida para o payload do manifesto.');
    }
    return valid;
  } catch {
    details.push('Erro ao verificar assinatura Ed25519 com a chave pública registrada no Trust Store.');
    return false;
  }
}

function classifyManifestVerificationState(params: {
  hmacValid: boolean;
  ed25519SignatureValid: boolean | null;
  hasResolvedSecret: boolean;
  integrityChecksPassed: boolean;
  expectedRootHash: string;
  details: string[];
}): {
  manifestSignatureValid: boolean;
  ed25519SignatureValid: boolean | null;
  verificationState: ManifestVerificationState;
  expectedRootHash: string;
} {
  const {
    hmacValid,
    ed25519SignatureValid,
    hasResolvedSecret,
    integrityChecksPassed,
    expectedRootHash,
    details,
  } = params;
  const asymOk = ed25519SignatureValid !== false;

  if (hmacValid && asymOk && integrityChecksPassed) {
    details.push(
      ed25519SignatureValid
        ? 'Cadeia SHA-256, HMAC-SHA256 e assinatura assimétrica Ed25519 verificadas com sucesso (0 adulterações).'
        : 'Assinatura HMAC-SHA256 e cadeia de custódia SHA-256 verificadas com sucesso (0 adulterações).'
    );
    return { manifestSignatureValid: true, ed25519SignatureValid, verificationState: 'VERIFIED', expectedRootHash };
  }
  if (!integrityChecksPassed) {
    details.push('Adulteração detectada na cadeia de evidências ou no payload do manifesto.');
    return { manifestSignatureValid: false, ed25519SignatureValid, verificationState: 'TAMPERED', expectedRootHash };
  }
  if (!hasResolvedSecret && ed25519SignatureValid === null) {
    return { manifestSignatureValid: false, ed25519SignatureValid, verificationState: 'UNVERIFIABLE', expectedRootHash };
  }
  details.push('Assinatura criptográfica (HMAC-SHA256 / Ed25519) inválida.');
  return { manifestSignatureValid: false, ed25519SignatureValid, verificationState: 'INVALID', expectedRootHash };
}

function verifySignedManifestAgainstChain(params: {
  signedManifest: SignedEvidenceManifest;
  evidenceChain: EvidenceRecord[];
  actualRootHash: string;
  chainIntegrityValid: boolean;
  secret?: string;
  details: string[];
}): {
  manifestSignatureValid: boolean;
  ed25519SignatureValid: boolean | null;
  verificationState: ManifestVerificationState;
  expectedRootHash: string;
} {
  const { signedManifest, evidenceChain, actualRootHash, chainIntegrityValid, secret, details } =
    params;
  const expectedRootHash = signedManifest.merkleOrChainRootSha256;
  const countMatched = signedManifest.recordsCount === evidenceChain.length;
  const rootMatched = signedManifest.merkleOrChainRootSha256 === actualRootHash;
  if (!countMatched) {
    details.push(
      `Divergência na contagem de registros do manifesto: manifesto=${signedManifest.recordsCount}, cadeia=${evidenceChain.length}.`
    );
  }
  if (!rootMatched) {
    details.push(
      `Raiz da cadeia no manifesto (${signedManifest.merkleOrChainRootSha256.slice(0, 12)}...) difere da raiz atual da cadeia (${actualRootHash.slice(0, 12)}...).`
    );
  }

  const { manifestPayloadSha256 } = buildManifestPayloadSha256({
    runId: signedManifest.runId,
    algorithmVersion: signedManifest.algorithmVersion,
    evidenceChain,
    extendedGovernance: {
      engineVersion: signedManifest.engineVersion,
      rulePackVersions: signedManifest.rulePackVersions,
      ruleCatalogSha256: signedManifest.ruleCatalogSha256,
      artifactHashes: signedManifest.artifactHashes,
      gateDecision: signedManifest.gateDecision,
      gateVersion: signedManifest.gateVersion,
      gateHash: signedManifest.gateHash,
      provenanceMetadata: signedManifest.provenanceMetadata,
    },
  });

  const resolvedSecret =
    secret || KeyManagementService.getEvidenceSecretByKeyId(signedManifest.signingKeyId) || null;
  let hmacValid = false;
  if (!resolvedSecret) {
    details.push(`Chave HMAC ${signedManifest.signingKeyId} indisponível para verificação.`);
  } else {
    const expectedHmac = hmacSha256Hex(manifestPayloadSha256, resolvedSecret);
    const a = Buffer.from(expectedHmac, 'hex');
    const b = Buffer.from(signedManifest.digitalSignatureHmacSha256 || '', 'hex');
    hmacValid = a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  const ed25519SignatureValid = verifyManifestEd25519Signature(
    signedManifest,
    manifestPayloadSha256,
    details
  );
  const payloadMatched = manifestPayloadSha256 === signedManifest.manifestPayloadSha256;

  return classifyManifestVerificationState({
    hmacValid,
    ed25519SignatureValid,
    hasResolvedSecret: Boolean(resolvedSecret),
    integrityChecksPassed: chainIntegrityValid && payloadMatched && rootMatched && countMatched,
    expectedRootHash,
    details,
  });
}

export function verifyEvidenceChainAndManifest(
  evidenceChain: EvidenceRecord[],
  signedManifest?: SignedEvidenceManifest,
  secret?: string
): EvidenceChainVerificationResult {
  const details: string[] = [];
  const {
    tamperedRecordIds,
    tamperedIndicesSet,
    brokenLinkIndices,
    actualRootHash,
    chainIntegrityValid,
  } = verifyEvidenceChainLinks(evidenceChain, details);

  let manifestSignatureValid = false;
  let ed25519SignatureValid: boolean | null = null;
  let verificationState: ManifestVerificationState;
  let expectedRootHash = actualRootHash;

  if (!signedManifest) {
    details.push('Manifesto assinado ausente na execução.');
    verificationState = chainIntegrityValid ? 'UNVERIFIABLE' : 'TAMPERED';
  } else {
    const manifestOutcome = verifySignedManifestAgainstChain({
      signedManifest,
      evidenceChain,
      actualRootHash,
      chainIntegrityValid,
      secret,
      details,
    });
    manifestSignatureValid = manifestOutcome.manifestSignatureValid;
    ed25519SignatureValid = manifestOutcome.ed25519SignatureValid;
    verificationState = manifestOutcome.verificationState;
    expectedRootHash = manifestOutcome.expectedRootHash;
  }

  return {
    valid: chainIntegrityValid && manifestSignatureValid,
    verificationState,
    chainIntegrityValid,
    manifestSignatureValid,
    signatureValid: manifestSignatureValid,
    ed25519SignatureValid,
    recordsChecked: evidenceChain.length,
    tamperedRecordIds,
    tamperedIndices: Array.from(tamperedIndicesSet).sort((a, b) => a - b),
    brokenLinkIndices,
    expectedRootHash,
    actualRootHash,
    verificationTimestamp: new Date().toISOString(),
    message: details.join(' '),
    details,
  };
}
