import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { RULE_CATALOG_VERSION, RULE_ENGINE_VERSION, RuleRegistry } from '../analyzers/RuleRegistry';
import { SarifCodec } from '../analyzers/SarifCodec';
import { SbomGenerator } from '../analyzers/sca/SbomGenerator';
import { ForensicDissector } from '../engine/ForensicDissector';
import { ComplianceMapper } from '../evidence/ComplianceMapper';
import { KeyManagementService } from '../security/KeyManagementService';
import type {
  IssueTriageDecisionRecord,
  SecurityHotspotReviewRecord,
} from '../storage/SqliteDatabaseAdapter';
import type { BenchmarkRun, Software } from '../types/benchmark';
import type { ForensicDissectionReport } from '../types/forensic';
import { PdfReportGenerator, WINHOOD_PLATFORM_VERSION } from './PdfReportGenerator';

export interface RegulatoryBundleInput {
  run: BenchmarkRun;
  softwares?: Software[];
  forensicDissection?: ForensicDissectionReport | null;
  forensicDissectionsBySoftware?: Record<string, ForensicDissectionReport>;
  triageDecisions?: IssueTriageDecisionRecord[];
  hotspotReviews?: SecurityHotspotReviewRecord[];
  deterministicTimestamp?: string;
}

export interface RegulatoryBundleManifestFileEntry {
  fileName: string;
  sha256: string;
  sizeBytes: number;
}

export interface RegulatoryBundleManifestMetadata {
  schemaVersion: 'winhood-regulatory-dossier-manifest/v5.0.0';
  winhoodVersion: string;
  engineVersion: string;
  ruleCatalogVersion: string;
  ruleCatalogSha256: string;
  runId: string;
  projectName: string;
  generatedAt: string;
  scanners: Array<{
    toolId: string;
    toolName: string;
    toolVersion: string;
    status: string;
  }>;
  files: RegulatoryBundleManifestFileEntry[];
  bundleRootSha256: string;
  hmacKeyId: string;
  hmacSha256: string;
}

export interface RegulatoryBundleExportResult {
  zipBuffer: Buffer;
  fileName: string;
  manifest: RegulatoryBundleManifestMetadata;
  fileHashes: Record<string, string>;
}

export interface ExtractedRegulatoryBundleVerification {
  valid: boolean;
  hmacValid: boolean;
  filesExtracted: string[];
  verifiedFileHashes: Record<string, { expected: string; actual: string; match: boolean }>;
  manifestMetadata: RegulatoryBundleManifestMetadata | null;
  entries: Map<string, Buffer>;
  errors: string[];
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function computeCrc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]!) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function sha256Hex(input: Buffer | string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

interface ZipArchiveInputEntry {
  name: string;
  data: Buffer;
}

function buildStandardZipArchive(entries: ZipArchiveInputEntry[]): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let localOffset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const uncompressed = entry.data;
    const compressed = zlib.deflateRawSync(uncompressed, { level: 6 });
    const crc = computeCrc32(uncompressed);

    const localHeader = Buffer.alloc(30 + nameBuf.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 flag
    localHeader.writeUInt16LE(8, 8); // compression method: DEFLATE (8)
    localHeader.writeUInt16LE(0, 10); // mod time
    localHeader.writeUInt16LE(0x5989, 12); // mod date (2026-12-09)
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(uncompressed.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);
    nameBuf.copy(localHeader, 30);

    localChunks.push(localHeader, compressed);

    const centralHeader = Buffer.alloc(46 + nameBuf.length);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x5989, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(uncompressed.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(localOffset, 42);
    nameBuf.copy(centralHeader, 46);

    centralChunks.push(centralHeader);
    localOffset += localHeader.length + compressed.length;
  }

  const centralDirectoryBuffer = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirectoryBuffer.length, 12);
  eocd.writeUInt32LE(localOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirectoryBuffer, eocd]);
}

function parseStandardZipArchive(zipBuffer: Buffer): Map<string, Buffer> {
  const entries = new Map<string, Buffer>();
  let offset = 0;

  while (offset + 4 <= zipBuffer.length) {
    const signature = zipBuffer.readUInt32LE(offset);
    if (signature !== 0x04034b50) {
      break;
    }
    const compressionMethod = zipBuffer.readUInt16LE(offset + 8);
    const expectedCrc = zipBuffer.readUInt32LE(offset + 14);
    const compressedSize = zipBuffer.readUInt32LE(offset + 18);
    const nameLen = zipBuffer.readUInt16LE(offset + 26);
    const extraLen = zipBuffer.readUInt16LE(offset + 28);

    const nameStart = offset + 30;
    const dataStart = nameStart + nameLen + extraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > zipBuffer.length) {
      throw new Error('ZIP_TRUNCATED: Local file entry exceeds buffer bounds.');
    }

    const fileName = zipBuffer.subarray(nameStart, nameStart + nameLen).toString('utf8');
    const rawSlice = zipBuffer.subarray(dataStart, dataEnd);
    const uncompressed =
      compressionMethod === 8
        ? zlib.inflateRawSync(rawSlice)
        : compressionMethod === 0
          ? Buffer.from(rawSlice)
          : (() => {
              throw new Error(`ZIP_UNSUPPORTED_METHOD: Compression method ${compressionMethod}`);
            })();

    const actualCrc = computeCrc32(uncompressed);
    if (actualCrc !== expectedCrc) {
      throw new Error(`ZIP_CRC32_MISMATCH: File ${fileName} failed CRC-32 check.`);
    }

    entries.set(fileName, uncompressed);
    offset = dataEnd;
  }

  return entries;
}

function buildSbomArtifactPayload(
  run: BenchmarkRun,
  softwares: Software[],
  timestamp: string
): Record<string, unknown> {
  const existingSboms = run.sbomsBySoftware ? Object.values(run.sbomsBySoftware) : [];
  if (existingSboms.length === 1) {
    return existingSboms[0]!.cyclonedx15Json as Record<string, unknown>;
  }
  if (existingSboms.length > 1) {
    return {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      runId: run.id,
      generatedAt: timestamp,
      sbomsBySoftware: Object.fromEntries(
        existingSboms.map((sbom) => [sbom.softwareId, sbom.cyclonedx15Json])
      ),
    };
  }
  const primarySw = softwares[0];
  if (primarySw && primarySw.sourceFilesContent && Object.keys(primarySw.sourceFilesContent).length > 0) {
    const generated = SbomGenerator.generateFromSoftware(primarySw, {
      deterministicTimestamp: timestamp,
    });
    return generated.cyclonedx15Json as Record<string, unknown>;
  }

  return {
    status: 'SBOM_NOT_GENERATED',
    runId: run.id,
    generatedAt: timestamp,
    reason:
      'Nenhum manifesto de dependências ou SBOM CycloneDX foi gerado para esta execução (política estrita anti-fabricação).',
  };
}

function resolveForensicDissectionPayload(
  input: RegulatoryBundleInput
): Record<string, unknown> {
  const { run } = input;
  const primary = input.forensicDissection || run.forensicDissection || null;
  const bySw = input.forensicDissectionsBySoftware || run.forensicDissectionsBySoftware || {};
  const swKeys = Object.keys(bySw);

  if (primary || swKeys.length > 0) {
    const resolvedPrimary = primary || bySw[swKeys[0]!] || null;
    return {
      schemaVersion: '1.0.0',
      runId: run.id,
      primarySoftwareId: resolvedPrimary?.softwareId || null,
      primaryReport: resolvedPrimary,
      bySoftware: bySw,
    };
  }

  const primarySw = (input.softwares || [])[0];
  const fallbackReport = ForensicDissector.analyze({
    runId: run.id,
    softwareId: primarySw?.id || 'sw-primary',
    softwareName: primarySw?.name || run.projectName,
    filesMap: primarySw?.sourceFilesContent || {},
    findings: run.findings || [],
  });

  return {
    schemaVersion: '1.0.0',
    runId: run.id,
    primarySoftwareId: fallbackReport.softwareId,
    primaryReport: fallbackReport,
    bySoftware: { [fallbackReport.softwareId]: fallbackReport },
  };
}

function buildTriageAndHotspotsAuditPayload(
  input: RegulatoryBundleInput,
  timestamp: string
): Record<string, unknown> {
  const { run } = input;
  const findingsWithHistory = (run.findings || [])
    .filter((f) => (f.retestHistory && f.retestHistory.length > 0) || f.issueKind === 'SECURITY_HOTSPOT')
    .map((f) => ({
      findingId: f.id,
      fingerprint: f.fingerprint || null,
      ruleId: f.originalRuleId,
      issueKind: f.issueKind || 'ISSUE',
      lifecycleState: f.lifecycleState || f.validationStatus,
      hotspotReviewStatus: f.hotspotReviewStatus || null,
      filePath: f.filePath,
      lineNumber: f.lineNumber,
      retestHistory: f.retestHistory || [],
    }));

  return {
    schemaVersion: '1.0.0',
    runId: run.id,
    projectId: run.projectId,
    generatedAt: timestamp,
    issueTriageDecisions: input.triageDecisions || [],
    securityHotspotReviews: input.hotspotReviews || [],
    findingLifecycleAndHotspotSnapshot: findingsWithHistory,
  };
}

function formatManifestSha256Document(manifest: RegulatoryBundleManifestMetadata): string {
  const lines: string[] = [];
  for (const file of manifest.files) {
    lines.push(`${file.sha256}  ${file.fileName}`);
  }
  lines.push('');
  lines.push('# --- WINHOOD REGULATORY DOSSIER CRYPTOGRAPHIC MANIFEST (v5.0.0) ---');
  lines.push(`# MANIFEST_JSON: ${JSON.stringify(manifest)}`);
  return `${lines.join('\n')}\n`;
}

export class RegulatoryBundleExporter {
  public static exportBundle(input: RegulatoryBundleInput): RegulatoryBundleExportResult {
    const { run } = input;
    const timestamp =
      input.deterministicTimestamp || run.completedAt || run.startedAt || new Date().toISOString();
    const catalogAudit = RuleRegistry.auditCatalogCompleteness();

    // 1. 01-executive-audit-report.pdf
    const pdfBuffer = PdfReportGenerator.generateFromRun(run);

    // 2. 02-findings.sarif.json
    const sarifObj = SarifCodec.exportSarif210(run.findings || [], {
      toolVersion: RULE_ENGINE_VERSION,
      softwareArtifacts: (run.scoreCards || []).map((sc) => ({
        name: sc.softwareName,
        version: sc.softwareVersion,
      })),
    });
    const sarifBuffer = Buffer.from(`${JSON.stringify(sarifObj, null, 2)}\n`, 'utf8');

    // 3. 03-sbom-cyclonedx.json
    const sbomObj = buildSbomArtifactPayload(run, input.softwares || [], timestamp);
    const sbomBuffer = Buffer.from(`${JSON.stringify(sbomObj, null, 2)}\n`, 'utf8');

    // 4. 04-compliance-matrix-2025.json & 04-compliance-matrix-2025.md
    const complianceMatrix = ComplianceMapper.buildTraceabilityMatrix({
      runId: run.id,
      findings: run.findings || [],
      deterministicTimestamp: timestamp,
    });
    const complianceJsonBuffer = Buffer.from(
      `${JSON.stringify(complianceMatrix, null, 2)}\n`,
      'utf8'
    );
    const complianceMdBuffer = Buffer.from(
      `${ComplianceMapper.renderMarkdown(complianceMatrix)}\n`,
      'utf8'
    );

    // 5. 05-forensic-dissection.json
    const forensicObj = resolveForensicDissectionPayload(input);
    const forensicBuffer = Buffer.from(`${JSON.stringify(forensicObj, null, 2)}\n`, 'utf8');

    // 6. 06-triage-and-hotspots-audit-log.json
    const triageAuditObj = buildTriageAndHotspotsAuditPayload(input, timestamp);
    const triageAuditBuffer = Buffer.from(`${JSON.stringify(triageAuditObj, null, 2)}\n`, 'utf8');

    const payloadEntries: ZipArchiveInputEntry[] = [
      { name: '01-executive-audit-report.pdf', data: pdfBuffer },
      { name: '02-findings.sarif.json', data: sarifBuffer },
      { name: '03-sbom-cyclonedx.json', data: sbomBuffer },
      { name: '04-compliance-matrix-2025.json', data: complianceJsonBuffer },
      { name: '04-compliance-matrix-2025.md', data: complianceMdBuffer },
      { name: '05-forensic-dissection.json', data: forensicBuffer },
      { name: '06-triage-and-hotspots-audit-log.json', data: triageAuditBuffer },
    ];

    const fileHashes: Record<string, string> = {};
    const manifestFiles: RegulatoryBundleManifestFileEntry[] = payloadEntries.map((entry) => {
      const digest = sha256Hex(entry.data);
      fileHashes[entry.name] = digest;
      return {
        fileName: entry.name,
        sha256: digest,
        sizeBytes: entry.data.length,
      };
    });

    const bundleRootSha256 = sha256Hex(
      manifestFiles.map((f) => `${f.sha256}:${f.fileName}:${f.sizeBytes}`).join('\n')
    );

    const activeKey = KeyManagementService.getActiveEvidenceHmacKey();
    const scanners = (run.toolExecutions || []).map((te) => ({
      toolId: te.toolId,
      toolName: te.toolName,
      toolVersion: te.toolVersion || 'UNAVAILABLE',
      status: te.executionStatus || te.veracityStatus,
    }));

    const unsignedManifest = {
      schemaVersion: 'winhood-regulatory-dossier-manifest/v5.0.0' as const,
      winhoodVersion: WINHOOD_PLATFORM_VERSION,
      engineVersion: RULE_ENGINE_VERSION,
      ruleCatalogVersion: RULE_CATALOG_VERSION,
      ruleCatalogSha256: catalogAudit.catalogSha256,
      runId: run.id,
      projectName: run.projectName,
      generatedAt: timestamp,
      scanners,
      files: manifestFiles,
      bundleRootSha256,
      hmacKeyId: activeKey.keyId,
    };

    const hmacSha256 = crypto
      .createHmac('sha256', activeKey.secret)
      .update(JSON.stringify(unsignedManifest), 'utf8')
      .digest('hex');

    const manifest: RegulatoryBundleManifestMetadata = {
      ...unsignedManifest,
      hmacSha256,
    };

    const manifestBuffer = Buffer.from(formatManifestSha256Document(manifest), 'utf8');
    const allEntries: ZipArchiveInputEntry[] = [
      ...payloadEntries,
      { name: 'MANIFEST.sha256', data: manifestBuffer },
    ];

    const zipBuffer = buildStandardZipArchive(allEntries);
    const safeRunId = String(run.id || 'run').replace(/[^a-zA-Z0-9_-]/g, '');

    return {
      zipBuffer,
      fileName: `winhood-regulatory-bundle-${safeRunId}.zip`,
      manifest,
      fileHashes,
    };
  }

  public static extractAndVerifyBundle(zipBuffer: Buffer): ExtractedRegulatoryBundleVerification {
    const errors: string[] = [];
    const entries = parseStandardZipArchive(zipBuffer);
    const filesExtracted = Array.from(entries.keys());
    const manifestBuf = entries.get('MANIFEST.sha256');

    if (!manifestBuf) {
      return {
        valid: false,
        hmacValid: false,
        filesExtracted,
        verifiedFileHashes: {},
        manifestMetadata: null,
        entries,
        errors: ['MANIFEST_MISSING: MANIFEST.sha256 not found in ZIP bundle.'],
      };
    }

    const manifestText = manifestBuf.toString('utf8');
    const expectedFromLines = new Map<string, string>();
    let manifestMetadata: RegulatoryBundleManifestMetadata | null = null;

    for (const rawLine of manifestText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      if (line.startsWith('# MANIFEST_JSON:')) {
        const jsonPart = line.slice('# MANIFEST_JSON:'.length).trim();
        manifestMetadata = JSON.parse(jsonPart) as RegulatoryBundleManifestMetadata;
        continue;
      }
      if (line.startsWith('#')) continue;
      if (line.length > 65) {
        const hashPart = line.slice(0, 64);
        const sep = line[64];
        const filePart = line.slice(65).trim();
        if (/^[0-9a-f]{64}$/i.test(hashPart) && (sep === ' ' || sep === '\t') && filePart.length > 0) {
          expectedFromLines.set(filePart, hashPart.toLowerCase());
        }
      }
    }

    const verifiedFileHashes: Record<
      string,
      { expected: string; actual: string; match: boolean }
    > = {};

    for (const [fileName, expectedHash] of expectedFromLines.entries()) {
      const fileBuf = entries.get(fileName);
      if (!fileBuf) {
        errors.push(`MISSING_ENTRY: File ${fileName} listed in MANIFEST.sha256 is missing from ZIP.`);
        verifiedFileHashes[fileName] = { expected: expectedHash, actual: 'MISSING', match: false };
        continue;
      }
      const actualHash = sha256Hex(fileBuf);
      const match = actualHash === expectedHash;
      if (!match) {
        errors.push(`HASH_MISMATCH: File ${fileName} expected ${expectedHash}, got ${actualHash}.`);
      }
      verifiedFileHashes[fileName] = { expected: expectedHash, actual: actualHash, match };
    }

    let hmacValid = false;
    if (manifestMetadata) {
      const activeKey = KeyManagementService.getActiveEvidenceHmacKey();
      const { hmacSha256, ...unsigned } = manifestMetadata;
      const expectedHmac = crypto
        .createHmac('sha256', activeKey.secret)
        .update(JSON.stringify(unsigned), 'utf8')
        .digest('hex');
      const expectedBuf = Buffer.from(expectedHmac, 'utf8');
      const actualBuf = Buffer.from(hmacSha256 ?? '', 'utf8');
      hmacValid =
        expectedBuf.byteLength === actualBuf.byteLength &&
        crypto.timingSafeEqual(expectedBuf, actualBuf);
      if (!hmacValid) {
        errors.push('HMAC_MISMATCH: MANIFEST.sha256 HMAC-SHA256 signature verification failed.');
      }
    } else {
      errors.push('MANIFEST_METADATA_MISSING: Structured metadata header missing in MANIFEST.sha256.');
    }

    return {
      valid: errors.length === 0 && expectedFromLines.size >= 7 && hmacValid,
      hmacValid,
      filesExtracted,
      verifiedFileHashes,
      manifestMetadata,
      entries,
      errors,
    };
  }
}
