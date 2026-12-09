import type express from 'express';
import type { HotspotReviewStatus } from '../../analyzers/types';
import { RuleRegistry } from '../../analyzers/RuleRegistry';
import {
  computeSecurityReviewRating,
  isHotspotReviewedStatus,
} from '../../engine/scoringEngine';
import { recalculateBenchmarkRunScoreCards } from '../../engine/benchmarkOrchestrator';
import {
  VALID_HOTSPOT_REVIEW_STATUSES,
  computeCanonicalFindingFingerprint,
  isValidHotspotReviewStatus,
  type SecurityHotspotReviewRecord,
} from '../../storage/SqliteDatabaseAdapter';
import type { BenchmarkRun, NormalizedFinding } from '../../types/benchmark';
import { appendAuditLog, type WinHoodServerContext } from '../serverContext';

const SAFE_FINGERPRINT_REGEX = /^[a-zA-Z0-9._:-]{1,128}$/;

export interface ProjectHotspotListItem {
  fingerprint: string;
  ruleId: string;
  title: string;
  description: string;
  severity: string;
  filePath: string;
  lineNumber: number;
  softwareId: string | null;
  softwareName: string | null;
  runId: string | null;
  status: HotspotReviewStatus;
  comment: string;
  reviewer: string | null;
  reviewedAt: string | null;
  reviewId: string | null;
  carriedOver: boolean;
}

export interface ProjectHotspotsSummary {
  totalHotspots: number;
  reviewedHotspots: number;
  toReviewCount: number;
  acknowledgedCount: number;
  fixedCount: number;
  safeCount: number;
  securityReviewPercent: number;
  securityReviewRating: 'A' | 'B' | 'C' | 'D' | 'E';
}

interface ParsedHotspotReviewInput {
  status: HotspotReviewStatus;
  comment: string;
  reviewer: string;
  explicitRuleId: string;
}

function isSecurityHotspotFinding(finding: NormalizedFinding): boolean {
  if (finding.issueKind === 'SECURITY_HOTSPOT') return true;
  const catalogRule = finding.originalRuleId
    ? RuleRegistry.findRule(finding.originalRuleId)
    : undefined;
  return catalogRule?.issueKind === 'SECURITY_HOTSPOT';
}

function summarizeHotspots(items: ProjectHotspotListItem[]): ProjectHotspotsSummary {
  const counts: Record<HotspotReviewStatus, number> = {
    TO_REVIEW: 0,
    ACKNOWLEDGED: 0,
    FIXED: 0,
    SAFE: 0,
  };
  for (const item of items) {
    counts[item.status] += 1;
  }

  const reviewedHotspots = counts.ACKNOWLEDGED + counts.FIXED + counts.SAFE;
  const totalHotspots = items.length;
  const { securityReviewPercent, securityReviewRating } = computeSecurityReviewRating({
    totalHotspots,
    reviewedHotspots,
  });

  return {
    totalHotspots,
    reviewedHotspots,
    toReviewCount: counts.TO_REVIEW,
    acknowledgedCount: counts.ACKNOWLEDGED,
    fixedCount: counts.FIXED,
    safeCount: counts.SAFE,
    securityReviewPercent,
    securityReviewRating,
  };
}

function buildHotspotItemFromFinding(
  finding: NormalizedFinding,
  runId: string,
  fingerprint: string,
  review: SecurityHotspotReviewRecord | undefined
): ProjectHotspotListItem {
  const fallbackStatus: HotspotReviewStatus = isValidHotspotReviewStatus(
    finding.hotspotReviewStatus
  )
    ? finding.hotspotReviewStatus
    : 'TO_REVIEW';
  return {
    fingerprint,
    ruleId: finding.originalRuleId,
    title: finding.title,
    description: finding.description,
    severity: finding.severity,
    filePath: finding.filePath,
    lineNumber: finding.lineNumber,
    softwareId: finding.softwareId || null,
    softwareName: finding.softwareName || null,
    runId,
    status: review?.status ?? fallbackStatus,
    comment: review?.comment || '',
    reviewer: review?.reviewer || null,
    reviewedAt: review?.reviewedAt || null,
    reviewId: review?.id || null,
    carriedOver: Boolean(review),
  };
}

function buildHotspotItemFromReview(review: SecurityHotspotReviewRecord): ProjectHotspotListItem {
  const catalogRule = RuleRegistry.findRule(review.ruleId);
  return {
    fingerprint: review.fingerprint,
    ruleId: review.ruleId,
    title: catalogRule?.title || `Security Hotspot (${review.ruleId})`,
    description:
      catalogRule?.description ||
      'Security Hotspot revisado e persistido para carry-over automático entre execuções.',
    severity: catalogRule?.severity || 'MEDIUM',
    filePath: 'persisted-review',
    lineNumber: 0,
    softwareId: null,
    softwareName: null,
    runId: null,
    status: review.status,
    comment: review.comment,
    reviewer: review.reviewer,
    reviewedAt: review.reviewedAt,
    reviewId: review.id,
    carriedOver: true,
  };
}

function collectProjectHotspots(
  projectId: string,
  runs: BenchmarkRun[],
  persistedReviews: SecurityHotspotReviewRecord[]
): ProjectHotspotListItem[] {
  const reviewsByFingerprint = new Map(
    persistedReviews.map((review) => [review.fingerprint, review])
  );
  const byFingerprint = new Map<string, ProjectHotspotListItem>();

  for (const run of runs) {
    if (run.projectId !== projectId) continue;
    for (const finding of run.findings || []) {
      if (!isSecurityHotspotFinding(finding)) continue;
      const fp = computeCanonicalFindingFingerprint(finding);
      if (byFingerprint.has(fp)) continue;
      byFingerprint.set(
        fp,
        buildHotspotItemFromFinding(finding, run.id, fp, reviewsByFingerprint.get(fp))
      );
    }
  }

  for (const review of persistedReviews) {
    if (!byFingerprint.has(review.fingerprint)) {
      byFingerprint.set(review.fingerprint, buildHotspotItemFromReview(review));
    }
  }

  return Array.from(byFingerprint.values()).sort((a, b) => {
    const aReviewed = isHotspotReviewedStatus(a.status) ? 1 : 0;
    const bReviewed = isHotspotReviewedStatus(b.status) ? 1 : 0;
    return aReviewed !== bReviewed
      ? aReviewed - bReviewed
      : a.fingerprint.localeCompare(b.fingerprint);
  });
}

function parseHotspotReviewBody(
  rawBody: unknown,
  defaultReviewer: string
):
  | { ok: true; value: ParsedHotspotReviewInput }
  | { ok: false; error: string; message: string } {
  const body = (rawBody || {}) as Record<string, unknown>;
  const normalizedStatus =
    typeof body.status === 'string' ? body.status.trim().toUpperCase() : '';
  if (!isValidHotspotReviewStatus(normalizedStatus)) {
    return {
      ok: false,
      error: 'INVALID_HOTSPOT_STATUS',
      message: `Status de revisão inválido. Valores permitidos: ${VALID_HOTSPOT_REVIEW_STATUSES.join(', ')}.`,
    };
  }

  const comment = typeof body.comment === 'string' ? body.comment.trim() : '';
  if (comment.length > 4000) {
    return {
      ok: false,
      error: 'HOTSPOT_COMMENT_TOO_LONG',
      message: 'O comentário de revisão excede o limite máximo de 4000 caracteres.',
    };
  }
  if (normalizedStatus === 'SAFE' && comment.length === 0) {
    return {
      ok: false,
      error: 'HOTSPOT_SAFE_COMMENT_REQUIRED',
      message:
        'Comentário justificativo é obrigatório ao classificar um Security Hotspot como SAFE.',
    };
  }

  const reviewer =
    typeof body.reviewer === 'string' && body.reviewer.trim().length > 0
      ? body.reviewer.trim().slice(0, 120)
      : defaultReviewer;
  const explicitRuleId =
    typeof body.ruleId === 'string' && body.ruleId.trim().length > 0
      ? body.ruleId.trim().slice(0, 120)
      : '';

  return {
    ok: true,
    value: { status: normalizedStatus, comment, reviewer, explicitRuleId },
  };
}

function propagateHotspotReviewToRuns(
  runs: BenchmarkRun[],
  projectId: string,
  fingerprint: string,
  status: HotspotReviewStatus
): { affectedRuns: Set<BenchmarkRun>; matchedRuleId: string } {
  const affectedRuns = new Set<BenchmarkRun>();
  let matchedRuleId = '';
  for (const run of runs) {
    if (run.projectId !== projectId) continue;
    for (const finding of run.findings || []) {
      const fp = computeCanonicalFindingFingerprint(finding);
      if (fp !== fingerprint) continue;
      finding.fingerprint = fp;
      finding.hotspotReviewStatus = status;
      if (!matchedRuleId && finding.originalRuleId) {
        matchedRuleId = finding.originalRuleId;
      }
      affectedRuns.add(run);
    }
  }
  return { affectedRuns, matchedRuleId };
}

export function registerSecurityHotspotsRoutes(
  app: express.Express,
  ctx: WinHoodServerContext
): void {
  const { db, dbManager, storeFile, getRequestActor, requireWritePermission, saveDatabase } = ctx;

  app.get('/api/projects/:projectId/hotspots', (req, res) => {
    const projectId = String(req.params.projectId || '').trim();
    if (!db.projects.some((p) => p.id === projectId)) {
      return res.status(404).json({
        error: 'PROJECT_NOT_FOUND',
        message: 'Projeto não encontrado.',
      });
    }

    const statusFilterRaw =
      typeof req.query.status === 'string' && req.query.status.trim().length > 0
        ? req.query.status.trim().toUpperCase()
        : undefined;
    if (statusFilterRaw && !isValidHotspotReviewStatus(statusFilterRaw)) {
      return res.status(400).json({
        error: 'INVALID_HOTSPOT_STATUS_FILTER',
        message: `Filtro de status inválido "${statusFilterRaw}". Valores permitidos: ${VALID_HOTSPOT_REVIEW_STATUSES.join(', ')}.`,
      });
    }

    const persistedReviews = dbManager.listSecurityHotspotReviewsForProject(storeFile, projectId);
    const allHotspots = collectProjectHotspots(projectId, db.runs, persistedReviews);
    const summary = summarizeHotspots(allHotspots);
    const filteredHotspots = statusFilterRaw
      ? allHotspots.filter((item) => item.status === statusFilterRaw)
      : allHotspots;

    return res.json({
      projectId,
      hotspots: filteredHotspots,
      reviews: persistedReviews,
      summary,
    });
  });

  app.post('/api/projects/:projectId/hotspots/:fingerprint/review', (req, res) => {
    if (!requireWritePermission(res, req, 'findings:triage')) return;

    const projectId = String(req.params.projectId || '').trim();
    if (!db.projects.some((p) => p.id === projectId)) {
      return res.status(404).json({
        error: 'PROJECT_NOT_FOUND',
        message: 'Projeto não encontrado.',
      });
    }

    const fingerprint = String(req.params.fingerprint || '').trim();
    if (!SAFE_FINGERPRINT_REGEX.test(fingerprint)) {
      return res.status(400).json({
        error: 'INVALID_HOTSPOT_FINGERPRINT',
        message: 'Fingerprint do Security Hotspot inválido.',
      });
    }

    const actor = getRequestActor(req, res);
    const parsed = parseHotspotReviewBody(req.body, actor.name);
    if (!parsed.ok) {
      return res.status(400).json({ error: parsed.error, message: parsed.message });
    }

    const { status, comment, reviewer, explicitRuleId } = parsed.value;
    const { affectedRuns, matchedRuleId } = propagateHotspotReviewToRuns(
      db.runs,
      projectId,
      fingerprint,
      status
    );
    const existingReview = dbManager.getSecurityHotspotReview(storeFile, projectId, fingerprint);
    const finalRuleId = explicitRuleId || matchedRuleId || existingReview?.ruleId || 'security-hotspot';

    const review = dbManager.upsertSecurityHotspotReview(storeFile, {
      projectId,
      fingerprint,
      ruleId: finalRuleId,
      status,
      comment,
      reviewer,
      reviewedAt: new Date().toISOString(),
    });

    for (const run of affectedRuns) {
      recalculateBenchmarkRunScoreCards(run, db.softwares);
    }

    const allReviews = dbManager.listSecurityHotspotReviewsForProject(storeFile, projectId);
    const allHotspots = collectProjectHotspots(projectId, db.runs, allReviews);
    const summary = summarizeHotspots(allHotspots);

    appendAuditLog(
      db,
      'SECURITY_HOTSPOT_REVIEWED',
      'SECURITY_HOTSPOT',
      `${projectId}:${fingerprint}`,
      `Security Hotspot [${finalRuleId}] (${fingerprint}) revisado como ${status} por ${reviewer}.`,
      actor
    );
    saveDatabase(db, true);

    return res.json({
      ok: true,
      review,
      summary,
    });
  });
}
