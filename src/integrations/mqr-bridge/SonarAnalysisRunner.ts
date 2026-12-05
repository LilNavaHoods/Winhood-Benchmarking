import type { SonarTaskRecord } from '../../types/benchmark';
import { computeSha256 } from '../../engine/scoringEngine';
import { MqrBridgeApiClient } from './SonarApiClient';

export interface WaitForTaskOptions {
  executionId: string;
  ceTaskId: string;
  instanceId: string;
  projectKey: string;
  softwareId: string;
  apiClient: MqrBridgeApiClient;
  initialIntervalMs?: number;
  maxAttempts?: number;
}

/**
 * SonarAnalysisRunner (Seção 5.1)
 * Acompanha o processamento assíncrono da tarefa no Compute Engine do MqrBridge (/api/ce/task).
 * - Nunca presume que a análise terminou apenas porque o scanner encerrou.
 * - Utiliza polling com intervalo controlado e exponential backoff para evitar requisições contínuas desnecessárias.
 */
export class SonarAnalysisRunner {
  private static async pollSingleComputeEngineStep(
    apiClient: MqrBridgeApiClient,
    ceTaskId: string
  ): Promise<{
    done: boolean;
    status: SonarTaskRecord['status'];
    startedAt: string | null;
    completedAt: string | null;
    executionTimeMs: number | null;
    analysisId: string | null;
    errorCode: string | null;
    errorMessage: string | null;
  }> {
    const res = await apiClient.getComputeEngineTask(ceTaskId);
    if (!res.ok || !res.data?.task) {
      return {
        done: true,
        status: 'FAILED',
        startedAt: null,
        completedAt: null,
        executionTimeMs: null,
        analysisId: null,
        errorCode: `HTTP_${res.status || 'ERR'}`,
        errorMessage: res.error || 'Falha ao consultar tarefa no Compute Engine (/api/ce/task).',
      };
    }

    const task = res.data.task;
    const startedAt = task.startedAt || null;
    const executionTimeMs = task.executionTimeMs !== undefined ? task.executionTimeMs : null;
    const analysisId = task.analysisId || null;

    if (task.status === 'SUCCESS') {
      return {
        done: true,
        status: task.status,
        startedAt,
        completedAt: task.executedAt || new Date().toISOString(),
        executionTimeMs,
        analysisId,
        errorCode: null,
        errorMessage: null,
      };
    }

    if (task.status === 'FAILED' || task.status === 'CANCELED') {
      return {
        done: true,
        status: task.status,
        startedAt,
        completedAt: task.executedAt || new Date().toISOString(),
        executionTimeMs,
        analysisId,
        errorCode: task.errorType || `CE_${task.status}`,
        errorMessage:
          task.errorMessage || `Processamento no Compute Engine terminou com estado ${task.status}.`,
      };
    }

    return {
      done: false,
      status: task.status,
      startedAt,
      completedAt: null,
      executionTimeMs,
      analysisId,
      errorCode: null,
      errorMessage: null,
    };
  }

  public static async waitForComputeEngineTask(
    options: WaitForTaskOptions
  ): Promise<SonarTaskRecord> {
    const submittedAt = new Date().toISOString();
    const maxAttempts = options.maxAttempts ?? 8;
    let delayMs = options.initialIntervalMs ?? 120;
    let pollAttempts = 0;

    let lastStatus: SonarTaskRecord['status'] = 'PENDING';
    let startedAt: string | null = null;
    let completedAt: string | null = null;
    let executionTimeMs = 0;
    let analysisId: string | null = null;
    let errorCode: string | null = null;
    let errorMessage: string | null = null;

    while (pollAttempts < maxAttempts) {
      pollAttempts += 1;
      const step = await SonarAnalysisRunner.pollSingleComputeEngineStep(
        options.apiClient,
        options.ceTaskId
      );
      lastStatus = step.status;
      if (step.startedAt) startedAt = step.startedAt;
      if (step.executionTimeMs !== null) executionTimeMs = step.executionTimeMs;
      if (step.analysisId) analysisId = step.analysisId;
      if (step.completedAt) completedAt = step.completedAt;
      if (step.errorCode) errorCode = step.errorCode;
      if (step.errorMessage) errorMessage = step.errorMessage;
      if (step.done) break;

      await new Promise((resolve) => setTimeout(resolve, delayMs));
      delayMs = Math.min(2000, Math.round(delayMs * 1.6));
    }

    if (lastStatus === 'PENDING' || lastStatus === 'IN_PROGRESS') {
      lastStatus = 'FAILED';
      errorCode = 'CE_POLLING_TIMEOUT';
      errorMessage = `Timeout aguardando conclusão da tarefa Compute Engine (${options.ceTaskId}) após ${pollAttempts} tentativas com backoff.`;
      completedAt = new Date().toISOString();
    }

    const evidenceSha256 = computeSha256(
      `${options.executionId}|${options.ceTaskId}|${lastStatus}|${analysisId || 'NONE'}|${completedAt || submittedAt}`
    );

    return {
      id: `stask-${options.ceTaskId}`,
      executionId: options.executionId,
      ceTaskId: options.ceTaskId,
      instanceId: options.instanceId,
      projectKey: options.projectKey,
      softwareId: options.softwareId,
      status: lastStatus,
      submittedAt,
      startedAt,
      completedAt,
      executionTimeMs,
      pollAttempts,
      backoffStrategy: `Exponential Backoff (1.6x, ${pollAttempts} consultas realizadas)`,
      errorCode,
      errorMessage,
      analysisId,
      evidenceSha256,
    };
  }
}
