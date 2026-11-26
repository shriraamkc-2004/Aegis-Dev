/**
 * Aegis Enterprise Infrastructure & Network Monitoring — Base Collector
 * Encapsulates lifecycle transitions, error tracking, and isolated execution.
 */

import type {
  ICollector,
  CollectorType,
  CollectorStatus,
  CollectorStats,
  MonitoringConfiguration,
  MonitoringCredential,
  InfrastructureTelemetry,
} from "../types.js";

export abstract class BaseCollector implements ICollector {
  readonly id: string;
  readonly type: CollectorType;
  protected _status: CollectorStatus = "CREATED";
  protected _startedAt: Date | null = null;
  protected _lastSuccessfulRun: Date | null = null;
  protected _lastFailure: Date | null = null;
  protected _runCount: number = 0;
  protected _errorCount: number = 0;
  protected _lastError: string | null = null;

  constructor(id: string, type: CollectorType) {
    this.id = id;
    this.type = type;
  }

  get status(): CollectorStatus {
    return this._status;
  }

  async start(): Promise<void> {
    this._status = "STARTING";
    try {
      await this.onStart();
      this._status = "RUNNING";
      this._startedAt = new Date();
    } catch (err: any) {
      this._status = "ERROR";
      this._lastError = err.message || "Failed to start collector";
      throw err;
    }
  }

  async stop(): Promise<void> {
    this._status = "STOPPING";
    try {
      await this.onStop();
      this._status = "STOPPED";
    } catch (err: any) {
      this._status = "ERROR";
      this._lastError = err.message || "Failed to gracefully stop collector";
      throw err;
    }
  }

  /**
   * Safe collect execution wrapper: catches all exceptions, increments
   * error metrics, and preserves backend uptime.
   */
  async collect(
    config: MonitoringConfiguration,
    asset: any,
    credential?: MonitoringCredential | null,
  ): Promise<InfrastructureTelemetry[]> {
    if (this._status !== "RUNNING" && this._status !== "DEGRADED") {
      return [];
    }

    this._runCount++;
    try {
      const results = await this.doCollect(config, asset, credential);
      this._lastSuccessfulRun = new Date();
      if ((this._status as any) === "DEGRADED" && this._errorCount > 0) {
        // Recover to running
        this._status = "RUNNING";
      }
      return results;
    } catch (err: any) {
      this._errorCount++;
      this._lastFailure = new Date();
      this._lastError = err.message || "Collection execution failed";
      this._status = "DEGRADED";
      // Safe isolation: return empty array rather than blowing up caller
      return [];
    }
  }

  async healthCheck(): Promise<boolean> {
    return this._status === "RUNNING";
  }

  getStats(): CollectorStats {
    return {
      collector_id: this.id,
      collector_type: this.type,
      status: this._status,
      started_at: this._startedAt,
      last_successful_run: this._lastSuccessfulRun,
      last_failure: this._lastFailure,
      run_count: this._runCount,
      error_count: this._errorCount,
      last_error: this._lastError,
    };
  }

  protected abstract onStart(): Promise<void>;
  protected abstract onStop(): Promise<void>;
  protected abstract doCollect(
    config: MonitoringConfiguration,
    asset: any,
    credential?: MonitoringCredential | null,
  ): Promise<InfrastructureTelemetry[]>;
}
