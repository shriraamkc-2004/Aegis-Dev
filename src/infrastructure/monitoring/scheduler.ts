/**
 * Aegis Enterprise Infrastructure Monitoring — Bounded Polling Scheduler
 * Provides enterprise-grade scheduled polling with:
 * - Bounded Concurrency: never overloads Express event loop or network interfaces (configurable max concurrent jobs)
 * - Overlap Prevention: never launches overlapping polls for the same asset/protocol
 * - Failure Isolation: a timeout or failure on device 37 does not stall devices 1..36 or 38..100
 * - Graceful Shutdown: drains running jobs before terminating
 */

export interface PollingTask {
  id: string;
  assetId: number;
  orgId: number;
  collectorType: string;
  execute: () => Promise<void>;
}

export class BoundedScheduler {
  private maxConcurrency: number;
  private runningWorkers = 0;
  private taskQueue: PollingTask[] = [];
  private activePolls: Set<string> = new Set(); // Key: `${assetId}:${collectorType}`
  private timers: Map<string, NodeJS.Timeout> = new Map();
  private isRunning = false;

  constructor(maxConcurrency = 20) {
    this.maxConcurrency = maxConcurrency;
  }

  /**
   * Schedules a recurring job with a given interval in seconds.
   * If a previous run is still in-flight when the interval triggers, it is skipped.
   */
  scheduleInterval(
    key: string,
    intervalSec: number,
    taskFactory: () => PollingTask | null,
  ): void {
    if (this.timers.has(key)) {
      clearInterval(this.timers.get(key)!);
    }

    const timer = setInterval(() => {
      if (!this.isRunning) return;
      const task = taskFactory();
      if (task) {
        this.enqueue(task);
      }
    }, intervalSec * 1000);

    this.timers.set(key, timer);
  }

  /**
   * Enqueues a task for execution if not already actively polling
   */
  enqueue(task: PollingTask): boolean {
    const lockKey = `${task.assetId}:${task.collectorType}`;

    // Overlap prevention
    if (this.activePolls.has(lockKey)) {
      return false; // Skip execution; previous poll still running
    }

    this.activePolls.add(lockKey);
    this.taskQueue.push(task);
    this.processQueue();
    return true;
  }

  /**
   * Bounded concurrency queue processor
   */
  private processQueue(): void {
    while (
      this.runningWorkers < this.maxConcurrency &&
      this.taskQueue.length > 0
    ) {
      const task = this.taskQueue.shift()!;
      this.runningWorkers++;

      const lockKey = `${task.assetId}:${task.collectorType}`;

      // Execute task in isolated boundary
      (async () => {
        try {
          await task.execute();
        } catch (err: any) {
          console.error(
            `[BoundedScheduler] Uncaught error in task ${task.id} (${lockKey}):`,
            err.message,
          );
        } finally {
          this.activePolls.delete(lockKey);
          this.runningWorkers--;
          // Continue processing remaining tasks
          this.processQueue();
        }
      })();
    }
  }

  start(): void {
    this.isRunning = true;
  }

  async stop(): Promise<void> {
    this.isRunning = false;

    // Clear all interval timers
    for (const [key, timer] of this.timers.entries()) {
      clearInterval(timer);
    }
    this.timers.clear();

    // Clear pending tasks
    this.taskQueue = [];

    // Wait for in-flight tasks to complete (up to 5 seconds)
    const start = Date.now();
    while (this.runningWorkers > 0 && Date.now() - start < 5000) {
      await new Promise((res) => setTimeout(res, 100));
    }
    this.activePolls.clear();
  }

  getStats() {
    return {
      isRunning: this.isRunning,
      activeWorkers: this.runningWorkers,
      maxConcurrency: this.maxConcurrency,
      queueDepth: this.taskQueue.length,
      activePollsCount: this.activePolls.size,
      scheduledTimersCount: this.timers.size,
    };
  }
}
