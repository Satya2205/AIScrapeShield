import type { RateLimitStore, StoreIncrementResult } from "../types/index.js";

interface WindowEntry {
  count: number;
  resetAt: number;
}

export interface MemoryStoreOptions {
  /**
   * Maximum number of distinct keys retained in memory.
   * Protects against memory-exhaustion attacks using rotating IPs.
   */
  readonly maxEntries?: number;
}

const DEFAULT_MAX_ENTRIES = 50_000;

/**
 * Bounded, in-memory fixed-window rate-limit store.
 *
 * Uses a Map (never a plain object) to avoid prototype-pollution issues.
 * Suitable for single-process apps and tests; use a shared store such as
 * Redis in horizontally scaled or clustered production deployments.
 */
export class MemoryStore implements RateLimitStore {
  private readonly entries = new Map<string, WindowEntry>();
  private readonly maxEntries: number;
  private cleanupTimer: ReturnType<typeof setInterval> | undefined;

  constructor(options: MemoryStoreOptions = {}) {
    const maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError("MemoryStore maxEntries must be a positive integer.");
    }
    this.maxEntries = maxEntries;
  }

  increment(key: string, windowMs: number, now: number = Date.now()): StoreIncrementResult {
    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new RangeError("windowMs must be a positive finite number.");
    }

    const existing = this.entries.get(key);
    if (existing && existing.resetAt > now) {
      existing.count += 1;
      // Refresh insertion order so active keys are not evicted first.
      this.entries.delete(key);
      this.entries.set(key, existing);
      return { count: existing.count, resetAt: existing.resetAt };
    }

    if (existing) {
      this.entries.delete(key);
    }

    if (this.entries.size >= this.maxEntries) {
      this.pruneExpired(now);
    }
    while (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.entries.delete(oldestKey);
    }

    const entry: WindowEntry = {
      count: 1,
      resetAt: now + windowMs
    };
    this.entries.set(key, entry);
    return { count: entry.count, resetAt: entry.resetAt };
  }

  reset(key: string): void {
    this.entries.delete(key);
  }

  clear(): void {
    this.entries.clear();
  }

  get size(): number {
    return this.entries.size;
  }

  pruneExpired(now: number = Date.now()): number {
    let removed = 0;
    for (const [key, entry] of this.entries) {
      if (entry.resetAt <= now) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Optional background cleanup timer. Marked unref() so it never keeps
   * the Node.js event loop alive during shutdown or tests.
   */
  startCleanup(intervalMs: number = 60_000): void {
    if (!Number.isFinite(intervalMs) || intervalMs <= 0) {
      throw new RangeError("intervalMs must be a positive finite number.");
    }
    this.stopCleanup();
    this.cleanupTimer = setInterval(() => {
      this.pruneExpired();
    }, intervalMs);
    this.cleanupTimer.unref?.();
  }

  stopCleanup(): void {
    if (this.cleanupTimer !== undefined) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = undefined;
    }
  }
}
