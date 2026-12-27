import { MemoryStore } from "../storage/memory-store.js";
import type {
  RateLimitConfig,
  RateLimitResult,
  RateLimitStore,
  RequestContext,
  StoreIncrementResult
} from "../types/index.js";

export const DEFAULT_RATE_LIMIT_WINDOW_MS = 60_000;
export const DEFAULT_RATE_LIMIT_MAX_REQUESTS = 100;

function isPromiseLike<T>(value: T | Promise<T>): value is Promise<T> {
  return (
    typeof value === "object" &&
    value !== null &&
    "then" in value &&
    typeof (value as PromiseLike<T>).then === "function"
  );
}

/**
 * Configurable rate limiter backed by any RateLimitStore implementation
 * (MemoryStore by default, or RedisStore for distributed apps).
 */
export class RateLimiter {
  readonly enabled: boolean;
  readonly windowMs: number;
  readonly maxRequests: number;
  readonly standardHeaders: boolean;
  private readonly store: RateLimitStore;
  private readonly keyGenerator: (context: RequestContext) => string;

  constructor(config: Partial<RateLimitConfig> = {}) {
    this.enabled = config.enabled ?? true;
    this.windowMs = config.windowMs ?? DEFAULT_RATE_LIMIT_WINDOW_MS;
    this.maxRequests = config.maxRequests ?? DEFAULT_RATE_LIMIT_MAX_REQUESTS;
    this.standardHeaders = config.standardHeaders ?? true;
    this.store = config.store ?? new MemoryStore();
    this.keyGenerator = config.keyGenerator ?? ((context) => context.ip || "unknown");

    if (!Number.isFinite(this.windowMs) || this.windowMs <= 0) {
      throw new RangeError("rateLimit.windowMs must be a positive finite number.");
    }
    if (!Number.isInteger(this.maxRequests) || this.maxRequests < 0) {
      throw new RangeError("rateLimit.maxRequests must be a non-negative integer.");
    }
  }

  consume(
    context: RequestContext,
    now: number = context.timestamp
  ): RateLimitResult | Promise<RateLimitResult> {
    if (!this.enabled) {
      return {
        allowed: true,
        limit: this.maxRequests,
        current: 0,
        remaining: this.maxRequests,
        resetAt: now + this.windowMs,
        retryAfterSeconds: 0
      };
    }

    const key = this.keyGenerator(context);
    const result = this.store.increment(key, this.windowMs, now);

    if (isPromiseLike<StoreIncrementResult>(result)) {
      return result.then((entry) => this.buildResult(entry, now));
    }
    return this.buildResult(result, now);
  }

  reset(key: string): void | Promise<void> {
    return this.store.reset(key);
  }

  clear(): void | Promise<void> {
    return this.store.clear();
  }

  static toHeaders(
    result: RateLimitResult,
    includeRetryAfter: boolean = !result.allowed,
    now: number = Date.now()
  ): Record<string, string> {
    const resetSeconds = Math.max(0, Math.ceil((result.resetAt - now) / 1000));
    const headers: Record<string, string> = {
      "RateLimit-Limit": String(result.limit),
      "RateLimit-Remaining": String(result.remaining),
      "RateLimit-Reset": String(resetSeconds)
    };
    if (includeRetryAfter && !result.allowed) {
      headers["Retry-After"] = String(result.retryAfterSeconds);
    }
    return headers;
  }

  private buildResult(entry: StoreIncrementResult, now: number): RateLimitResult {
    const allowed = entry.count <= this.maxRequests;
    const remaining = Math.max(0, this.maxRequests - entry.count);
    const retryAfterSeconds = allowed
      ? 0
      : Math.max(1, Math.ceil((entry.resetAt - now) / 1000));

    return {
      allowed,
      limit: this.maxRequests,
      current: entry.count,
      remaining,
      resetAt: entry.resetAt,
      retryAfterSeconds
    };
  }
}
