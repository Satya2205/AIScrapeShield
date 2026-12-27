import { describe, expect, it } from "vitest";
import { RateLimiter } from "../src/index.js";
import type { RateLimitStore, RequestContext } from "../src/index.js";

function makeContext(ip = "203.0.113.1", timestamp = 1_000): RequestContext {
  return {
    ip,
    method: "GET",
    path: "/",
    userAgent: "Mozilla/5.0",
    headers: {},
    timestamp
  };
}

describe("RateLimiter", () => {
  it("allows up to maxRequests and then blocks with retry headers", () => {
    const limiter = new RateLimiter({ windowMs: 10_000, maxRequests: 2 });

    const r1 = limiter.consume(makeContext("1.1.1.1", 1_000));
    const r2 = limiter.consume(makeContext("1.1.1.1", 2_000));
    const r3 = limiter.consume(makeContext("1.1.1.1", 3_000));

    expect(r1).toMatchObject({ allowed: true, current: 1, remaining: 1 });
    expect(r2).toMatchObject({ allowed: true, current: 2, remaining: 0 });
    expect(r3).toMatchObject({ allowed: false, current: 3, remaining: 0, retryAfterSeconds: 8 });

    if ("allowed" in r3) {
      const headers = RateLimiter.toHeaders(r3, true, 3_000);
      expect(headers).toEqual({
        "RateLimit-Limit": "2",
        "RateLimit-Remaining": "0",
        "RateLimit-Reset": "8",
        "Retry-After": "8"
      });
    }
  });

  it("supports asynchronous distributed stores (Redis interface)", async () => {
    const counts = new Map<string, number>();
    const asyncStore: RateLimitStore = {
      async increment(key, windowMs, now = Date.now()) {
        const next = (counts.get(key) ?? 0) + 1;
        counts.set(key, next);
        return { count: next, resetAt: now + windowMs };
      },
      async reset(key) {
        counts.delete(key);
      },
      async clear() {
        counts.clear();
      }
    };

    const limiter = new RateLimiter({
      windowMs: 5_000,
      maxRequests: 1,
      store: asyncStore,
      keyGenerator: (ctx) => `custom:${ctx.ip}`
    });

    const first = await limiter.consume(makeContext("2.2.2.2", 1_000));
    const second = await limiter.consume(makeContext("2.2.2.2", 1_100));
    expect(first.allowed).toBe(true);
    expect(second.allowed).toBe(false);
  });

  it("validates invalid rate limit options", () => {
    expect(() => new RateLimiter({ windowMs: 0 })).toThrow(RangeError);
    expect(() => new RateLimiter({ maxRequests: -1 })).toThrow(RangeError);
  });
});
