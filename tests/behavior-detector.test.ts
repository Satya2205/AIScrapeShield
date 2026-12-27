import { describe, expect, it } from "vitest";
import { BehaviorDetector } from "../src/index.js";
import type { RequestContext } from "../src/index.js";

function makeContext(overrides: Partial<RequestContext> = {}): RequestContext {
  return {
    ip: "203.0.113.10",
    method: "GET",
    path: "/",
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36",
    headers: {
      "user-agent":
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36",
      accept: "text/html,application/xhtml+xml",
      "accept-language": "en-US,en;q=0.9"
    },
    timestamp: 1_000_000,
    ...overrides
  };
}

describe("BehaviorDetector", () => {
  it("scores a normal browser request as clean", () => {
    const detector = new BehaviorDetector();
    const result = detector.analyze(makeContext());
    expect(result.suspicious).toBe(false);
    expect(result.score).toBe(0);
    expect(result.signals).toEqual([]);
  });

  it("flags requests missing User-Agent, Accept, and Accept-Language", () => {
    const detector = new BehaviorDetector();
    const result = detector.analyze(
      makeContext({
        userAgent: "",
        headers: {}
      })
    );
    expect(result.suspicious).toBe(true);
    expect(result.score).toBeGreaterThanOrEqual(50);
    expect(result.signals.map((s) => s.code)).toContain("missing-user-agent");
    expect(result.signals.map((s) => s.code)).toContain("missing-accept-header");
    expect(result.signals.map((s) => s.code)).toContain("missing-accept-language");
  });

  it("handles mixed-case header names safely", () => {
    const detector = new BehaviorDetector();
    const result = detector.analyze(
      makeContext({
        headers: {
          Accept: "text/html",
          "Accept-Language": "en-US"
        }
      })
    );
    expect(result.score).toBe(0);
  });

  it("flags burst traffic and path enumeration across requests", () => {
    const detector = new BehaviorDetector({
      burstThreshold: 4,
      burstWindowMs: 2_000,
      pathEnumerationThreshold: 5,
      highVelocityThreshold: 20,
      suspicionThreshold: 50
    });

    let last = detector.analyze(makeContext({ path: "/item/0", timestamp: 1000 }));
    for (let i = 1; i < 5; i += 1) {
      last = detector.analyze(makeContext({ path: `/item/${i}?page=1`, timestamp: 1000 + i * 100 }));
    }

    expect(last.suspicious).toBe(true);
    expect(last.uniquePathsInWindow).toBe(5);
    expect(last.signals.map((s) => s.code)).toContain("burst-traffic");
    expect(last.signals.map((s) => s.code)).toContain("path-enumeration");
  });

  it("strips query strings so varying query params do not inflate unique path count", () => {
    const detector = new BehaviorDetector({
      pathEnumerationThreshold: 5,
      checkHeaders: false
    });

    let last = detector.analyze(makeContext({ path: "/search?q=0", timestamp: 1000 }));
    for (let i = 1; i < 10; i += 1) {
      last = detector.analyze(makeContext({ path: `/search?q=${i}`, timestamp: 1000 + i * 5000 }));
    }
    expect(last.uniquePathsInWindow).toBe(1);
    expect(last.signals.map((s) => s.code)).not.toContain("path-enumeration");
  });

  it("evicts oldest clients when maxTrackedClients is reached", () => {
    const detector = new BehaviorDetector({ maxTrackedClients: 3, checkHeaders: false });
    detector.analyze(makeContext({ ip: "198.51.100.1", timestamp: 1000 }));
    detector.analyze(makeContext({ ip: "198.51.100.2", timestamp: 1100 }));
    detector.analyze(makeContext({ ip: "198.51.100.3", timestamp: 1200 }));
    detector.analyze(makeContext({ ip: "198.51.100.4", timestamp: 1300 }));
    expect(detector.trackedClientCount).toBe(3);
  });

  it("expires old requests after windowMs", () => {
    const detector = new BehaviorDetector({
      windowMs: 1_000,
      burstWindowMs: 500,
      highVelocityThreshold: 3,
      checkHeaders: false
    });
    detector.analyze(makeContext({ timestamp: 1000 }));
    detector.analyze(makeContext({ timestamp: 1100 }));
    const later = detector.analyze(makeContext({ timestamp: 5000 }));
    expect(later.recentRequestCount).toBe(1);
    expect(later.suspicious).toBe(false);
  });

  it("returns empty clean result when disabled", () => {
    const detector = new BehaviorDetector({ enabled: false });
    const result = detector.analyze(makeContext({ userAgent: "", headers: {} }));
    expect(result.suspicious).toBe(false);
    expect(result.score).toBe(0);
    expect(detector.trackedClientCount).toBe(0);
  });
});
