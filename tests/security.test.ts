import { describe, expect, it } from "vitest";
import {
  BehaviorDetector,
  BotDetector,
  IpFilter,
  MemoryStore,
  aiScrapeShield,
  generateRobotsTxt
} from "../src/index.js";
import type { ShieldLogEvent, ShieldResponse } from "../src/index.js";

function createMockResponse() {
  const headers = new Map<string, string | number | readonly string[]>();
  let statusCode = 200;
  let body: unknown;
  const res: ShieldResponse = {
    status(code) {
      statusCode = code;
      return res;
    },
    setHeader(name, value) {
      headers.set(name.toLowerCase(), value);
    },
    json(payload) {
      body = payload;
    },
    end(chunk) {
      body = chunk;
    }
  };
  return { res, getStatus: () => statusCode, getBody: () => body, headers };
}

describe("AIScrapeShield security properties", () => {
  it("handles massive adversarial User-Agent strings quickly without ReDoS", () => {
    const detector = new BotDetector();
    const hugeUa = "a".repeat(500_000) + " GPTBot/1.0";
    const start = performance.now();
    const result = detector.detectUserAgent(hugeUa);
    const elapsedMs = performance.now() - start;

    // Input is capped to maxUserAgentLength (512), so matching completes in milliseconds.
    expect(elapsedMs).toBeLessThan(50);
    expect(result.matched).toBe(false);
  });

  it("prevents spoofed X-Forwarded-For bypass when trustProxy is false (default)", () => {
    const middleware = aiScrapeShield({
      trustProxy: false,
      logger: false,
      ipFilter: { allowlist: ["203.0.113.99"] },
      behavior: false,
      rateLimit: false
    });

    const mock = createMockResponse();
    let calledNext = false;
    middleware(
      {
        method: "GET",
        path: "/",
        ip: "203.0.113.99",
        socket: { remoteAddress: "198.51.100.10" },
        headers: {
          "x-forwarded-for": "203.0.113.99",
          "user-agent": "GPTBot/1.0"
        }
      },
      mock.res,
      () => {
        calledNext = true;
      }
    );

    expect(calledNext).toBe(false);
    expect(mock.getStatus()).toBe(403);
  });

  it("neutralizes CRLF log injection via middleware headers", () => {
    const events: ShieldLogEvent[] = [];
    const middleware = aiScrapeShield({
      logger: { sink: (event) => events.push(event) },
      rateLimit: false
    });

    const mock = createMockResponse();
    middleware(
      {
        method: "GET",
        path: "/item\r\nFAKE_LOG_LINE",
        socket: { remoteAddress: "198.51.100.10" },
        headers: {
          "user-agent": "GPTBot/1.0\r\n{\"level\":\"info\",\"forged\":true}"
        }
      },
      mock.res,
      () => {}
    );

    expect(events[0]?.path).not.toMatch(/[\r\n]/);
    expect(events[0]?.userAgent).not.toMatch(/[\r\n]/);
  });

  it("prevents IPv4-mapped IPv6 denylist bypass inside middleware", () => {
    const middleware = aiScrapeShield({
      logger: false,
      ipFilter: { denylist: ["198.51.100.10"] }
    });
    const mock = createMockResponse();
    middleware(
      {
        method: "GET",
        path: "/",
        socket: { remoteAddress: "::ffff:198.51.100.10" },
        headers: {
          "user-agent": "Mozilla/5.0 Chrome/128.0",
          accept: "text/html",
          "accept-language": "en-US"
        }
      },
      mock.res,
      () => {}
    );
    expect(mock.getStatus()).toBe(403);
  });

  it("safely handles prototype-pollution property names as keys", () => {
    const store = new MemoryStore();
    expect(store.increment("__proto__", 10_000, 1_000).count).toBe(1);
    expect(store.increment("constructor", 10_000, 1_000).count).toBe(1);
    expect(store.increment("toString", 10_000, 1_000).count).toBe(1);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("bounds memory usage when flooded by thousands of unique spoofed IPs", () => {
    const store = new MemoryStore({ maxEntries: 500 });
    const behavior = new BehaviorDetector({ maxTrackedClients: 200, checkHeaders: false });

    for (let i = 0; i < 3_000; i += 1) {
      const fakeIp = `10.${Math.floor(i / 256) % 256}.${i % 256}.1`;
      store.increment(fakeIp, 60_000, 1_000 + i);
      behavior.analyze({
        ip: fakeIp,
        method: "GET",
        path: `/p/${i}`,
        userAgent: "Mozilla/5.0",
        headers: {},
        timestamp: 1_000 + i
      });
    }

    expect(store.size).toBe(500);
    expect(behavior.trackedClientCount).toBe(200);
  });

  it("rejects header injection in robots.txt and invalid IPs in IpFilter", () => {
    expect(() => generateRobotsTxt({ additionalBots: ["Bot\r\nAllow: /"] })).toThrow();
    expect(() => new IpFilter({ denylist: ["127.0.0.1\n"] })).toThrow();
  });
});
