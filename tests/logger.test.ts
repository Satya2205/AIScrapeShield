import { describe, expect, it } from "vitest";
import { createLogger, sanitizeLogValue } from "../src/index.js";
import type { ShieldLogEvent } from "../src/index.js";

function makeEvent(overrides: Partial<ShieldLogEvent> = {}): ShieldLogEvent {
  return {
    timestamp: "2026-01-01T00:00:00.000Z",
    level: "warn",
    mode: "enforce",
    event: "request-blocked",
    action: "block",
    enforced: true,
    rule: "ai-crawler",
    reason: "Blocked GPTBot",
    ip: "203.0.113.5",
    method: "GET",
    path: "/article",
    userAgent: "GPTBot/1.0",
    ...overrides
  };
}

describe("logger", () => {
  it("strips control characters and truncates strings to prevent log injection", () => {
    const dirty = "GPTBot/1.0\r\n{\"level\":\"info\",\"event\":\"forged\"}\u0000end";
    const clean = sanitizeLogValue(dirty, 30);
    expect(clean).not.toContain("\n");
    expect(clean).not.toContain("\r");
    expect(clean).not.toContain("\u0000");
    expect(clean.length).toBeLessThanOrEqual(30);
  });

  it("filters by level and skips allowed events unless logAllowed is true", () => {
    const events: ShieldLogEvent[] = [];
    const logger = createLogger({
      level: "warn",
      logAllowed: false,
      sink: (event) => events.push(event)
    });

    logger.log(makeEvent({ level: "info", event: "bot-detected" }));
    logger.log(makeEvent({ level: "warn", event: "request-allowed", action: "allow" }));
    logger.log(makeEvent({ level: "warn", event: "request-blocked" }));

    expect(events).toHaveLength(1);
    expect(events[0]?.event).toBe("request-blocked");
  });

  it("omits userAgent when includeUserAgent is false", () => {
    const events: ShieldLogEvent[] = [];
    const logger = createLogger({
      includeUserAgent: false,
      sink: (event) => events.push(event)
    });

    logger.log(makeEvent());
    expect(events[0]?.userAgent).toBeUndefined();
    expect("userAgent" in (events[0] ?? {})).toBe(false);
  });
});
