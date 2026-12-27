import { describe, expect, it } from "vitest";
import { BotDetector, PolicyEngine } from "../src/index.js";
import type { BehaviorAnalysisResult, IpFilterResult, PolicyInput } from "../src/index.js";

const detector = new BotDetector();

const cleanBehavior: BehaviorAnalysisResult = {
  suspicious: false,
  score: 0,
  threshold: 50,
  signals: [],
  recentRequestCount: 1,
  uniquePathsInWindow: 1
};

const neutralIp: IpFilterResult = { status: "neutral", normalizedIp: "203.0.113.5" };

function buildInput(overrides: Partial<PolicyInput> = {}): PolicyInput {
  return {
    context: {
      ip: "203.0.113.5",
      method: "GET",
      path: "/",
      userAgent: "Mozilla/5.0 Chrome/128.0",
      headers: {},
      timestamp: 1000
    },
    bot: detector.detectUserAgent("Mozilla/5.0 Chrome/128.0"),
    behavior: cleanBehavior,
    ipFilter: neutralIp,
    ...overrides
  };
}

describe("PolicyEngine", () => {
  it("blocks AI crawlers in enforce mode and logs without blocking in monitor mode", () => {
    const enforceEngine = new PolicyEngine({ mode: "enforce", blockAI: true });
    const monitorEngine = new PolicyEngine({ mode: "monitor", blockAI: true });
    const input = buildInput({ bot: detector.detectUserAgent("GPTBot/1.0") });

    const enforceDecision = enforceEngine.evaluate(input);
    expect(enforceDecision).toMatchObject({
      action: "block",
      statusCode: 403,
      rule: "ai-crawler",
      wouldEnforce: true,
      enforced: true
    });

    const monitorDecision = monitorEngine.evaluate(input);
    expect(monitorDecision).toMatchObject({
      action: "block",
      rule: "ai-crawler",
      wouldEnforce: true,
      enforced: false
    });
  });

  it("allows everything when mode is disabled", () => {
    const engine = new PolicyEngine({ mode: "disabled" });
    const decision = engine.evaluate(
      buildInput({ ipFilter: { status: "denylisted", normalizedIp: "1.2.3.4" } })
    );
    expect(decision.action).toBe("allow");
    expect(decision.rule).toBe("mode-disabled");
  });

  it("applies custom policies before built-in bot checks", () => {
    const engine = new PolicyEngine({
      customPolicies: [
        {
          name: "allow-health-bot",
          evaluate: (input) => (input.context.path === "/ping" ? "allow" : null)
        }
      ]
    });

    const decision = engine.evaluate(
      buildInput({
        context: {
          ip: "203.0.113.5",
          method: "GET",
          path: "/ping",
          userAgent: "curl/8.6.0",
          headers: {},
          timestamp: 1000
        },
        bot: detector.detectUserAgent("curl/8.6.0")
      })
    );
    expect(decision.action).toBe("allow");
    expect(decision.rule).toBe("custom-policy:allow-health-bot");
  });

  it("lets allowedBots bypass bot/behavior blocking while still enforcing rate limits", () => {
    const engine = new PolicyEngine({
      blockAI: true,
      blockSuspiciousBehavior: true,
      allowedBots: ["PerplexityBot"]
    });

    const allowedWithinLimit = engine.evaluate(
      buildInput({
        bot: detector.detectUserAgent("PerplexityBot/1.0"),
        behavior: { ...cleanBehavior, suspicious: true, score: 80 },
        rateLimit: {
          allowed: true,
          limit: 10,
          current: 1,
          remaining: 9,
          resetAt: 60_000,
          retryAfterSeconds: 0
        }
      })
    );
    expect(allowedWithinLimit.action).toBe("allow");
    expect(allowedWithinLimit.rule).toBe("allowed-bot");

    const blockedByRateLimit = engine.evaluate(
      buildInput({
        bot: detector.detectUserAgent("PerplexityBot/1.0"),
        rateLimit: {
          allowed: false,
          limit: 10,
          current: 11,
          remaining: 0,
          resetAt: 60_000,
          retryAfterSeconds: 30
        }
      })
    );
    expect(blockedByRateLimit.action).toBe("rate-limit");
    expect(blockedByRateLimit.statusCode).toBe(429);
    expect(blockedByRateLimit.rule).toBe("rate-limit");
  });

  it("respects search engine default allow and opt-in blocking", () => {
    const defaultEngine = new PolicyEngine();
    const strictEngine = new PolicyEngine({ blockSearchEngines: true });
    const googleInput = buildInput({ bot: detector.detectUserAgent("Googlebot/2.1") });

    expect(defaultEngine.evaluate(googleInput).action).toBe("allow");
    expect(strictEngine.evaluate(googleInput).rule).toBe("search-engine");
  });
});
