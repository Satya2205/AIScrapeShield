import type {
  CustomPolicyRule,
  PolicyAction,
  PolicyDecision,
  PolicyEngineConfig,
  PolicyInput,
  ShieldMode
} from "../types/index.js";

const DEFAULT_BLOCK_STATUS = 403;
const DEFAULT_BLOCK_MESSAGE = "Access denied by AIScrapeShield.";
const DEFAULT_RATE_LIMIT_MESSAGE = "Too many requests. Please slow down.";

/**
 * Evaluates detection, behavioral, IP-filter, rate-limit, and custom policy
 * signals into a single PolicyDecision.
 *
 * Evaluation precedence:
 *   1. mode === "disabled"
 *   2. IP denylist (fail-safe override)
 *   3. IP allowlist
 *   4. Custom policy rules (in declared order)
 *   5. Bot category rules (with allowedBots exception for bot/behavior blocking;
 *      rate limiting still applies to defend against spoofed allowed-bot UAs)
 *   6. Behavioral scraping detection
 *   7. Rate limit enforcement
 *   8. Default allow
 */
export class PolicyEngine {
  readonly mode: ShieldMode;
  private readonly blockAI: boolean;
  private readonly blockAIAssistants: boolean;
  private readonly blockScrapers: boolean;
  private readonly blockHeadless: boolean;
  private readonly blockSearchEngines: boolean;
  private readonly blockSuspiciousBehavior: boolean;
  private readonly allowedBots: ReadonlySet<string>;
  private readonly customPolicies: readonly CustomPolicyRule[];
  private readonly blockStatusCode: number;
  private readonly blockMessage: string;
  private readonly rateLimitMessage: string;

  constructor(config: PolicyEngineConfig = {}) {
    this.mode = config.mode ?? "enforce";
    this.blockAI = config.blockAI ?? true;
    this.blockAIAssistants = config.blockAIAssistants ?? false;
    this.blockScrapers = config.blockScrapers ?? true;
    this.blockHeadless = config.blockHeadless ?? false;
    this.blockSearchEngines = config.blockSearchEngines ?? false;
    this.blockSuspiciousBehavior = config.blockSuspiciousBehavior ?? true;
    this.allowedBots = new Set(
      (config.allowedBots ?? []).map((entry) => entry.trim().toLowerCase()).filter(Boolean)
    );
    this.customPolicies = config.customPolicies ?? [];
    this.blockStatusCode = config.blockStatusCode ?? DEFAULT_BLOCK_STATUS;
    this.blockMessage = config.blockMessage ?? DEFAULT_BLOCK_MESSAGE;
    this.rateLimitMessage = config.rateLimitMessage ?? DEFAULT_RATE_LIMIT_MESSAGE;
  }

  evaluate(input: PolicyInput): PolicyDecision {
    if (this.mode === "disabled") {
      return this.finalize("allow", 200, "mode-disabled", "AIScrapeShield is disabled.");
    }

    if (input.ipFilter.status === "denylisted") {
      return this.finalize(
        "block",
        this.blockStatusCode,
        "ip-denylist",
        input.ipFilter.matchedRule
          ? `Client IP matched denylist rule "${input.ipFilter.matchedRule}".`
          : "Client IP is denylisted."
      );
    }

    if (input.ipFilter.status === "allowlisted") {
      return this.finalize(
        "allow",
        200,
        "ip-allowlist",
        input.ipFilter.matchedRule
          ? `Client IP matched allowlist rule "${input.ipFilter.matchedRule}".`
          : "Client IP is allowlisted."
      );
    }

    // Custom policies run before built-in bot/behavior/rate-limit checks.
    for (const policy of this.customPolicies) {
      const outcome = policy.evaluate(input);
      if (outcome === null || outcome === undefined) {
        continue;
      }
      if (typeof outcome === "string") {
        return this.fromCustomAction(policy.name, outcome);
      }
      const wouldEnforce = outcome.action !== "allow";
      const enforced = this.mode === "enforce" && wouldEnforce;
      return { ...outcome, wouldEnforce, enforced };
    }

    const isAllowedBot = this.isBotExplicitlyAllowed(input);

    if (!isAllowedBot && input.bot.matched) {
      const botLabel = input.bot.signatureName ?? input.bot.signatureId ?? "unknown bot";
      if (this.blockAI && input.bot.category === "ai-crawler") {
        return this.finalize(
          "block",
          this.blockStatusCode,
          "ai-crawler",
          `Blocked AI crawler "${botLabel}".`
        );
      }
      if (this.blockAIAssistants && input.bot.category === "ai-assistant") {
        return this.finalize(
          "block",
          this.blockStatusCode,
          "ai-assistant",
          `Blocked AI assistant fetcher "${botLabel}".`
        );
      }
      if (this.blockScrapers && input.bot.category === "scraper") {
        return this.finalize(
          "block",
          this.blockStatusCode,
          "scraper",
          `Blocked automated scraper "${botLabel}".`
        );
      }
      if (this.blockHeadless && input.bot.category === "headless") {
        return this.finalize(
          "block",
          this.blockStatusCode,
          "headless-browser",
          `Blocked headless browser "${botLabel}".`
        );
      }
      if (this.blockSearchEngines && input.bot.category === "search-engine") {
        return this.finalize(
          "block",
          this.blockStatusCode,
          "search-engine",
          `Blocked search engine crawler "${botLabel}".`
        );
      }
      if (input.bot.category === "custom") {
        return this.finalize(
          "block",
          this.blockStatusCode,
          "custom-bot",
          `Blocked custom bot signature "${botLabel}".`
        );
      }
    }

    if (!isAllowedBot && this.blockSuspiciousBehavior && input.behavior.suspicious) {
      return this.finalize(
        "block",
        this.blockStatusCode,
        "behavior-suspicious",
        `Suspicious scraping behavior detected (score ${input.behavior.score}/${input.behavior.threshold}).`
      );
    }

    // Rate limiting runs even for allowedBots so a spoofed Googlebot UA cannot flood the server.
    if (input.rateLimit && !input.rateLimit.allowed) {
      return this.finalize(
        "rate-limit",
        429,
        "rate-limit",
        `Rate limit exceeded (${input.rateLimit.current}/${input.rateLimit.limit} requests).`
      );
    }

    if (isAllowedBot) {
      const botLabel = input.bot.signatureName ?? input.bot.signatureId ?? "bot";
      return this.finalize(
        "allow",
        200,
        "allowed-bot",
        `Allowed explicitly permitted bot "${botLabel}" (subject to rate limiting).`
      );
    }

    return this.finalize("allow", 200, "default-allow", "Request allowed.");
  }

  private isBotExplicitlyAllowed(input: PolicyInput): boolean {
    if (!input.bot.matched || this.allowedBots.size === 0) {
      return false;
    }
    const id = input.bot.signatureId?.toLowerCase();
    const name = input.bot.signatureName?.toLowerCase();
    return (
      (id !== undefined && this.allowedBots.has(id)) ||
      (name !== undefined && this.allowedBots.has(name))
    );
  }

  private fromCustomAction(policyName: string, action: PolicyAction): PolicyDecision {
    if (action === "allow") {
      return this.finalize(
        "allow",
        200,
        `custom-policy:${policyName}`,
        `Allowed by custom policy "${policyName}".`
      );
    }
    if (action === "rate-limit") {
      return this.finalize(
        "rate-limit",
        429,
        `custom-policy:${policyName}`,
        this.rateLimitMessage
      );
    }
    return this.finalize(
      "block",
      this.blockStatusCode,
      `custom-policy:${policyName}`,
      this.blockMessage
    );
  }

  private finalize(
    action: PolicyAction,
    statusCode: number,
    rule: string,
    reason: string
  ): PolicyDecision {
    const wouldEnforce = action !== "allow";
    const enforced = this.mode === "enforce" && wouldEnforce;
    return {
      action,
      statusCode,
      rule,
      reason,
      wouldEnforce,
      enforced
    };
  }
}
