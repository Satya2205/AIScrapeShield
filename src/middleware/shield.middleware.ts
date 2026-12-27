import { BehaviorDetector } from "../detectors/behavior-detector.js";
import { BotDetector } from "../detectors/bot-detector.js";
import { PolicyEngine } from "../policies/policy-engine.js";
import { IpFilter, normalizeIp } from "../protection/ip-filter.js";
import { RateLimiter } from "../protection/rate-limiter.js";
import type {
  AIScrapeShieldOptions,
  BehaviorAnalysisResult,
  PolicyDecision,
  PolicyInput,
  RateLimitResult,
  RequestContext,
  ShieldLogEvent,
  ShieldLogEventType,
  ShieldLogger,
  ShieldMiddleware,
  ShieldNextFunction,
  ShieldRequest,
  ShieldResponse
} from "../types/index.js";
import { createLogger } from "../utils/logger.js";

const DEFAULT_BLOCK_MESSAGE = "Access denied by AIScrapeShield.";
const DEFAULT_RATE_LIMIT_MESSAGE = "Too many requests. Please slow down.";

function isPromiseLike<T>(value: T | Promise<T>): value is Promise<T> {
  return (
    typeof value === "object" &&
    value !== null &&
    "then" in value &&
    typeof (value as PromiseLike<T>).then === "function"
  );
}

function isLoggerInstance(
  value: AIScrapeShieldOptions["logger"]
): value is ShieldLogger {
  return typeof value === "object" && value !== null && "log" in value && typeof value.log === "function";
}

function extractUserAgent(
  headers: Readonly<Record<string, string | string[] | undefined>>,
  maxLength: number
): string {
  let raw: string | string[] | undefined;
  if (Object.prototype.hasOwnProperty.call(headers, "user-agent")) {
    raw = headers["user-agent"];
  } else {
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === "user-agent") {
        raw = headers[key];
        break;
      }
    }
  }
  const value = Array.isArray(raw) ? raw.join(" ") : raw ?? "";
  return value.length > maxLength ? value.slice(0, maxLength) : value;
}

function extractPath(req: ShieldRequest): string {
  const candidate = req.path ?? req.originalUrl ?? req.url ?? "/";
  const queryIdx = candidate.indexOf("?");
  const hashIdx = candidate.indexOf("#");
  let end = candidate.length;
  if (queryIdx !== -1 && queryIdx < end) {
    end = queryIdx;
  }
  if (hashIdx !== -1 && hashIdx < end) {
    end = hashIdx;
  }
  return candidate.slice(0, end) || "/";
}

function extractClientIp(
  req: ShieldRequest,
  trustProxy: boolean,
  customGetter?: (req: ShieldRequest) => string
): string {
  if (customGetter) {
    return normalizeIp(customGetter(req));
  }
  // Safe default: ignore proxy-derived req.ip unless trustProxy is explicitly enabled.
  const raw = trustProxy
    ? (req.ip ?? req.socket?.remoteAddress ?? "")
    : (req.socket?.remoteAddress ?? req.ip ?? "");
  return normalizeIp(raw);
}

function compileExcludeMatchers(
  patterns: readonly (string | RegExp)[] | undefined
): readonly ((path: string) => boolean)[] {
  if (!patterns || patterns.length === 0) {
    return [];
  }
  return patterns.map((pattern) => {
    if (pattern instanceof RegExp) {
      // Strip stateful global/sticky flags so repeated .test() calls remain deterministic.
      const safeFlags = pattern.flags.replace(/[gy]/g, "");
      const cloned = new RegExp(pattern.source, safeFlags);
      return (path: string) => cloned.test(path);
    }
    if (pattern.endsWith("*")) {
      const prefix = pattern.slice(0, -1);
      return (path: string) => path.startsWith(prefix);
    }
    return (path: string) => path === pattern;
  });
}

function sendEnforcementResponse(
  res: ShieldResponse,
  decision: PolicyDecision,
  format: "json" | "text",
  blockMessage: string,
  rateLimitMessage: string
): void {
  const message =
    decision.action === "rate-limit" ? rateLimitMessage : blockMessage;
  res.status(decision.statusCode);

  if (format === "text") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    if (typeof res.send === "function") {
      res.send(message);
      return;
    }
    res.end?.(message);
    return;
  }

  const body = {
    error: decision.action === "rate-limit" ? "Too Many Requests" : "Forbidden",
    message,
    rule: decision.rule
  };

  if (typeof res.json === "function") {
    res.json(body);
    return;
  }
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end?.(JSON.stringify(body));
}

function buildLogEvent(
  mode: "monitor" | "enforce" | "disabled",
  input: PolicyInput,
  decision: PolicyDecision
): ShieldLogEvent {
  let eventType: ShieldLogEventType = "request-allowed";
  let level: ShieldLogEvent["level"] = "info";

  if (decision.action === "rate-limit") {
    eventType = "request-rate-limited";
    level = "warn";
  } else if (decision.action === "block") {
    eventType = "request-blocked";
    level = "warn";
  } else if (input.bot.matched) {
    eventType = "bot-detected";
    level = "info";
  } else if (input.behavior.suspicious) {
    eventType = "behavior-flagged";
    level = "warn";
  }

  return {
    timestamp: new Date(input.context.timestamp).toISOString(),
    level,
    mode,
    event: eventType,
    action: decision.action,
    enforced: decision.enforced,
    rule: decision.rule,
    reason: decision.reason,
    ip: input.context.ip,
    method: input.context.method,
    path: input.context.path,
    userAgent: input.context.userAgent,
    ...(input.bot.matched
      ? {
          bot: {
            ...(input.bot.signatureId !== undefined ? { id: input.bot.signatureId } : {}),
            ...(input.bot.signatureName !== undefined ? { name: input.bot.signatureName } : {}),
            category: input.bot.category,
            confidence: input.bot.confidence
          }
        }
      : {}),
    ...(input.behavior.score > 0 ? { behaviorScore: input.behavior.score } : {}),
    ...(input.rateLimit
      ? {
          rateLimit: {
            current: input.rateLimit.current,
            limit: input.rateLimit.limit,
            remaining: input.rateLimit.remaining
          }
        }
      : {})
  };
}

/**
 * Express-compatible middleware protecting websites and APIs against
 * known AI crawlers and suspicious automated scraping traffic.
 */
export function aiScrapeShield(options: AIScrapeShieldOptions = {}): ShieldMiddleware {
  const mode = options.mode ?? "enforce";
  const trustProxy = options.trustProxy ?? false;
  const failOpen = options.failOpen ?? true;
  const maxUserAgentLength = options.maxUserAgentLength ?? 512;
  const clock = options.now ?? (() => Date.now());
  const excludeMatchers = compileExcludeMatchers(options.excludePaths);

  const responseFormat = options.response?.format ?? "json";
  const blockStatusCode = options.response?.statusCode ?? 403;
  const blockMessage = options.response?.message ?? DEFAULT_BLOCK_MESSAGE;
  const rateLimitMessage = options.response?.rateLimitMessage ?? DEFAULT_RATE_LIMIT_MESSAGE;

  const botDetector = new BotDetector({
    ...(options.customBots !== undefined ? { customBots: options.customBots } : {}),
    maxUserAgentLength
  });

  const behaviorDetector = new BehaviorDetector(
    options.behavior === false ? { enabled: false } : options.behavior
  );

  const ipFilter = new IpFilter(options.ipFilter);

  const rateLimiter = new RateLimiter(
    options.rateLimit === false ? { enabled: false } : options.rateLimit
  );

  const policyEngine = new PolicyEngine({
    mode,
    ...(options.blockAI !== undefined ? { blockAI: options.blockAI } : {}),
    ...(options.blockAIAssistants !== undefined
      ? { blockAIAssistants: options.blockAIAssistants }
      : {}),
    ...(options.blockScrapers !== undefined ? { blockScrapers: options.blockScrapers } : {}),
    ...(options.blockHeadless !== undefined ? { blockHeadless: options.blockHeadless } : {}),
    ...(options.blockSearchEngines !== undefined
      ? { blockSearchEngines: options.blockSearchEngines }
      : {}),
    ...(options.blockSuspiciousBehavior !== undefined
      ? { blockSuspiciousBehavior: options.blockSuspiciousBehavior }
      : {}),
    ...(options.allowedBots !== undefined ? { allowedBots: options.allowedBots } : {}),
    ...(options.customPolicies !== undefined ? { customPolicies: options.customPolicies } : {}),
    blockStatusCode,
    blockMessage,
    rateLimitMessage
  });

  const logger: ShieldLogger =
    options.logger === false
      ? { log() {} }
      : isLoggerInstance(options.logger)
        ? options.logger
        : createLogger(options.logger);

  const handleError = (
    error: unknown,
    context: RequestContext,
    next: ShieldNextFunction
  ): void => {
    logger.log({
      timestamp: new Date(context.timestamp).toISOString(),
      level: "error",
      mode,
      event: "error",
      action: "allow",
      enforced: false,
      rule: "internal-error",
      reason: error instanceof Error ? error.message : "Unexpected middleware error.",
      ip: context.ip,
      method: context.method,
      path: context.path
    });
    if (failOpen) {
      next();
    } else {
      next(error);
    }
  };

  return function aiScrapeShieldMiddleware(
    req: ShieldRequest,
    res: ShieldResponse,
    next: ShieldNextFunction
  ): void | Promise<void> {
    if (mode === "disabled") {
      next();
      return;
    }

    const timestamp = clock();
    const path = extractPath(req);
    if (excludeMatchers.some((matches) => matches(path))) {
      next();
      return;
    }

    const context: RequestContext = {
      ip: extractClientIp(req, trustProxy, options.getClientIp),
      method: (req.method ?? "GET").toUpperCase(),
      path,
      userAgent: extractUserAgent(req.headers, maxUserAgentLength),
      headers: req.headers,
      timestamp
    };

    try {
      const ipResult = ipFilter.check(context.ip);
      const botResult = botDetector.detect(context);

      // Skip tracking/limiting allowlisted or denylisted IPs so blocked flooders
      // cannot pollute or evict legitimate clients from in-memory stores.
      const bypassTracking =
        ipResult.status === "allowlisted" || ipResult.status === "denylisted";

      const behaviorResult: BehaviorAnalysisResult = bypassTracking
        ? {
            suspicious: false,
            score: 0,
            threshold: 0,
            signals: [],
            recentRequestCount: 0,
            uniquePathsInWindow: 0
          }
        : behaviorDetector.analyze(context);

      const finalizeWithRateLimit = (rateLimitResult: RateLimitResult | undefined): void => {
        const input: PolicyInput = {
          context,
          bot: botResult,
          behavior: behaviorResult,
          ipFilter: ipResult,
          ...(rateLimitResult !== undefined ? { rateLimit: rateLimitResult } : {})
        };

        const decision = policyEngine.evaluate(input);

        if (rateLimitResult && rateLimiter.standardHeaders) {
          const headers = RateLimiter.toHeaders(
            rateLimitResult,
            decision.enforced && decision.action === "rate-limit",
            timestamp
          );
          for (const [name, value] of Object.entries(headers)) {
            res.setHeader(name, value);
          }
        }

        if (decision.headers) {
          for (const [name, value] of Object.entries(decision.headers)) {
            res.setHeader(name, value);
          }
        }

        logger.log(buildLogEvent(mode, input, decision));
        options.onDecision?.(decision, input);

        if (decision.enforced) {
          sendEnforcementResponse(
            res,
            decision,
            responseFormat,
            blockMessage,
            rateLimitMessage
          );
          return;
        }

        next();
      };

      if (bypassTracking || !rateLimiter.enabled) {
        finalizeWithRateLimit(undefined);
        return;
      }

      const rateLimitOutcome = rateLimiter.consume(context, timestamp);
      if (isPromiseLike(rateLimitOutcome)) {
        return rateLimitOutcome
          .then((result) => finalizeWithRateLimit(result))
          .catch((error: unknown) => handleError(error, context, next));
      }

      finalizeWithRateLimit(rateLimitOutcome);
    } catch (error) {
      handleError(error, context, next);
    }
  };
}
