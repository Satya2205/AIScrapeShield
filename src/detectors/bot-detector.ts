import { DEFAULT_BOT_SIGNATURES } from "../config/bot-signatures.js";
import type {
  BotCategory,
  BotDetectionOptions,
  BotDetectionResult,
  BotSignature,
  CustomBotSignature,
  RequestContext
} from "../types/index.js";

const DEFAULT_MAX_UA_LENGTH = 512;
const SPOOFING_NOTE =
  "User-Agent headers are self-reported and can be spoofed; combine with behavioral and rate-limit checks.";

interface NormalizedSignature {
  readonly id: string;
  readonly name: string;
  readonly category: Exclude<BotCategory, "unknown">;
  readonly patterns: readonly string[];
  readonly operator?: string;
}

interface NormalizedCustomSignature {
  readonly id: string;
  readonly name: string;
  readonly category: Exclude<BotCategory, "unknown">;
  readonly patterns: readonly string[];
  readonly matcher?: (context: RequestContext) => boolean;
  readonly operator?: string;
}

function normalizePatternList(patterns: readonly string[] | undefined): readonly string[] {
  if (!patterns) {
    return [];
  }
  return patterns
    .map((pattern) => pattern.trim().toLowerCase())
    .filter((pattern) => pattern.length > 0);
}

function buildResultFromMatch(
  signature: {
    readonly id: string;
    readonly name: string;
    readonly category: Exclude<BotCategory, "unknown">;
    readonly operator?: string;
  },
  reason: string,
  confidence: number
): BotDetectionResult {
  const isAI = signature.category === "ai-crawler" || signature.category === "ai-assistant";
  const isScraper = signature.category === "scraper" || signature.category === "headless";
  const isSearchEngine = signature.category === "search-engine";

  return {
    isBot: true,
    isAI,
    isScraper,
    isSearchEngine,
    matched: true,
    category: signature.category,
    signatureId: signature.id,
    signatureName: signature.name,
    ...(signature.operator !== undefined ? { operator: signature.operator } : {}),
    confidence,
    reason,
    spoofingNote: SPOOFING_NOTE
  };
}

function buildUnknownResult(reason: string): BotDetectionResult {
  return {
    isBot: false,
    isAI: false,
    isScraper: false,
    isSearchEngine: false,
    matched: false,
    category: "unknown",
    confidence: 0,
    reason,
    spoofingNote: SPOOFING_NOTE
  };
}

/**
 * Identifies known AI crawlers, AI assistants, scrapers, headless browsers,
 * search engines, and custom bot signatures.
 *
 * Pure detection only: it does NOT block or allow requests. Decisions belong
 * to PolicyEngine.
 */
export class BotDetector {
  private readonly builtInSignatures: readonly NormalizedSignature[];
  private readonly customSignatures: readonly NormalizedCustomSignature[];
  private readonly maxUserAgentLength: number;

  constructor(options: BotDetectionOptions = {}) {
    const maxLen = options.maxUserAgentLength ?? DEFAULT_MAX_UA_LENGTH;
    if (!Number.isInteger(maxLen) || maxLen < 16) {
      throw new RangeError("maxUserAgentLength must be an integer >= 16.");
    }
    this.maxUserAgentLength = maxLen;

    const sourceSignatures: readonly BotSignature[] =
      options.signatures ?? DEFAULT_BOT_SIGNATURES;

    this.builtInSignatures = sourceSignatures.map((sig) => ({
      id: sig.id,
      name: sig.name,
      category: sig.category,
      patterns: normalizePatternList(sig.patterns),
      ...(sig.operator !== undefined ? { operator: sig.operator } : {})
    }));

    this.customSignatures = (options.customBots ?? []).map((sig: CustomBotSignature) => ({
      id: sig.id,
      name: sig.name,
      category: sig.category ?? "custom",
      patterns: normalizePatternList(sig.patterns),
      ...(sig.matcher !== undefined ? { matcher: sig.matcher } : {}),
      ...(sig.operator !== undefined ? { operator: sig.operator } : {})
    }));
  }

  /**
   * Inspects a full RequestContext (preferred when custom matchers inspect headers/paths).
   */
  detect(context: RequestContext): BotDetectionResult {
    const safeUserAgent = (context.userAgent ?? "").slice(0, this.maxUserAgentLength);
    const lowerUa = safeUserAgent.toLowerCase();

    // Custom signatures run first so site owners can override built-in rules.
    for (const custom of this.customSignatures) {
      if (custom.matcher && custom.matcher(context)) {
        return buildResultFromMatch(
          custom,
          `Matched custom bot rule "${custom.name}".`,
          0.95
        );
      }
      if (lowerUa && custom.patterns.some((pattern) => lowerUa.includes(pattern))) {
        return buildResultFromMatch(
          custom,
          `Matched custom bot signature "${custom.name}".`,
          0.9
        );
      }
    }

    if (!lowerUa.trim()) {
      return buildUnknownResult("No User-Agent header provided.");
    }

    for (const signature of this.builtInSignatures) {
      if (signature.patterns.some((pattern) => lowerUa.includes(pattern))) {
        const confidence =
          signature.category === "ai-crawler" || signature.category === "search-engine"
            ? 0.9
            : 0.85;
        return buildResultFromMatch(
          signature,
          `Matched ${signature.category} signature "${signature.name}".`,
          confidence
        );
      }
    }

    return buildUnknownResult("No known bot signature matched.");
  }

  /**
   * Convenience helper to detect purely from a User-Agent string.
   */
  detectUserAgent(userAgent: string): BotDetectionResult {
    return this.detect({
      ip: "",
      method: "GET",
      path: "/",
      userAgent,
      headers: { "user-agent": userAgent },
      timestamp: Date.now()
    });
  }
}

export function detectBot(
  userAgent: string,
  options?: BotDetectionOptions
): BotDetectionResult {
  return new BotDetector(options).detectUserAgent(userAgent);
}
