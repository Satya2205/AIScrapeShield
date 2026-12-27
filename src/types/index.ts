export type ShieldMode = "monitor" | "enforce" | "disabled";

export type BotCategory =
  | "ai-crawler"
  | "ai-assistant"
  | "scraper"
  | "search-engine"
  | "headless"
  | "custom"
  | "unknown";

export type PolicyAction = "allow" | "block" | "rate-limit";

export type LogLevel = "debug" | "info" | "warn" | "error" | "silent";

export interface BotSignature {
  readonly id: string;
  readonly name: string;
  readonly category: Exclude<BotCategory, "unknown">;
  readonly patterns: readonly string[];
  readonly robotsToken?: string;
  readonly operator?: string;
  readonly url?: string;
  readonly description?: string;
}

export interface RequestContext {
  readonly ip: string;
  readonly method: string;
  readonly path: string;
  readonly userAgent: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly timestamp: number;
}

export interface CustomBotSignature {
  readonly id: string;
  readonly name: string;
  readonly category?: Exclude<BotCategory, "unknown">;
  readonly patterns?: readonly string[];
  readonly matcher?: (context: RequestContext) => boolean;
  readonly operator?: string;
  readonly robotsToken?: string;
  readonly description?: string;
}

export interface BotDetectionOptions {
  readonly signatures?: readonly BotSignature[];
  readonly customBots?: readonly CustomBotSignature[];
  readonly maxUserAgentLength?: number;
}

export interface BotDetectionResult {
  readonly isBot: boolean;
  readonly isAI: boolean;
  readonly isScraper: boolean;
  readonly isSearchEngine: boolean;
  readonly matched: boolean;
  readonly category: BotCategory;
  readonly signatureId?: string;
  readonly signatureName?: string;
  readonly operator?: string;
  readonly confidence: number;
  readonly reason: string;
  readonly spoofingNote: string;
}

export interface BehaviorSignal {
  readonly code: string;
  readonly score: number;
  readonly detail: string;
}

export interface BehaviorAnalysisResult {
  readonly suspicious: boolean;
  readonly score: number;
  readonly threshold: number;
  readonly signals: readonly BehaviorSignal[];
  readonly recentRequestCount: number;
  readonly uniquePathsInWindow: number;
}

export interface BehaviorConfig {
  readonly enabled?: boolean;
  readonly windowMs?: number;
  readonly suspicionThreshold?: number;
  readonly highVelocityThreshold?: number;
  readonly pathEnumerationThreshold?: number;
  readonly burstWindowMs?: number;
  readonly burstThreshold?: number;
  readonly checkHeaders?: boolean;
  readonly maxTrackedClients?: number;
  readonly maxPathsPerClient?: number;
}

export interface StoreIncrementResult {
  readonly count: number;
  readonly resetAt: number;
}

/**
 * Storage abstraction for rate limiting.
 * Supports both synchronous stores (MemoryStore) and asynchronous
 * distributed stores (such as Redis in multi-instance deployments).
 */
export interface RateLimitStore {
  increment(
    key: string,
    windowMs: number,
    now?: number
  ): StoreIncrementResult | Promise<StoreIncrementResult>;
  reset(key: string): void | Promise<void>;
  clear(): void | Promise<void>;
}

export interface RateLimitConfig {
  readonly enabled?: boolean;
  readonly windowMs: number;
  readonly maxRequests: number;
  readonly keyGenerator?: (context: RequestContext) => string;
  readonly store?: RateLimitStore;
  readonly standardHeaders?: boolean;
}

export interface RateLimitResult {
  readonly allowed: boolean;
  readonly limit: number;
  readonly current: number;
  readonly remaining: number;
  readonly resetAt: number;
  readonly retryAfterSeconds: number;
}

export interface IpFilterConfig {
  readonly allowlist?: readonly string[];
  readonly denylist?: readonly string[];
}

export interface IpFilterResult {
  readonly status: "allowlisted" | "denylisted" | "neutral";
  readonly normalizedIp: string;
  readonly matchedRule?: string;
}

export interface PolicyInput {
  readonly context: RequestContext;
  readonly bot: BotDetectionResult;
  readonly behavior: BehaviorAnalysisResult;
  readonly ipFilter: IpFilterResult;
  readonly rateLimit?: RateLimitResult;
}

export interface PolicyDecision {
  readonly action: PolicyAction;
  readonly statusCode: number;
  readonly reason: string;
  readonly rule: string;
  readonly wouldEnforce: boolean;
  readonly enforced: boolean;
  readonly headers?: Readonly<Record<string, string>>;
}

export interface CustomPolicyRule {
  readonly name: string;
  readonly evaluate: (
    input: PolicyInput
  ) => PolicyDecision | PolicyAction | null | undefined;
}

export interface PolicyEngineConfig {
  readonly mode?: ShieldMode;
  readonly blockAI?: boolean;
  readonly blockAIAssistants?: boolean;
  readonly blockScrapers?: boolean;
  readonly blockHeadless?: boolean;
  readonly blockSearchEngines?: boolean;
  readonly blockSuspiciousBehavior?: boolean;
  readonly allowedBots?: readonly string[];
  readonly customPolicies?: readonly CustomPolicyRule[];
  readonly blockStatusCode?: number;
  readonly blockMessage?: string;
  readonly rateLimitMessage?: string;
}

export type ShieldLogEventType =
  | "request-allowed"
  | "request-blocked"
  | "request-rate-limited"
  | "bot-detected"
  | "behavior-flagged"
  | "error";

export interface ShieldLogEvent {
  readonly timestamp: string;
  readonly level: Exclude<LogLevel, "silent">;
  readonly mode: ShieldMode;
  readonly event: ShieldLogEventType;
  readonly action: PolicyAction;
  readonly enforced: boolean;
  readonly rule: string;
  readonly reason: string;
  readonly ip: string;
  readonly method: string;
  readonly path: string;
  readonly userAgent?: string;
  readonly bot?: {
    readonly id?: string;
    readonly name?: string;
    readonly category: BotCategory;
    readonly confidence: number;
  };
  readonly behaviorScore?: number;
  readonly rateLimit?: {
    readonly current: number;
    readonly limit: number;
    readonly remaining: number;
  };
}

export interface ShieldLogger {
  log(event: ShieldLogEvent): void;
}

export interface LoggerConfig {
  readonly enabled?: boolean;
  readonly level?: LogLevel;
  readonly logAllowed?: boolean;
  readonly sink?: (event: ShieldLogEvent) => void;
  readonly includeUserAgent?: boolean;
  readonly maxUserAgentLength?: number;
}

export interface RobotsCustomRule {
  readonly userAgent: string;
  readonly allow?: readonly string[];
  readonly disallow?: readonly string[];
  readonly crawlDelay?: number;
}

export interface RobotsGeneratorOptions {
  readonly blockAI?: boolean;
  readonly blockAIAssistants?: boolean;
  readonly blockScrapers?: boolean;
  readonly blockAll?: boolean;
  readonly disallowPaths?: readonly string[];
  readonly allowPaths?: readonly string[];
  readonly additionalBots?: readonly string[];
  readonly allowedBots?: readonly string[];
  readonly crawlDelay?: number;
  readonly sitemaps?: readonly string[];
  readonly includeComment?: boolean;
  readonly customRules?: readonly RobotsCustomRule[];
}

export interface BlockResponseConfig {
  readonly statusCode?: number;
  readonly message?: string;
  readonly rateLimitMessage?: string;
  readonly format?: "json" | "text";
}

export interface ShieldRequest {
  method?: string;
  path?: string;
  url?: string;
  originalUrl?: string;
  ip?: string;
  headers: Readonly<Record<string, string | string[] | undefined>>;
  socket?: { remoteAddress?: string | undefined } | undefined;
}

export interface ShieldResponse {
  status(code: number): ShieldResponse;
  setHeader(name: string, value: string | number | readonly string[]): unknown;
  json?(body: unknown): unknown;
  send?(body: string): unknown;
  end?(chunk?: string): unknown;
  type?(contentType: string): ShieldResponse;
}

export type ShieldNextFunction = (err?: unknown) => void;

export type ShieldMiddleware = (
  req: ShieldRequest,
  res: ShieldResponse,
  next: ShieldNextFunction
) => void | Promise<void>;

export interface AIScrapeShieldOptions {
  readonly mode?: ShieldMode;
  readonly blockAI?: boolean;
  readonly blockAIAssistants?: boolean;
  readonly blockScrapers?: boolean;
  readonly blockHeadless?: boolean;
  readonly blockSearchEngines?: boolean;
  readonly blockSuspiciousBehavior?: boolean;
  readonly customBots?: readonly CustomBotSignature[];
  readonly allowedBots?: readonly string[];
  readonly customPolicies?: readonly CustomPolicyRule[];
  readonly behavior?: BehaviorConfig | false;
  readonly rateLimit?: Partial<RateLimitConfig> | false;
  readonly ipFilter?: IpFilterConfig;
  readonly trustProxy?: boolean;
  readonly getClientIp?: (req: ShieldRequest) => string;
  readonly excludePaths?: readonly (string | RegExp)[];
  readonly logger?: ShieldLogger | LoggerConfig | false;
  readonly response?: BlockResponseConfig;
  readonly onDecision?: (decision: PolicyDecision, input: PolicyInput) => void;
  readonly failOpen?: boolean;
  readonly maxUserAgentLength?: number;
  readonly now?: () => number;
}
