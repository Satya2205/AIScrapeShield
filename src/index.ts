export { aiScrapeShield } from "./middleware/shield.middleware.js";
export { BotDetector, detectBot } from "./detectors/bot-detector.js";
export { BehaviorDetector } from "./detectors/behavior-detector.js";
export { IpFilter, isValidIp, normalizeIp } from "./protection/ip-filter.js";
export {
  DEFAULT_RATE_LIMIT_MAX_REQUESTS,
  DEFAULT_RATE_LIMIT_WINDOW_MS,
  RateLimiter
} from "./protection/rate-limiter.js";
export { MemoryStore } from "./storage/memory-store.js";
export type { MemoryStoreOptions } from "./storage/memory-store.js";
export { PolicyEngine } from "./policies/policy-engine.js";
export { createLogger, sanitizeLogValue } from "./utils/logger.js";
export { generateRobotsTxt } from "./utils/robots-generator.js";
export {
  DEFAULT_BOT_SIGNATURES,
  getSignaturesByCategory
} from "./config/bot-signatures.js";

export type {
  AIScrapeShieldOptions,
  BehaviorAnalysisResult,
  BehaviorConfig,
  BehaviorSignal,
  BlockResponseConfig,
  BotCategory,
  BotDetectionOptions,
  BotDetectionResult,
  BotSignature,
  CustomBotSignature,
  CustomPolicyRule,
  IpFilterConfig,
  IpFilterResult,
  LoggerConfig,
  LogLevel,
  PolicyAction,
  PolicyDecision,
  PolicyEngineConfig,
  PolicyInput,
  RateLimitConfig,
  RateLimitResult,
  RateLimitStore,
  RequestContext,
  RobotsCustomRule,
  RobotsGeneratorOptions,
  ShieldLogEvent,
  ShieldLogEventType,
  ShieldLogger,
  ShieldMiddleware,
  ShieldMode,
  ShieldNextFunction,
  ShieldRequest,
  ShieldResponse,
  StoreIncrementResult
} from "./types/index.js";
