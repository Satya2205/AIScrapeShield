import type {
  BehaviorAnalysisResult,
  BehaviorConfig,
  BehaviorSignal,
  RequestContext
} from "../types/index.js";

interface ClientHistory {
  timestamps: number[];
  paths: Map<string, number>;
  lastSeen: number;
}

const DEFAULT_WINDOW_MS = 60_000;
const DEFAULT_BURST_WINDOW_MS = 2_000;
const DEFAULT_SUSPICION_THRESHOLD = 50;
const DEFAULT_HIGH_VELOCITY_THRESHOLD = 30;
const DEFAULT_PATH_ENUMERATION_THRESHOLD = 15;
const DEFAULT_BURST_THRESHOLD = 10;
const DEFAULT_MAX_TRACKED_CLIENTS = 10_000;
const DEFAULT_MAX_PATHS_PER_CLIENT = 100;
const MAX_PATH_KEY_LENGTH = 128;

function getHeaderValue(
  headers: Readonly<Record<string, string | string[] | undefined>>,
  targetName: string
): string | undefined {
  const lowerTarget = targetName.toLowerCase();
  if (Object.prototype.hasOwnProperty.call(headers, lowerTarget)) {
    const direct = headers[lowerTarget];
    return Array.isArray(direct) ? direct.join(", ") : direct;
  }
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lowerTarget) {
      const value = headers[key];
      return Array.isArray(value) ? value.join(", ") : value;
    }
  }
  return undefined;
}

function normalizePathKey(rawPath: string): string {
  const queryIdx = rawPath.indexOf("?");
  const hashIdx = rawPath.indexOf("#");
  let end = rawPath.length;
  if (queryIdx !== -1 && queryIdx < end) {
    end = queryIdx;
  }
  if (hashIdx !== -1 && hashIdx < end) {
    end = hashIdx;
  }
  const clean = rawPath.slice(0, end) || "/";
  return clean.length > MAX_PATH_KEY_LENGTH ? clean.slice(0, MAX_PATH_KEY_LENGTH) : clean;
}

/**
 * Detects suspicious automated scraping patterns by combining:
 * 1. Request header anomalies (missing UA, missing Accept / Accept-Language, spoofed browser shapes)
 * 2. Per-client sliding-window traffic patterns (bursts, high velocity, path enumeration)
 *
 * Uses bounded LRU eviction and per-client caps to avoid memory-exhaustion DoS.
 * For HTML sites the default header checks work well; for programmatic JSON APIs,
 * consider setting checkHeaders: false to reduce false positives.
 */
export class BehaviorDetector {
  private readonly enabled: boolean;
  private readonly windowMs: number;
  private readonly burstWindowMs: number;
  private readonly suspicionThreshold: number;
  private readonly highVelocityThreshold: number;
  private readonly pathEnumerationThreshold: number;
  private readonly burstThreshold: number;
  private readonly checkHeaders: boolean;
  private readonly maxTrackedClients: number;
  private readonly maxPathsPerClient: number;
  private readonly maxTimestampsPerClient: number;
  private readonly retentionWindowMs: number;
  private readonly clients = new Map<string, ClientHistory>();

  constructor(config: BehaviorConfig = {}) {
    this.enabled = config.enabled ?? true;
    this.windowMs = config.windowMs ?? DEFAULT_WINDOW_MS;
    this.burstWindowMs = config.burstWindowMs ?? DEFAULT_BURST_WINDOW_MS;
    this.suspicionThreshold = config.suspicionThreshold ?? DEFAULT_SUSPICION_THRESHOLD;
    this.highVelocityThreshold =
      config.highVelocityThreshold ?? DEFAULT_HIGH_VELOCITY_THRESHOLD;
    this.pathEnumerationThreshold =
      config.pathEnumerationThreshold ?? DEFAULT_PATH_ENUMERATION_THRESHOLD;
    this.burstThreshold = config.burstThreshold ?? DEFAULT_BURST_THRESHOLD;
    this.checkHeaders = config.checkHeaders ?? true;
    this.maxTrackedClients = config.maxTrackedClients ?? DEFAULT_MAX_TRACKED_CLIENTS;
    this.maxPathsPerClient = config.maxPathsPerClient ?? DEFAULT_MAX_PATHS_PER_CLIENT;

    if (!Number.isFinite(this.windowMs) || this.windowMs <= 0) {
      throw new RangeError("behavior.windowMs must be a positive finite number.");
    }
    if (!Number.isFinite(this.burstWindowMs) || this.burstWindowMs <= 0) {
      throw new RangeError("behavior.burstWindowMs must be a positive finite number.");
    }
    if (!Number.isInteger(this.maxTrackedClients) || this.maxTrackedClients < 1) {
      throw new RangeError("behavior.maxTrackedClients must be a positive integer.");
    }
    if (!Number.isInteger(this.maxPathsPerClient) || this.maxPathsPerClient < 1) {
      throw new RangeError("behavior.maxPathsPerClient must be a positive integer.");
    }

    this.retentionWindowMs = Math.max(this.windowMs, this.burstWindowMs);
    this.maxTimestampsPerClient = Math.max(
      this.highVelocityThreshold,
      this.burstThreshold,
      10
    ) + 50;
  }

  analyze(context: RequestContext): BehaviorAnalysisResult {
    if (!this.enabled) {
      return {
        suspicious: false,
        score: 0,
        threshold: this.suspicionThreshold,
        signals: [],
        recentRequestCount: 0,
        uniquePathsInWindow: 0
      };
    }

    const signals: BehaviorSignal[] = [];
    const now = context.timestamp;

    if (this.checkHeaders) {
      this.analyzeHeaders(context, signals);
    }

    let recentRequestCount = 1;
    let uniquePathsInWindow = 1;

    if (context.ip) {
      const history = this.recordAndPruneClient(context.ip, context.path, now);
      const windowCutoff = now - this.windowMs;
      const burstCutoff = now - this.burstWindowMs;

      let countInWindow = 0;
      let countInBurst = 0;
      for (const ts of history.timestamps) {
        if (ts > windowCutoff) {
          countInWindow += 1;
        }
        if (ts > burstCutoff) {
          countInBurst += 1;
        }
      }

      recentRequestCount = countInWindow;
      uniquePathsInWindow = history.paths.size;

      if (countInBurst >= this.burstThreshold) {
        signals.push({
          code: "burst-traffic",
          score: 35,
          detail: `${countInBurst} requests within ${this.burstWindowMs}ms (threshold: ${this.burstThreshold}).`
        });
      }

      if (countInWindow >= this.highVelocityThreshold) {
        signals.push({
          code: "high-velocity",
          score: 35,
          detail: `${countInWindow} requests within ${this.windowMs}ms (threshold: ${this.highVelocityThreshold}).`
        });
      }

      if (uniquePathsInWindow >= this.pathEnumerationThreshold) {
        signals.push({
          code: "path-enumeration",
          score: 30,
          detail: `${uniquePathsInWindow} distinct paths accessed within ${this.windowMs}ms (threshold: ${this.pathEnumerationThreshold}).`
        });
      }
    }

    const score = Math.min(
      100,
      signals.reduce((total, signal) => total + signal.score, 0)
    );

    return {
      suspicious: score >= this.suspicionThreshold,
      score,
      threshold: this.suspicionThreshold,
      signals,
      recentRequestCount,
      uniquePathsInWindow
    };
  }

  reset(ip?: string): void {
    if (ip === undefined) {
      this.clients.clear();
    } else {
      this.clients.delete(ip);
    }
  }

  clear(): void {
    this.clients.clear();
  }

  get trackedClientCount(): number {
    return this.clients.size;
  }

  private analyzeHeaders(context: RequestContext, signals: BehaviorSignal[]): void {
    const userAgent = (context.userAgent ?? "").trim();
    const accept = getHeaderValue(context.headers, "accept");
    const acceptLanguage = getHeaderValue(context.headers, "accept-language");
    const secFetchMode = getHeaderValue(context.headers, "sec-fetch-mode");

    if (!userAgent) {
      signals.push({
        code: "missing-user-agent",
        score: 35,
        detail: "Request omitted the User-Agent header."
      });
    } else if (userAgent.length < 10) {
      signals.push({
        code: "truncated-user-agent",
        score: 20,
        detail: "User-Agent header is unusually short."
      });
    }

    if (!accept || !accept.trim()) {
      signals.push({
        code: "missing-accept-header",
        score: 15,
        detail: "Request omitted the Accept header."
      });
    }

    if (!acceptLanguage || !acceptLanguage.trim()) {
      signals.push({
        code: "missing-accept-language",
        score: 10,
        detail: "Request omitted the Accept-Language header."
      });
    }

    // Modern browsers claiming Mozilla/5.0 typically send Accept, Accept-Language,
    // or Sec-Fetch-* metadata. Missing all three is a common crude-spoofing signal.
    const claimsBrowser = /^mozilla\/5\.0/i.test(userAgent);
    if (claimsBrowser && !accept && !acceptLanguage && !secFetchMode) {
      signals.push({
        code: "header-anomaly",
        score: 20,
        detail: "Browser-like User-Agent is missing Accept, Accept-Language, and Sec-Fetch-Mode headers."
      });
    }
  }

  private recordAndPruneClient(ip: string, rawPath: string, now: number): ClientHistory {
    let history = this.clients.get(ip);

    if (!history) {
      if (this.clients.size >= this.maxTrackedClients) {
        this.pruneStaleClients(now);
      }
      while (this.clients.size >= this.maxTrackedClients) {
        const oldestKey = this.clients.keys().next().value;
        if (oldestKey === undefined) {
          break;
        }
        this.clients.delete(oldestKey);
      }
      history = {
        timestamps: [],
        paths: new Map<string, number>(),
        lastSeen: now
      };
    } else {
      // Move entry to end to maintain LRU ordering.
      this.clients.delete(ip);
    }

    const retentionCutoff = now - this.retentionWindowMs;
    const windowCutoff = now - this.windowMs;

    history.timestamps = history.timestamps.filter((ts) => ts > retentionCutoff);
    history.timestamps.push(now);
    if (history.timestamps.length > this.maxTimestampsPerClient) {
      history.timestamps = history.timestamps.slice(
        history.timestamps.length - this.maxTimestampsPerClient
      );
    }

    for (const [pathKey, seenAt] of history.paths) {
      if (seenAt <= windowCutoff) {
        history.paths.delete(pathKey);
      }
    }

    const pathKey = normalizePathKey(rawPath);
    if (history.paths.has(pathKey)) {
      history.paths.delete(pathKey);
    } else if (history.paths.size >= this.maxPathsPerClient) {
      const oldestPath = history.paths.keys().next().value;
      if (oldestPath !== undefined) {
        history.paths.delete(oldestPath);
      }
    }
    history.paths.set(pathKey, now);
    history.lastSeen = now;

    this.clients.set(ip, history);
    return history;
  }

  private pruneStaleClients(now: number): void {
    const cutoff = now - this.retentionWindowMs;
    for (const [ip, history] of this.clients) {
      if (history.lastSeen <= cutoff) {
        this.clients.delete(ip);
      }
    }
  }
}
