import type {
  LogLevel,
  LoggerConfig,
  ShieldLogEvent,
  ShieldLogger
} from "../types/index.js";

const LEVEL_WEIGHT: Readonly<Record<LogLevel, number>> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 100
};

/**
 * Strips ASCII control characters (including CR/LF) and caps length to
 * prevent log-injection / forged multi-line log entries.
 */
export function sanitizeLogValue(value: string, maxLength: number = 200): string {
  const truncated = value.length > maxLength ? value.slice(0, maxLength) : value;
  // eslint-disable-next-line no-control-regex
  return truncated.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
}

function defaultSink(event: ShieldLogEvent): void {
  const line = JSON.stringify(event);
  if (event.level === "error") {
    console.error(line);
  } else if (event.level === "warn") {
    console.warn(line);
  } else {
    console.info(line);
  }
}

export function createLogger(config: LoggerConfig = {}): ShieldLogger {
  const enabled = config.enabled ?? true;
  const minLevel = config.level ?? "info";
  const logAllowed = config.logAllowed ?? false;
  const includeUserAgent = config.includeUserAgent ?? true;
  const maxUserAgentLength = config.maxUserAgentLength ?? 200;
  const sink = config.sink ?? defaultSink;

  return {
    log(event: ShieldLogEvent): void {
      if (!enabled) {
        return;
      }
      if (event.event === "request-allowed" && !logAllowed) {
        return;
      }
      if (LEVEL_WEIGHT[event.level] < LEVEL_WEIGHT[minLevel]) {
        return;
      }

      const sanitized: ShieldLogEvent = {
        ...event,
        ip: sanitizeLogValue(event.ip, 64),
        method: sanitizeLogValue(event.method, 16),
        path: sanitizeLogValue(event.path, 256),
        reason: sanitizeLogValue(event.reason, 300),
        rule: sanitizeLogValue(event.rule, 64),
        ...(includeUserAgent && event.userAgent !== undefined
          ? { userAgent: sanitizeLogValue(event.userAgent, maxUserAgentLength) }
          : { userAgent: undefined })
      };

      if (sanitized.userAgent === undefined) {
        const { userAgent: _omitted, ...withoutUa } = sanitized;
        sink(withoutUa);
        return;
      }

      sink(sanitized);
    }
  };
}
