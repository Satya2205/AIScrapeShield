# AIScrapeShield

**AIScrapeShield** is a lightweight, zero-dependency TypeScript and Node.js security package for controlling automated crawler access and defending websites and APIs against known AI crawlers and unauthorized automated data scraping.

> **Important Security Reality Check:** No software library can guarantee **100% scraping prevention**.
> - `User-Agent` headers are self-reported and trivial to spoof.
> - `robots.txt` is voluntary — well-behaved crawlers follow it, malicious scrapers ignore it.
> - Public web pages and JSON responses can still be fetched by headless browsers or rotating residential proxies.
>
> AIScrapeShield implements **layered defense-in-depth**: it controls compliant AI crawlers, blocks crude automated scrapers, detects suspicious request behavior, enforces IP rules and rate limits, and provides structured observability so you can see and govern automated traffic.

---

## Table of Contents

1. [What Is AIScrapeShield?](#what-is-aiscrapeshield)
2. [Features](#features)
3. [Requirements & Compatibility](#requirements--compatibility)
4. [Installation](#installation)
5. [Quick Start](#quick-start)
6. [Operating Modes](#operating-modes)
7. [Architecture & Request Flow](#architecture--request-flow)
8. [Complete Middleware API Reference](#complete-middleware-api-reference)
   - [Top-Level Options (`aiScrapeShield`)](#top-level-options-aiscrapeshield)
   - [Behavioral Detection Options (`behavior`)](#behavioral-detection-options-behavior)
   - [Rate Limiting Options (`rateLimit`)](#rate-limiting-options-ratelimit)
   - [IP Filter Options (`ipFilter`)](#ip-filter-options-ipfilter)
   - [Logger Options (`logger`)](#logger-options-logger)
   - [Response Options (`response`)](#response-options-response)
9. [Detailed Usage Examples](#detailed-usage-examples)
   - [Production Express Setup](#1-production-express-setup)
   - [JSON REST API Configuration](#2-json-rest-api-configuration)
   - [Serving `robots.txt`](#3-serving-robotstxt)
   - [Blocking AI Assistants vs AI Training Crawlers](#4-blocking-ai-assistants-vs-ai-training-crawlers)
   - [Allowing Specific Bots Safely](#5-allowing-specific-bots-safely)
   - [Custom Bot Signatures (`customBots`)](#6-custom-bot-signatures-custombots)
   - [Custom Policy Rules (`customPolicies`)](#7-custom-policy-rules-custompolicies)
   - [IP Allowlists, Denylists, and CIDR Rules](#8-ip-allowlists-denylists-and-cidr-rules)
   - [Distributed Rate Limiting (Redis Adapter Example)](#9-distributed-rate-limiting-redis-adapter-example)
   - [Structured Logging & `onDecision` Hook](#10-structured-logging--ondecision-hook)
   - [Custom Block & Rate-Limit Responses](#11-custom-block--rate-limit-responses)
   - [Fail-Open vs Fail-Closed Error Handling](#12-fail-open-vs-fail-closed-error-handling)
10. [Standalone Module Usage (Without Express)](#standalone-module-usage-without-express)
11. [Built-In Bot Signature Catalog (56 Signatures)](#built-in-bot-signature-catalog-56-signatures)
12. [HTTP Responses & Headers](#http-responses--headers)
13. [Security Deep Dive & Threat Model](#security-deep-dive--threat-model)
14. [Testing & Verification Guide](#testing--verification-guide)
15. [Troubleshooting & FAQ](#troubleshooting--faq)
16. [Project Structure](#project-structure)
17. [Development & Publishing to NPM](#development--publishing-to-npm)
18. [License](#license)

---

## What Is AIScrapeShield?

### Definition

AIScrapeShield is a modular **request inspection and policy-enforcement middleware** (plus a suite of framework-agnostic utilities) that sits in front of your Node.js / Express routes and evaluates every incoming HTTP request through four decoupled stages:

1. **Detection** — Identifies what the client *claims* to be (`BotDetector`) and how it *behaves* (`BehaviorDetector`).
2. **Protection** — Checks network identity (`IpFilter`) and request quota (`RateLimiter`).
3. **Policy Evaluation** — Combines all signals into a single explicit decision (`ALLOW`, `BLOCK`, or `RATE LIMIT`) using `PolicyEngine`.
4. **Enforcement & Observability** — Logs the event safely, attaches rate-limit headers, invokes your `onDecision` callback, and either passes the request to your route (`next()`) or returns `403 Forbidden` / `429 Too Many Requests`.

### Who It Is For

- **Blog, docs, and content site owners** who want to opt out of AI model training crawlers (`GPTBot`, `ClaudeBot`, `Google-Extended`, `Bytespider`, `CCBot`, etc.) while keeping Google/Bing SEO intact.
- **SaaS and API developers** who want lightweight rate limiting, IP filtering, and scraping telemetry without pulling in heavy dependency trees.
- **Learners and teams** who want a clean, readable TypeScript codebase that separates detection, policy evaluation, storage, and middleware enforcement.

### What It Solves vs What It Does Not

| Can Handle Well | Cannot Guarantee Alone |
| --- | --- |
| Identifying & blocking compliant AI crawlers and HTTP scraping libraries | Stopping attackers who spoof browser `User-Agent` strings perfectly |
| Catching crude bots missing browser headers, bursting, or enumerating paths | Stopping stealth headless browsers running behind rotating residential proxies |
| Enforcing IPv4/IPv6/CIDR allowlists and denylists with dual-stack normalization | Enforcing `robots.txt` on uncooperative scrapers |
| Rate limiting per IP or custom key (with pluggable Redis support) | Protecting secrets that should be behind authentication or paywalls |
| Emitting clean, injection-safe JSON logs and RFC 9309 `robots.txt` rules | Replacing a full edge WAF / CDN bot-management platform |

---

## Features

- **Zero runtime dependencies** — minimal supply-chain surface and fast installs.
- **56 built-in bot signatures** across 5 categories: `ai-crawler` (24), `ai-assistant` (4), `scraper` (16), `headless` (5), and `search-engine` (7).
- **SEO-safe defaults** — blocks AI training crawlers and known scrapers while allowing search engines (`Googlebot`, `Bingbot`, `Applebot`, etc.) and user-triggered live AI fetchers unless you opt in to blocking them.
- **Behavioral scraping detection** — combines header anomaly checks with sliding-window burst, high-velocity, and path-enumeration tracking using bounded LRU memory.
- **Pluggable rate limiter** — ships with a bounded in-memory `MemoryStore` and a sync/async `RateLimitStore` interface designed for Redis in multi-instance deployments.
- **Hardened IP filter** — supports IPv4, IPv6, CIDR notation, bracketed IPv6, zone IDs, and automatic IPv4-mapped IPv6 normalization (`::ffff:192.0.2.1` → `192.0.2.1`).
- **Three operating modes** — `enforce`, `monitor`, and `disabled`.
- **Safe `robots.txt` generator** — validates directives against CRLF/control-character injection and unsafe sitemap URL schemes.
- **Safe structured logger** — strips ASCII control characters and truncates attacker-controlled fields to prevent log injection.
- **Dual ESM + CommonJS build** — works seamlessly with both `import` and `require()`, complete with TypeScript `.d.ts` declarations and source maps.

---

## Requirements & Compatibility

- **Published package runtime:** Node.js `>= 18.0.0`
- **Local development with Vitest 5:** Node.js `>= 22.12.0` (or `>= 24.0.0` / `>= 26.0.0`)
- **Express:** optional peer dependency supporting `>= 4.18.0 < 6.0.0` (Express 4 and Express 5)
- **Module formats:** ES Modules (`import`) and CommonJS (`require`)
- **Standalone usage:** works with zero frameworks if you only import `BotDetector`, `BehaviorDetector`, `IpFilter`, `RateLimiter`, `PolicyEngine`, `createLogger`, or `generateRobotsTxt`.

---

## Installation

### From NPM (Once Published)

```bash
npm install aiscrapeshield
```

Other package managers:

```bash
yarn add aiscrapeshield
pnpm add aiscrapeshield
```

### From a Local Directory (Before Publishing)

Useful when testing inside another Express project on your machine:

```bash
npm install C:\Users\satya\Desktop\LameCodingProjects\aiscrapeshield
```

### From GitHub

```bash
npm install github:your-username/aiscrapeshield
```

> **Note:** `express` is declared as an **optional `peerDependency`**. Your application keeps its own copy of Express — AIScrapeShield never bundles a duplicate Express installation.

---

## Quick Start

### TypeScript / ESM (`import`)

```typescript
import express from "express";
import { aiScrapeShield } from "aiscrapeshield";

const app = express();

app.use(
  aiScrapeShield({
    mode: "enforce",
    blockAI: true,
    blockScrapers: true,
    rateLimit: {
      windowMs: 60_000,
      maxRequests: 100
    }
  })
);

app.get("/", (_req, res) => {
  res.send("Protected content");
});

app.listen(3000, () => {
  console.log("Server listening on http://localhost:3000");
});
```

### CommonJS (`require`)

```javascript
const express = require("express");
const { aiScrapeShield } = require("aiscrapeshield");

const app = express();

app.use(
  aiScrapeShield({
    mode: "enforce",
    blockAI: true,
    blockScrapers: true,
    rateLimit: {
      windowMs: 60_000,
      maxRequests: 100
    }
  })
);

app.get("/", (_req, res) => {
  res.send("Protected content");
});

app.listen(3000);
```

### Try the Included Demo Server

This repository includes a runnable Express demo in [`examples/demo.mjs`](examples/demo.mjs):

```powershell
# Default: enforce mode (max 5 requests per 30 seconds)
node examples/demo.mjs

# Monitor mode (detect and log without blocking)
$env:SHIELD_MODE = "monitor"; node examples/demo.mjs

# Disabled mode (skip all checks)
$env:SHIELD_MODE = "disabled"; node examples/demo.mjs

# Custom port
$env:PORT = "4000"; node examples/demo.mjs
```

---

## Operating Modes

AIScrapeShield supports three explicit modes:

| Mode | Behavior | Logs Emitted | `decision.wouldEnforce` | `decision.enforced` |
| --- | --- | --- | --- | --- |
| `"enforce"` *(default)* | Blocks disallowed bots/behavior (`403`) and over-limit traffic (`429`). | Yes | `true` for blocked/limited | `true` for blocked/limited |
| `"monitor"` | Allows **every** request through while running all detectors, policy checks, and rate-limit counters. | Yes | `true` for what *would* be blocked | `false` |
| `"disabled"` | Returns immediately and calls `next()`. Zero detection, tracking, or rate-limit overhead. | No | `false` | `false` |

### Recommended Production Rollout

1. **Start in `mode: "monitor"`** for a few days. Inspect the JSON logs for unexpected false positives (for example, internal monitoring tools, payment webhooks, or legitimate API SDKs).
2. Add safe exceptions to `excludePaths`, `ipFilter.allowlist`, `allowedBots`, or `customPolicies`. If you protect a JSON REST API, consider setting `behavior: { checkHeaders: false }`.
3. **Switch to `mode: "enforce"`** once logs look clean.

---

## Architecture & Request Flow

```text
Incoming HTTP Request
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│  aiScrapeShield Middleware (src/middleware/)             │
│  • Exits immediately if mode === "disabled"              │
│  • Exits immediately if path matches excludePaths        │
│  • Builds normalized RequestContext (safe IP + headers)  │
└───────────────────────────┬──────────────────────────────┘
                            │
                            ▼
┌──────────────────────────────────────────────────────────┐
│  IpFilter (src/protection/ip-filter.ts)                  │
│  • Normalizes IPv4, IPv6, zones, ::ffff: IPv4-mapped     │
│  • Evaluates denylist > allowlist > neutral              │
└───────────────────────────┬──────────────────────────────┘
                            │
                            ▼
┌──────────────────────────────────────────────────────────┐
│  BotDetector (src/detectors/bot-detector.ts)             │
│  • Runs customBots first (patterns + custom matchers)    │
│  • Runs built-in signatures (linear-time substring)      │
└───────────────────────────┬──────────────────────────────┘
                            │
             (allowlisted / denylisted IPs skip tracking
              so blocked flooders cannot evict real users)
                            │
            ┌───────────────┴───────────────┐
            ▼                               ▼
┌───────────────────────────┐   ┌──────────────────────────┐
│ BehaviorDetector          │   │ RateLimiter              │
│ • Header anomalies        │   │ • RateLimitStore         │
│ • Burst & velocity        │   │   (MemoryStore / Redis)  │
│ • Path enumeration        │   │ • Remaining & Reset      │
└─────────────┬─────────────┘   └─────────────┬────────────┘
              └───────────────┬───────────────┘
                              ▼
┌──────────────────────────────────────────────────────────┐
│  PolicyEngine (src/policies/policy-engine.ts)            │
│  • Combines all signals into PolicyDecision              │
│  • Applies enforce vs monitor mode                       │
└───────────────────────────┬──────────────────────────────┘
                            │
        ┌───────────────────┼───────────────────┐
        ▼                   ▼                   ▼
   ALLOW (next())     BLOCK (403)       RATE LIMIT (429)
                            │
                            ▼
     Logger (utils/logger.ts) + onDecision callback
     + RateLimit-* / Retry-After response headers
```

### Exact Policy Evaluation Order

Rules are evaluated strictly top-to-bottom. The first matching rule decides the outcome:

1. **`mode === "disabled"`** → `allow` (`rule: "mode-disabled"`)
2. **IP denylist** → `block` (`403`, `rule: "ip-denylist"`) — takes precedence over allowlist as a fail-safe against overly broad allowlist CIDRs like `10.0.0.0/8`.
3. **IP allowlist** → `allow` (`200`, `rule: "ip-allowlist"`) — bypasses bot, behavior, and rate-limit checks.
4. **`customPolicies`** — executed in array order; first policy returning a `PolicyAction` or `PolicyDecision` (anything other than `null` / `undefined`) wins.
5. **Bot category rules** — skipped if the matched bot ID or name appears in `allowedBots`:
   - `ai-crawler` (if `blockAI: true`) → `block` (`403`, `rule: "ai-crawler"`)
   - `ai-assistant` (if `blockAIAssistants: true`) → `block` (`403`, `rule: "ai-assistant"`)
   - `scraper` (if `blockScrapers: true`) → `block` (`403`, `rule: "scraper"`)
   - `headless` (if `blockHeadless: true`) → `block` (`403`, `rule: "headless-browser"`)
   - `search-engine` (if `blockSearchEngines: true`) → `block` (`403`, `rule: "search-engine"`)
   - `custom` → `block` (`403`, `rule: "custom-bot"`)
6. **Behavioral analysis** — skipped if the bot matched `allowedBots`. If `blockSuspiciousBehavior: true` and `behavior.suspicious` is `true` → `block` (`403`, `rule: "behavior-suspicious"`).
7. **Rate limit** — **still runs even for `allowedBots`** so an attacker spoofing `Googlebot` or `PerplexityBot` cannot flood your server. If exceeded → `rate-limit` (`429`, `rule: "rate-limit"`).
8. **Allowed bot or default allow** → `allow` (`200`, `rule: "allowed-bot"` or `"default-allow"`).

---

## Complete Middleware API Reference

### Top-Level Options (`aiScrapeShield`)

```typescript
aiScrapeShield(options?: AIScrapeShieldOptions): ShieldMiddleware
```

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `mode` | `"monitor" \| "enforce" \| "disabled"` | `"enforce"` | Operating mode. |
| `blockAI` | `boolean` | `true` | Block `ai-crawler` signatures (`GPTBot`, `ClaudeBot`, `Google-Extended`, `Bytespider`, etc.). |
| `blockAIAssistants` | `boolean` | `false` | Block user-initiated live AI fetchers (`ChatGPT-User`, `Claude-User`, `Perplexity-User`, `Meta-ExternalFetcher`). |
| `blockScrapers` | `boolean` | `true` | Block known scraping frameworks and CLI/HTTP libraries (`Scrapy`, `python-requests`, `curl/`, `Wget/`, `axios/`, etc.). |
| `blockHeadless` | `boolean` | `false` | Block headless browser UAs (`HeadlessChrome`, `PhantomJS`, `Playwright`, `Puppeteer`, `Selenium`). |
| `blockSearchEngines` | `boolean` | `false` | Block search-engine crawlers (`Googlebot`, `Bingbot`, `DuckDuckBot`, `Applebot`, `YandexBot`, `Baiduspider`, `Slurp`). |
| `blockSuspiciousBehavior` | `boolean` | `true` | Block requests whose behavioral score meets or exceeds `behavior.suspicionThreshold`. |
| `customBots` | `readonly CustomBotSignature[]` | `[]` | Custom bot rules evaluated **before** built-in signatures (can add new bots or override built-ins). |
| `allowedBots` | `readonly string[]` | `[]` | Signature IDs or names (case-insensitive) exempt from bot & behavior blocking. Still subject to rate limits. |
| `customPolicies` | `readonly CustomPolicyRule[]` | `[]` | Custom policy functions evaluated before built-in bot, behavior, and rate-limit checks. |
| `behavior` | `BehaviorConfig \| false` | `{ enabled: true, ... }` | Configure behavioral analysis, or pass `false` to disable it. |
| `rateLimit` | `Partial<RateLimitConfig> \| false` | `{ windowMs: 60000, maxRequests: 100 }` | Configure rate limiting, or pass `false` to disable it. |
| `ipFilter` | `IpFilterConfig` | `{}` | Configure IPv4, IPv6, and CIDR `allowlist` / `denylist`. |
| `trustProxy` | `boolean` | `false` | When `false`, reads `req.socket.remoteAddress` (safe against spoofed `X-Forwarded-For`). Set `true` only behind a trusted reverse proxy with Express `app.set("trust proxy", ...)`. |
| `getClientIp` | `(req: ShieldRequest) => string` | `undefined` | Custom IP extractor overriding `trustProxy` (still passed through `normalizeIp`). |
| `excludePaths` | `readonly (string \| RegExp)[]` | `[]` | Paths to skip completely. Supports exact paths (`"/health"`), trailing-wildcard prefixes (`"/assets/*"`), and `RegExp` (stateful `g`/`y` flags are stripped automatically). |
| `logger` | `ShieldLogger \| LoggerConfig \| false` | `createLogger()` | Custom logger instance, config object, or `false` to silence all logs. |
| `response` | `BlockResponseConfig` | `{ statusCode: 403, format: "json", ... }` | Customize HTTP status code, format (`"json"` or `"text"`), and messages. |
| `onDecision` | `(decision: PolicyDecision, input: PolicyInput) => void` | `undefined` | Callback invoked on every evaluated request (useful for Prometheus metrics, Sentry, or custom alerting). |
| `failOpen` | `boolean` | `true` | If an internal error occurs (e.g., Redis goes down), log it and call `next()`. Set `false` to fail closed via `next(error)`. |
| `maxUserAgentLength` | `number` | `512` | Maximum number of characters inspected from `User-Agent` (integer `>= 16`). |
| `now` | `() => number` | `Date.now` | Injectable clock function for deterministic testing. |

### Behavioral Detection Options (`behavior`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `boolean` | `true` | Enable or disable behavioral analysis. |
| `windowMs` | `number` | `60_000` | Sliding window duration in ms for velocity and path-enumeration checks. |
| `suspicionThreshold` | `number` | `50` | Score (0–100) at which a request is flagged `suspicious: true`. |
| `highVelocityThreshold` | `number` | `30` | Requests within `windowMs` that trigger `high-velocity` (+35). |
| `pathEnumerationThreshold` | `number` | `15` | Distinct normalized paths (query strings stripped) within `windowMs` that trigger `path-enumeration` (+30). |
| `burstWindowMs` | `number` | `2_000` | Short sliding window in ms for burst checks. |
| `burstThreshold` | `number` | `10` | Requests within `burstWindowMs` that trigger `burst-traffic` (+35). |
| `checkHeaders` | `boolean` | `true` | Enable header anomaly checks. Set `false` for JSON REST APIs where SDKs omit `Accept-Language`. |
| `maxTrackedClients` | `number` | `10_000` | Maximum number of client IPs retained in memory (LRU eviction). |
| `maxPathsPerClient` | `number` | `100` | Maximum number of distinct paths stored per IP. |

#### Behavioral Scoring Weights

| Signal Code | Condition | Points |
| --- | --- | --- |
| `missing-user-agent` | `User-Agent` header missing or blank | `+35` |
| `truncated-user-agent` | `User-Agent` shorter than 10 characters | `+20` |
| `missing-accept-header` | `Accept` header missing or blank | `+15` |
| `missing-accept-language` | `Accept-Language` header missing or blank | `+10` |
| `header-anomaly` | `User-Agent` starts with `Mozilla/5.0` while missing `Accept`, `Accept-Language`, and `Sec-Fetch-Mode` | `+20` |
| `burst-traffic` | `>= burstThreshold` requests within `burstWindowMs` | `+35` |
| `high-velocity` | `>= highVelocityThreshold` requests within `windowMs` | `+35` |
| `path-enumeration` | `>= pathEnumerationThreshold` distinct paths within `windowMs` | `+30` |

*Total score is capped at `100`. A request is marked `suspicious` when `score >= suspicionThreshold` (default `50`).*

### Rate Limiting Options (`rateLimit`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `boolean` | `true` | Enable or disable rate limiting. |
| `windowMs` | `number` | `60_000` | Rate-limit window length in milliseconds (must be `> 0`). |
| `maxRequests` | `number` | `100` | Maximum allowed requests per key per window (integer `>= 0`). |
| `keyGenerator` | `(context: RequestContext) => string` | `(ctx) => ctx.ip \|\| "unknown"` | Derives the bucket key (e.g., IP, API key, user ID, or `${ip}:${path}`). |
| `store` | `RateLimitStore` | `new MemoryStore()` | Storage backend implementing `increment`, `reset`, and `clear`. |
| `standardHeaders` | `boolean` | `true` | Emit `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, and `Retry-After` (on enforced `429`). |

### IP Filter Options (`ipFilter`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `allowlist` | `readonly string[]` | `[]` | IPv4, IPv6, or CIDR rules permitted to bypass bot/behavior/rate-limit checks. |
| `denylist` | `readonly string[]` | `[]` | IPv4, IPv6, or CIDR rules always blocked (`403`). Checked **before** `allowlist`. |

### Logger Options (`logger`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `boolean` | `true` | Enable or disable log output. |
| `level` | `"debug" \| "info" \| "warn" \| "error" \| "silent"` | `"info"` | Minimum severity emitted. |
| `logAllowed` | `boolean` | `false` | When `false`, skips normal `request-allowed` events to prevent log floods. |
| `sink` | `(event: ShieldLogEvent) => void` | JSON to `console.info/warn/error` | Custom destination for structured log objects. |
| `includeUserAgent` | `boolean` | `true` | Include sanitized `userAgent` in emitted log events. |
| `maxUserAgentLength` | `number` | `200` | Truncation limit for logged `userAgent` values. |

### Response Options (`response`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `statusCode` | `number` | `403` | HTTP status code returned for blocked requests (rate-limit always uses `429`). |
| `format` | `"json" \| "text"` | `"json"` | Body format for blocked and rate-limited responses. |
| `message` | `string` | `"Access denied by AIScrapeShield."` | Message returned for blocked requests. |
| `rateLimitMessage` | `string` | `"Too many requests. Please slow down."` | Message returned for `429` responses. |

---

## Detailed Usage Examples

### 1. Production Express Setup

```typescript
import express from "express";
import { aiScrapeShield, generateRobotsTxt } from "aiscrapeshield";

const app = express();

// Enable ONLY when running behind a trusted proxy (Cloudflare, Nginx, AWS ALB, Render, etc.)
app.set("trust proxy", 1);

// Mount /robots.txt BEFORE the middleware so compliant crawlers always get 200 OK
const robotsTxt = generateRobotsTxt({
  blockAI: true,
  blockAIAssistants: true,
  blockScrapers: true,
  sitemaps: ["https://yourdomain.com/sitemap.xml"]
});

app.get("/robots.txt", (_req, res) => {
  res.type("text/plain").send(robotsTxt);
});

app.use(
  aiScrapeShield({
    mode: process.env.NODE_ENV === "production" ? "enforce" : "monitor",
    trustProxy: true,

    blockAI: true,
    blockAIAssistants: false,
    blockScrapers: true,
    blockHeadless: false,
    blockSearchEngines: false,

    excludePaths: ["/health", "/robots.txt", "/assets/*", "/webhooks/*"],

    ipFilter: {
      allowlist: ["203.0.113.10"],      // Example: internal monitoring server
      denylist: ["198.51.100.0/24"]     // Example: abusive network range
    },

    rateLimit: {
      windowMs: 60_000,
      maxRequests: 100
    },

    behavior: {
      windowMs: 60_000,
      suspicionThreshold: 50,
      highVelocityThreshold: 30,
      pathEnumerationThreshold: 15,
      burstWindowMs: 2_000,
      burstThreshold: 10
    },

    logger: {
      level: "warn",
      sink: (event) => console.log(JSON.stringify(event))
    },

    failOpen: true
  })
);

app.get("/health", (_req, res) => res.send("ok"));
app.get("/", (_req, res) => res.send("Protected website"));

app.listen(3000);
```

### 2. JSON REST API Configuration

Legitimate API clients (mobile apps, SDKs, server-to-server callers) often omit `Accept-Language` and may legitimately use `axios/`, `undici`, or `Go-http-client`. Disable header heuristics (and optionally `blockScrapers`) so you protect the API without false positives:

```typescript
import express from "express";
import { aiScrapeShield } from "aiscrapeshield";

const app = express();

app.use(
  "/api",
  aiScrapeShield({
    mode: "enforce",
    blockAI: true,
    blockScrapers: false, // Allow legitimate SDK HTTP clients on API routes
    behavior: {
      checkHeaders: false,        // Do not penalize missing Accept-Language
      highVelocityThreshold: 60,  // Tune for expected API throughput
      burstThreshold: 20,
      pathEnumerationThreshold: 25
    },
    rateLimit: {
      windowMs: 60_000,
      maxRequests: 120,
      keyGenerator: (ctx) => {
        const apiKey = ctx.headers["x-api-key"];
        if (typeof apiKey === "string" && apiKey.trim()) {
          return `key:${apiKey.trim()}`;
        }
        return `ip:${ctx.ip || "unknown"}`;
      }
    }
  })
);
```

### 3. Serving `robots.txt`

`generateRobotsTxt(options)` creates an RFC 9309-compatible policy file with an automatic reminder comment that `robots.txt` is voluntary:

```typescript
import { generateRobotsTxt } from "aiscrapeshield";

const robotsTxt = generateRobotsTxt({
  blockAI: true,
  blockAIAssistants: false,
  blockScrapers: true,
  blockAll: false,
  allowedBots: ["PerplexityBot"],
  allowPaths: ["/public/"],
  disallowPaths: ["/"],
  additionalBots: ["MyCustomUnwantedBot"],
  crawlDelay: 5,
  sitemaps: ["https://example.com/sitemap.xml"],
  includeComment: true,
  customRules: [
    {
      userAgent: "PartnerBot",
      allow: ["/api/feed/"],
      disallow: ["/admin/"],
      crawlDelay: 2
    }
  ]
});
```

Example output (truncated):

```text
# Generated by AIScrapeShield
# Note: robots.txt is voluntary and cannot stop uncooperative scrapers.

User-agent: PerplexityBot
Allow: /

User-agent: GPTBot
User-agent: OAI-SearchBot
User-agent: ClaudeBot
...
User-agent: MyCustomUnwantedBot
Allow: /public/
Disallow: /
Crawl-delay: 5

User-agent: PartnerBot
Allow: /api/feed/
Disallow: /admin/
Crawl-delay: 2

Sitemap: https://example.com/sitemap.xml
```

**Built-in validation:** throws an error if any `userAgent`, `path`, or `sitemap` contains CR/LF/null control characters, if a path does not start with `/`, if a sitemap URL does not start with `http://` or `https://`, or if `crawlDelay` is negative or non-finite.

### 4. Blocking AI Assistants vs AI Training Crawlers

AIScrapeShield separates two distinct categories of AI traffic:

- **`ai-crawler`** (`blockAI: true` by default): automated background crawlers such as `GPTBot`, `ClaudeBot`, `Google-Extended`, `Bytespider`, `PerplexityBot`, `CCBot`, and `Applebot-Extended`.
- **`ai-assistant`** (`blockAIAssistants: false` by default): user-triggered live fetches such as `ChatGPT-User`, `Claude-User`, `Perplexity-User`, and `Meta-ExternalFetcher` when a real human asks an AI assistant to open your link.

To block **both** categories:

```typescript
aiScrapeShield({
  blockAI: true,
  blockAIAssistants: true
});
```

And mirror that in `robots.txt`:

```typescript
generateRobotsTxt({
  blockAI: true,
  blockAIAssistants: true
});
```

### 5. Allowing Specific Bots Safely

To permit a specific AI crawler or scraper (by signature ID or display name, case-insensitive) while still protecting your server from floods:

```typescript
aiScrapeShield({
  blockAI: true,
  allowedBots: ["PerplexityBot", "oai-searchbot"],
  rateLimit: {
    windowMs: 60_000,
    maxRequests: 30
  }
});
```

`allowedBots` bypasses bot blocking and behavioral header blocking, **but still enforces rate limits**. That prevents an attacker from spoofing `User-Agent: PerplexityBot/1.0` to flood your origin.

### 6. Custom Bot Signatures (`customBots`)

Add new bots or override built-in classifications without waiting for a new package release. Custom rules run **before** built-in signatures:

```typescript
aiScrapeShield({
  customBots: [
    // Plain lowercase substring matching (linear-time, immune to ReDoS)
    {
      id: "acme-ai",
      name: "AcmeAIBot",
      category: "ai-crawler",
      patterns: ["acmeaibot", "acme-crawler"],
      operator: "Acme Corp"
    },
    // Custom matcher inspecting any field of RequestContext
    {
      id: "missing-app-header",
      name: "UnauthorizedScraperHeader",
      category: "custom",
      matcher: (ctx) => ctx.headers["x-scraper-tool"] === "true"
    },
    // Override an existing built-in signature
    {
      id: "my-gpt-label",
      name: "CustomGPTPolicy",
      category: "custom",
      patterns: ["gptbot"]
    }
  ]
});
```

### 7. Custom Policy Rules (`customPolicies`)

Custom policies run before built-in bot, behavior, and rate-limit checks. Return:
- `"allow"`, `"block"`, or `"rate-limit"` (shorthand),
- a full `PolicyDecision` object (to set custom status code or response headers), or
- `null` / `undefined` to fall through to the next rule.

```typescript
aiScrapeShield({
  customPolicies: [
    {
      name: "allow-authenticated-api",
      evaluate: (input) => {
        if (input.context.path.startsWith("/api/") && input.context.headers["authorization"]) {
          return "allow";
        }
        return null;
      }
    },
    {
      name: "strict-pricing-page",
      evaluate: (input) => {
        if (input.context.path === "/pricing" && input.behavior.score >= 30) {
          return {
            action: "block",
            statusCode: 403,
            rule: "custom-policy:strict-pricing-page",
            reason: "Elevated suspicion score on pricing page.",
            wouldEnforce: true,
            enforced: true,
            headers: { "Cache-Control": "no-store" }
          };
        }
        return null;
      }
    }
  ]
});
```

### 8. IP Allowlists, Denylists, and CIDR Rules

```typescript
aiScrapeShield({
  ipFilter: {
    allowlist: [
      "203.0.113.10",        // Exact IPv4
      "10.0.0.0/8",          // IPv4 CIDR
      "2001:db8::/32"        // IPv6 CIDR
    ],
    denylist: [
      "198.51.100.0/24",     // Also blocks ::ffff:198.51.100.x automatically
      "10.0.0.99",           // Wins over 10.0.0.0/8 (denylist > allowlist)
      "::ffff:192.0.2.0/120" // IPv4-mapped IPv6 CIDR also matches 192.0.2.x
    ]
  }
});
```

Malformed IP addresses, control characters (such as trailing `\n`), and out-of-range CIDR prefixes (`/33` for IPv4, `/129` for IPv6) throw immediately at startup so misconfigurations fail fast.

### 9. Distributed Rate Limiting (Redis Adapter Example)

The default `MemoryStore` keeps counters inside a single Node.js process. When running multiple containers, pods, or PM2 cluster workers, implement `RateLimitStore` using Redis:

```typescript
import { aiScrapeShield, type RateLimitStore } from "aiscrapeshield";

// Atomic increment + expiry Lua script (for ioredis / node-redis)
const INCR_WINDOW_SCRIPT = `
  local count = redis.call("INCR", KEYS[1])
  if count == 1 then
    redis.call("PEXPIRE", KEYS[1], ARGV[1])
  end
  local ttl = redis.call("PTTL", KEYS[1])
  return { count, ttl }
`;

function createRedisStore(redisClient: {
  eval(script: string, numKeys: number, key: string, windowMs: string): Promise<[number, number]>;
  del(key: string): Promise<unknown>;
}): RateLimitStore {
  return {
    async increment(key, windowMs, now = Date.now()) {
      const namespacedKey = `aiscrapeshield:rl:${key}`;
      const [count, ttl] = await redisClient.eval(
        INCR_WINDOW_SCRIPT,
        1,
        namespacedKey,
        String(windowMs)
      );
      const effectiveTtl = ttl > 0 ? ttl : windowMs;
      return { count, resetAt: now + effectiveTtl };
    },
    async reset(key) {
      await redisClient.del(`aiscrapeshield:rl:${key}`);
    },
    async clear() {
      // Avoid FLUSHDB in production; only clear scoped keys in tests if needed.
    }
  };
}

app.use(
  aiScrapeShield({
    rateLimit: {
      windowMs: 60_000,
      maxRequests: 100,
      store: createRedisStore(redis)
    }
  })
);
```

### 10. Structured Logging & `onDecision` Hook

```typescript
aiScrapeShield({
  logger: {
    enabled: true,
    level: "warn",           // "debug" | "info" | "warn" | "error" | "silent"
    logAllowed: false,       // Set true only for debugging
    includeUserAgent: true,  // Set false for stricter privacy compliance
    maxUserAgentLength: 200,
    sink: (event) => {
      // Example: forward to Pino, Winston, Datadog, or stdout
      process.stdout.write(`${JSON.stringify(event)}\n`);
    }
  },
  onDecision: (decision, input) => {
    if (decision.wouldEnforce) {
      metrics.increment("shield.blocked", {
        rule: decision.rule,
        enforced: String(decision.enforced),
        category: input.bot.category
      });
    }
  }
});
```

Example emitted log object:

```json
{
  "timestamp": "2026-12-27T07:12:02.951Z",
  "level": "warn",
  "mode": "enforce",
  "event": "request-blocked",
  "action": "block",
  "enforced": true,
  "rule": "ai-crawler",
  "reason": "Blocked AI crawler \"GPTBot\".",
  "ip": "203.0.113.10",
  "method": "GET",
  "path": "/articles/intro",
  "userAgent": "GPTBot/1.2",
  "bot": {
    "id": "gptbot",
    "name": "GPTBot",
    "category": "ai-crawler",
    "confidence": 0.9
  },
  "behaviorScore": 10,
  "rateLimit": {
    "current": 2,
    "limit": 100,
    "remaining": 98
  }
}
```

### 11. Custom Block & Rate-Limit Responses

```typescript
// Plain-text response
aiScrapeShield({
  response: {
    statusCode: 403,
    format: "text",
    message: "Automated crawling is not permitted on this site.",
    rateLimitMessage: "Rate limit exceeded. Retry later."
  }
});
```

### 12. Fail-Open vs Fail-Closed Error Handling

If an unexpected exception occurs inside the middleware (for example, your external Redis store disconnects):

- **`failOpen: true` *(default)*:** logs an `"error"` event and calls `next()`, keeping your site online.
- **`failOpen: false`:** logs an `"error"` event and calls `next(error)` so your Express error handler can return `503 Service Unavailable`.

```typescript
app.use(
  aiScrapeShield({
    failOpen: false,
    rateLimit: { store: redisStore }
  })
);

app.use((err, _req, res, _next) => {
  res.status(503).json({ error: "Security check temporarily unavailable." });
});
```

---

## Standalone Module Usage (Without Express)

Every core component is exported independently and works in CLI tools, Fastify/Koa/Hono adapters, Next.js route handlers, or worker scripts:

```typescript
import {
  BotDetector,
  detectBot,
  BehaviorDetector,
  IpFilter,
  normalizeIp,
  isValidIp,
  RateLimiter,
  MemoryStore,
  PolicyEngine,
  createLogger,
  sanitizeLogValue,
  generateRobotsTxt,
  DEFAULT_BOT_SIGNATURES,
  getSignaturesByCategory
} from "aiscrapeshield";

// 1. One-line bot detection
const result = detectBot("Mozilla/5.0 (compatible; GPTBot/1.2)");
// { isBot: true, isAI: true, category: "ai-crawler", signatureId: "gptbot", operator: "OpenAI", ... }

// 2. Reusable detector with custom signatures
const detector = new BotDetector({
  customBots: [{ id: "my-bot", name: "MyBot", category: "scraper", patterns: ["mybot/"] }]
});

// 3. List all AI crawler signatures
const aiCrawlers = getSignaturesByCategory("ai-crawler");
console.log(aiCrawlers.length); // 24

// 4. IP normalization & filtering
console.log(normalizeIp("::ffff:192.0.2.5")); // "192.0.2.5"
console.log(isValidIp("2001:db8::1"));        // true
const ipFilter = new IpFilter({ denylist: ["192.0.2.0/24"] });
console.log(ipFilter.check("::ffff:192.0.2.5")); // { status: "denylisted", ... }

// 5. Bounded in-memory store with optional unref() background cleanup
const store = new MemoryStore({ maxEntries: 50_000 });
store.startCleanup(60_000); // call store.stopCleanup() on graceful shutdown
const limiter = new RateLimiter({ windowMs: 60_000, maxRequests: 100, store });

// 6. Behavioral analysis
const behavior = new BehaviorDetector({ suspicionThreshold: 50 });

// 7. Policy evaluation
const policy = new PolicyEngine({ mode: "enforce", blockAI: true });

// 8. Safe log sanitization & logger
console.log(sanitizeLogValue("GPTBot\r\nFORGED", 50)); // "GPTBot FORGED"
const logger = createLogger({ level: "warn" });
```

---

## Built-In Bot Signature Catalog (56 Signatures)

All built-in patterns are lowercase plain substrings stored in a frozen (`Object.freeze`) array. More-specific tokens (such as `applebot-extended`) are ordered before less-specific tokens (`applebot`).

### AI Crawlers (`ai-crawler` — 24, blocked by default when `blockAI: true`)

| ID | Name | Operator | Pattern(s) | `robots.txt` Token |
| --- | --- | --- | --- | --- |
| `gptbot` | GPTBot | OpenAI | `gptbot` | `GPTBot` |
| `oai-searchbot` | OAI-SearchBot | OpenAI | `oai-searchbot` | `OAI-SearchBot` |
| `claudebot` | ClaudeBot | Anthropic | `claudebot` | `ClaudeBot` |
| `claude-web` | Claude-Web | Anthropic | `claude-web` | `Claude-Web` |
| `anthropic-ai` | anthropic-ai | Anthropic | `anthropic-ai` | `anthropic-ai` |
| `google-extended` | Google-Extended | Google | `google-extended` | `Google-Extended` |
| `googleother` | GoogleOther | Google | `googleother` | `GoogleOther` |
| `bytespider` | Bytespider | ByteDance | `bytespider` | `Bytespider` |
| `perplexitybot` | PerplexityBot | Perplexity | `perplexitybot` | `PerplexityBot` |
| `ccbot` | CCBot | Common Crawl | `ccbot` | `CCBot` |
| `amazonbot` | Amazonbot | Amazon | `amazonbot` | `Amazonbot` |
| `applebot-extended` | Applebot-Extended | Apple | `applebot-extended` | `Applebot-Extended` |
| `meta-externalagent` | Meta-ExternalAgent | Meta | `meta-externalagent` | `Meta-ExternalAgent` |
| `facebookbot` | FacebookBot | Meta | `facebookbot` | `FacebookBot` |
| `cohere-ai` | cohere-ai | Cohere | `cohere-ai` | `cohere-ai` |
| `diffbot` | Diffbot | Diffbot | `diffbot` | `Diffbot` |
| `imagesiftbot` | ImagesiftBot | Hive | `imagesiftbot` | `ImagesiftBot` |
| `omgilibot` | omgilibot | Webz.io | `omgilibot`, `omgili/` | `omgilibot` |
| `webzio-extended` | Webzio-Extended | Webz.io | `webzio-extended` | `Webzio-Extended` |
| `youbot` | YouBot | You.com | `youbot` | `YouBot` |
| `duckassistbot` | DuckAssistBot | DuckDuckGo | `duckassistbot` | `DuckAssistBot` |
| `ai2bot` | AI2Bot | Allen Institute for AI | `ai2bot` | `AI2Bot` |
| `timpibot` | Timpibot | Timpi | `timpibot` | `Timpibot` |
| `petalbot` | PetalBot | Huawei | `petalbot` | `PetalBot` |

### AI User-Triggered Fetchers (`ai-assistant` — 4, allowed by default)

| ID | Name | Operator | Pattern(s) | `robots.txt` Token |
| --- | --- | --- | --- | --- |
| `chatgpt-user` | ChatGPT-User | OpenAI | `chatgpt-user` | `ChatGPT-User` |
| `claude-user` | Claude-User | Anthropic | `claude-user` | `Claude-User` |
| `perplexity-user` | Perplexity-User | Perplexity | `perplexity-user` | `Perplexity-User` |
| `meta-externalfetcher` | Meta-ExternalFetcher | Meta | `meta-externalfetcher` | `Meta-ExternalFetcher` |

### Scrapers & Automated HTTP Clients (`scraper` — 16, blocked by default when `blockScrapers: true`)

| ID | Name | Pattern(s) | `robots.txt` Token |
| --- | --- | --- | --- |
| `scrapy` | Scrapy | `scrapy` | `Scrapy` |
| `python-requests` | python-requests | `python-requests` | `python-requests` |
| `python-urllib` | python-urllib | `python-urllib` | `Python-urllib` |
| `aiohttp` | aiohttp | `aiohttp/` | — |
| `httpx` | python-httpx | `python-httpx` | — |
| `curl` | curl | `curl/` | — |
| `wget` | Wget | `wget/` | — |
| `go-http-client` | Go-http-client | `go-http-client` | — |
| `java-http` | Java HTTP Client | `java/`, `apache-httpclient`, `okhttp/` | — |
| `libwww-perl` | libwww-perl | `libwww-perl` | — |
| `axios` | axios | `axios/` | — |
| `node-fetch` | node-fetch | `node-fetch` | — |
| `undici` | undici | `undici` | — |
| `httrack` | HTTrack | `httrack` | `HTTrack` |
| `colly` | Colly | `colly` | — |
| `mechanize` | Mechanize | `mechanize` | — |

### Headless Browsers & Automation (`headless` — 5, allowed by default)

| ID | Name | Pattern(s) |
| --- | --- | --- |
| `headless-chrome` | HeadlessChrome | `headlesschrome` |
| `phantomjs` | PhantomJS | `phantomjs` |
| `playwright` | Playwright | `playwright` |
| `puppeteer` | Puppeteer | `puppeteer` |
| `selenium` | Selenium | `selenium`, `webdriver` |

### Search Engines (`search-engine` — 7, allowed by default for SEO)

| ID | Name | Operator | Pattern(s) | `robots.txt` Token |
| --- | --- | --- | --- | --- |
| `googlebot` | Googlebot | Google | `googlebot` | `Googlebot` |
| `bingbot` | Bingbot | Microsoft | `bingbot` | `Bingbot` |
| `duckduckbot` | DuckDuckBot | DuckDuckGo | `duckduckbot` | `DuckDuckBot` |
| `applebot` | Applebot | Apple | `applebot` | `Applebot` |
| `yandexbot` | YandexBot | Yandex | `yandexbot` | `YandexBot` |
| `baiduspider` | Baiduspider | Baidu | `baiduspider` | `Baiduspider` |
| `slurp` | Yahoo Slurp | Yahoo | `yahoo! slurp` | `Slurp` |

---

## HTTP Responses & Headers

### Blocked Response (`403 Forbidden`, default JSON format)

```json
{
  "error": "Forbidden",
  "message": "Access denied by AIScrapeShield.",
  "rule": "ai-crawler"
}
```

### Rate-Limited Response (`429 Too Many Requests`, default JSON format)

```json
{
  "error": "Too Many Requests",
  "message": "Too many requests. Please slow down.",
  "rule": "rate-limit"
}
```

### Rate-Limit Headers (when `rateLimit.standardHeaders` is `true`)

| Header | Example | Description |
| --- | --- | --- |
| `RateLimit-Limit` | `100` | Maximum requests allowed per window. |
| `RateLimit-Remaining` | `97` | Requests remaining in the current window. |
| `RateLimit-Reset` | `42` | Seconds until the current window resets. |
| `Retry-After` | `42` | Included only when a `429` response is **enforced**. |

---

## Security Deep Dive & Threat Model

| Risk / Attack | Defense in AIScrapeShield | Remaining Limitation |
| --- | --- | --- |
| **ReDoS via giant or crafted `User-Agent`** | Built-in signatures use linear-time lowercase substring matching (no regex backtracking) and cap inspected length to `512` chars. | User-supplied `customBots.matcher` functions run your own code — keep them fast. |
| **IP spoofing via `X-Forwarded-For`** | `trustProxy` defaults to `false`, reading `req.socket.remoteAddress` directly. | When `trustProxy: true`, you must configure Express `trust proxy` accurately to match your proxy hops. |
| **Dual-stack IPv4-mapped IPv6 bypass** | `::ffff:192.0.2.1` is normalized to `192.0.2.1` before IP-filter matching. | None for IPv4/IPv6 CIDR matching. |
| **Control-char / CRLF log & `robots.txt` injection** | `logger.ts` strips ASCII control chars (`\r`, `\n`, `\0`, etc.); `robots-generator.ts` and `ip-filter.ts` reject them loudly. | Downstream log viewers should still render JSON fields safely. |
| **Prototype pollution via attacker keys** | `MemoryStore` and `BehaviorDetector` use `Map` (never `{}` objects); header lookups check `hasOwnProperty`. | None inside AIScrapeShield state. |
| **Memory-exhaustion DoS (rotating fake IPs)** | `MemoryStore` caps keys at `50,000` (LRU); `BehaviorDetector` caps clients (`10,000`), paths/client (`100`), path key length (`128`), and timestamps/client. Denylisted/allowlisted IPs skip tracking. | In extreme DDoS events, enforce rate limits at the edge/CDN layer first. |
| **Flooding via spoofed `allowedBots` UA** | `allowedBots` bypasses bot/behavior blocking **but still enforces rate limits**. | For high-confidence search-engine allowlisting, verify official crawler IP ranges / reverse DNS. |
| **Stateful `RegExp` in `excludePaths`** | Strips global (`/g`) and sticky (`/y`) flags once at startup so `.test()` never alternates results. | Avoid catastrophic-backtracking regexes in custom `excludePaths`. |
| **Single-node state drift** | `RateLimitStore` interface supports async Redis stores. | Default `MemoryStore` and `BehaviorDetector` state are per Node.js process. |
| **Supply-chain risk** | Zero runtime dependencies, committed `package-lock.json`, strict `"files"` allowlist, `npm audit` in CI. | Run `npm audit` regularly on your host application. |

### Recommended Extra Layers for High-Value Content

1. Require authentication / sessions for private or paid data.
2. Put a CDN/WAF (e.g., Cloudflare) in front of Node.js for TLS/JA3 fingerprinting and managed IP reputation.
3. Verify official IP ranges or reverse DNS before trusting `Googlebot` / `Bingbot` identities on sensitive routes.
4. Keep bot signatures current via package updates or `customBots`.

---

## Testing & Verification Guide

### 1. Run Automated Checks

```powershell
# Type-check with strict TypeScript
npm.cmd run typecheck

# Run all 10 Vitest suites (unit, Express integration, and security tests)
npm.cmd test

# Watch mode during development
npm.cmd run test:watch

# Compile dual ESM + CJS output and module marker files
npm.cmd run build
```

### 2. Probe the Live Demo Server (`curl.exe` on Windows PowerShell)

Start `node examples/demo.mjs`, then run in a second terminal:

```powershell
# Normal browser -> 200 OK
curl.exe -i -A "Mozilla/5.0 Chrome/128.0" -H "Accept: text/html" -H "Accept-Language: en-US" http://127.0.0.1:3000/

# AI crawlers -> 403 Forbidden (rule: "ai-crawler")
curl.exe -i -A "GPTBot/1.2" http://127.0.0.1:3000/
curl.exe -i -A "ClaudeBot/1.0" http://127.0.0.1:3000/
curl.exe -i -A "PerplexityBot/1.0" http://127.0.0.1:3000/

# Scraper -> 403 Forbidden (rule: "scraper")
curl.exe -i -A "Scrapy/2.11.0" http://127.0.0.1:3000/

# Search engine -> 200 OK (when within rate limit)
curl.exe -i -A "Googlebot/2.1" http://127.0.0.1:3000/

# Missing User-Agent & Accept -> 403 Forbidden (rule: "behavior-suspicious")
curl.exe -i -A "" -H "Accept:" http://127.0.0.1:3000/

# Excluded path -> 200 OK even for GPTBot
curl.exe -i -A "GPTBot/1.2" http://127.0.0.1:3000/health

# Generated robots.txt -> 200 OK
curl.exe http://127.0.0.1:3000/robots.txt

# Rate-limit burst (demo uses maxRequests: 5 per 30s)
1..7 | ForEach-Object {
  curl.exe -s -o NUL -w "Request $_ : %{http_code}`n" -A "Mozilla/5.0 Chrome/128.0" -H "Accept: text/html" -H "Accept-Language: en-US" http://127.0.0.1:3000/
}
```

### 3. Verify Dual ESM and CommonJS Exports

```powershell
node -e "import('./dist/esm/index.js').then(m => console.log(m.detectBot('GPTBot/1.2')))"
node -e "const m = require('./dist/cjs/index.js'); console.log(m.detectBot('ClaudeBot/1.0'))"
```

### 4. Sweep Every Built-In AI Signature

```powershell
node -e "
import('./dist/esm/index.js').then(({ getSignaturesByCategory, BotDetector, PolicyEngine }) => {
  const detector = new BotDetector();
  const policy = new PolicyEngine({ mode: 'enforce', blockAI: true, blockAIAssistants: true });
  const clean = { suspicious: false, score: 0, threshold: 50, signals: [], recentRequestCount: 1, uniquePathsInWindow: 1 };
  const all = [...getSignaturesByCategory('ai-crawler'), ...getSignaturesByCategory('ai-assistant')];
  for (const sig of all) {
    const ua = 'Mozilla/5.0 (compatible; ' + (sig.robotsToken || sig.patterns[0]) + '/1.0)';
    const bot = detector.detectUserAgent(ua);
    const d = policy.evaluate({ context: { ip: '203.0.113.10', method: 'GET', path: '/', userAgent: ua, headers: { 'user-agent': ua }, timestamp: Date.now() }, bot, behavior: clean, ipFilter: { status: 'neutral', normalizedIp: '203.0.113.10' } });
    console.log(sig.name.padEnd(22), d.enforced ? 'BLOCKED (' + d.statusCode + ')' : 'ALLOWED');
  }
});
"
```

---

## Troubleshooting & FAQ

- **PowerShell says `npm.ps1 cannot be loaded because running scripts is disabled`:**  
  Use `npm.cmd` instead of `npm` (no system execution policy change required).
- **PowerShell `curl -A ...` fails or ignores flags:**  
  PowerShell aliases `curl` to `Invoke-WebRequest`. Run `curl.exe` instead.
- **Vitest 5 throws `Cannot read properties of undefined (reading 'config')` on Windows:**  
  Invoke Vitest with uppercase drive letter (`C:\...`, not `c:\...`) so Vite does not load duplicate module instances.
- **`Googlebot` returned `429` during local testing:**  
  `127.0.0.1` shares one rate-limit bucket across all local requests. Wait for the window to reset or restart the demo server; `allowedBots` and search engines are still rate-limited by design.
- **Legitimate REST API clients are getting `403` (`rule: "behavior-suspicious"`):**  
  Set `behavior: { checkHeaders: false }` (and optionally `blockScrapers: false`) because API SDKs often omit `Accept-Language`.
- **Bots cannot read `/robots.txt` (`403`):**  
  Register `app.get("/robots.txt", ...)` *before* `app.use(aiScrapeShield(...))` or include `"/robots.txt"` in `excludePaths`.
- **All users appear to share one IP behind Nginx/Cloudflare:**  
  Set Express `app.set("trust proxy", 1)` (matching your proxy hop count) **and** pass `trustProxy: true` to `aiScrapeShield`.
- **Rate limits reset unevenly across multiple server instances:**  
  Provide a shared Redis-backed `RateLimitStore` via `rateLimit.store`.

---

## Project Structure

```text
aiscrapeshield/
├── src/
│   ├── config/
│   │   └── bot-signatures.ts        # Frozen catalog of 56 bot signatures
│   ├── detectors/
│   │   ├── bot-detector.ts          # User-Agent & custom bot detector
│   │   └── behavior-detector.ts     # Header anomaly & traffic pattern analyzer
│   ├── middleware/
│   │   └── shield.middleware.ts     # Express-compatible request middleware
│   ├── policies/
│   │   └── policy-engine.ts         # Signal evaluation -> allow | block | rate-limit
│   ├── protection/
│   │   ├── ip-filter.ts             # IPv4/IPv6/CIDR & ::ffff: normalizer/filter
│   │   └── rate-limiter.ts          # Pluggable rate limiter + RateLimit-* headers
│   ├── storage/
│   │   └── memory-store.ts          # Bounded LRU fixed-window RateLimitStore
│   ├── utils/
│   │   ├── logger.ts                # Injection-safe structured JSON logger
│   │   └── robots-generator.ts      # RFC 9309 robots.txt generator
│   ├── types/
│   │   └── index.ts                 # Shared TypeScript interfaces & types
│   └── index.ts                     # Public API exports
├── tests/                           # 10 Vitest suites (65 unit, integration & security tests)
├── examples/
│   └── demo.mjs                     # Runnable Express demo (excluded from npm tarball)
├── scripts/
│   └── write-module-markers.mjs     # Writes dist/{esm,cjs}/package.json markers
├── .github/workflows/ci.yml         # GitHub Actions CI (Node 22 & 24)
├── package.json
├── tsconfig.json
├── tsconfig.esm.json
├── tsconfig.cjs.json
├── vitest.config.ts
├── LICENSE
└── README.md
```

---

## Development & Publishing to NPM

### Package Scripts

| Script | Purpose |
| --- | --- |
| `npm run typecheck` | Runs `tsc -p tsconfig.json --noEmit` with strict flags (`strict`, `noUncheckedIndexedAccess`, `verbatimModuleSyntax`). |
| `npm test` | Runs Vitest once (`vitest run`). |
| `npm run test:watch` | Runs Vitest in interactive watch mode. |
| `npm run build` | Cleans `dist/`, compiles ESM and CJS outputs with `.d.ts` files and source maps, and writes module marker `package.json` files. |
| `npm run prepublishOnly` | Automatically runs `typecheck`, `test`, and `build` before `npm publish`. |

### Continuous Integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `npm ci`, `typecheck`, `test`, `build`, and `npm audit --audit-level=high` on Node.js `22` and `24` for pushes and pull requests to `main`.

### Publishing Checklist

1. Confirm `name` in `package.json` is available on npmjs.com (or switch to a scoped name like `@your-username/aiscrapeshield`).
2. Bump `version` following semantic versioning (`npm version patch | minor | major`).
3. Inspect the exact tarball contents:
   ```powershell
   npm.cmd pack --dry-run
   ```
   Verify only `LICENSE`, `README.md`, `package.json`, `dist/esm/`, and `dist/cjs/` are listed (no `src/`, `tests/`, `examples/`, or `.env*` files).
4. Authenticate and publish:
   ```powershell
   npm.cmd login
   npm.cmd publish --access public
   ```

---

## License

[MIT](LICENSE)
