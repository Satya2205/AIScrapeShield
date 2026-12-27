import { describe, expect, it } from "vitest";
import {
  BotDetector,
  DEFAULT_BOT_SIGNATURES,
  detectBot,
  getSignaturesByCategory
} from "../src/index.js";

describe("BotDetector", () => {
  const detector = new BotDetector();

  it.each([
    ["Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2", "gptbot", "OpenAI"],
    ["Mozilla/5.0 compatible; ClaudeBot/1.0; +claudebot@anthropic.com", "claudebot", "Anthropic"],
    ["Mozilla/5.0 (compatible; Google-Extended)", "google-extended", "Google"],
    ["Mozilla/5.0 (Linux; Android 5.0) Bytespider; spider-feedback@bytedance.com", "bytespider", "ByteDance"],
    ["Mozilla/5.0 (compatible; PerplexityBot/1.0)", "perplexitybot", "Perplexity"],
    ["CCBot/2.0 (https://commoncrawl.org/faq/)", "ccbot", "Common Crawl"]
  ])("identifies AI crawler %s", (ua, expectedId, expectedOperator) => {
    const result = detector.detectUserAgent(ua);
    expect(result.matched).toBe(true);
    expect(result.isBot).toBe(true);
    expect(result.isAI).toBe(true);
    expect(result.category).toBe("ai-crawler");
    expect(result.signatureId).toBe(expectedId);
    expect(result.operator).toBe(expectedOperator);
    expect(result.spoofingNote).toContain("spoofed");
  });

  it("distinguishes Applebot-Extended (AI crawler) from Applebot (search engine)", () => {
    const extended = detector.detectUserAgent("Mozilla/5.0 (compatible; Applebot-Extended/0.1)");
    expect(extended.signatureId).toBe("applebot-extended");
    expect(extended.category).toBe("ai-crawler");
    expect(extended.isAI).toBe(true);

    const search = detector.detectUserAgent("Mozilla/5.0 (compatible; Applebot/0.1)");
    expect(search.signatureId).toBe("applebot");
    expect(search.category).toBe("search-engine");
    expect(search.isSearchEngine).toBe(true);
    expect(search.isAI).toBe(false);
  });

  it("distinguishes AI user-triggered fetchers from training crawlers", () => {
    const chatgptUser = detector.detectUserAgent("Mozilla/5.0 (compatible; ChatGPT-User/1.0)");
    expect(chatgptUser.signatureId).toBe("chatgpt-user");
    expect(chatgptUser.category).toBe("ai-assistant");
    expect(chatgptUser.isAI).toBe(true);
  });

  it.each([
    ["Scrapy/2.11.0 (+https://scrapy.org)", "scrapy"],
    ["python-requests/2.31.0", "python-requests"],
    ["curl/8.6.0", "curl"],
    ["Wget/1.21.4", "wget"],
    ["Go-http-client/2.0", "go-http-client"],
    ["axios/1.7.2", "axios"]
  ])("identifies scraper/HTTP client %s", (ua, expectedId) => {
    const result = detector.detectUserAgent(ua);
    expect(result.isBot).toBe(true);
    expect(result.isScraper).toBe(true);
    expect(result.category).toBe("scraper");
    expect(result.signatureId).toBe(expectedId);
  });

  it("identifies headless browsers", () => {
    const result = detector.detectUserAgent(
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/125.0.0.0 Safari/537.36"
    );
    expect(result.isBot).toBe(true);
    expect(result.isScraper).toBe(true);
    expect(result.category).toBe("headless");
  });

  it("does not flag normal browser User-Agents", () => {
    const result = detectBot(
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
    );
    expect(result.matched).toBe(false);
    expect(result.isBot).toBe(false);
    expect(result.category).toBe("unknown");
    expect(result.confidence).toBe(0);
  });

  it("returns unknown for empty User-Agent (leaving header scoring to BehaviorDetector)", () => {
    const result = detector.detectUserAgent("   ");
    expect(result.matched).toBe(false);
    expect(result.category).toBe("unknown");
    expect(result.reason).toContain("No User-Agent");
  });

  it("avoids false positive on substring without delimiter for curl/", () => {
    const result = detector.detectUserAgent("CurlingClubBrowser/1.0");
    expect(result.matched).toBe(false);
  });

  it("supports custom bot pattern signatures and matcher functions with priority over built-ins", () => {
    const customDetector = new BotDetector({
      customBots: [
        {
          id: "corp-scraper",
          name: "CorpScraper",
          category: "scraper",
          patterns: ["corpscraper"]
        },
        {
          id: "secret-header-bot",
          name: "SecretHeaderBot",
          category: "custom",
          matcher: (ctx) => ctx.headers["x-bot-token"] === "1"
        },
        {
          id: "override-gpt",
          name: "CustomGPTLabel",
          category: "custom",
          patterns: ["gptbot"]
        }
      ]
    });

    expect(customDetector.detectUserAgent("CorpScraper/2.0").signatureId).toBe("corp-scraper");
    expect(customDetector.detectUserAgent("GPTBot/1.0").signatureId).toBe("override-gpt");

    const headerMatch = customDetector.detect({
      ip: "127.0.0.1",
      method: "GET",
      path: "/",
      userAgent: "NormalBrowser/1.0",
      headers: { "x-bot-token": "1" },
      timestamp: 1000
    });
    expect(headerMatch.signatureId).toBe("secret-header-bot");
  });

  it("freezes default signatures and filters by category", () => {
    expect(Object.isFrozen(DEFAULT_BOT_SIGNATURES)).toBe(true);
    expect(getSignaturesByCategory("ai-crawler").length).toBeGreaterThan(10);
    expect(getSignaturesByCategory("search-engine").some((s) => s.id === "googlebot")).toBe(true);
  });
});
