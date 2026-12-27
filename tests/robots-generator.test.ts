import { describe, expect, it } from "vitest";
import { generateRobotsTxt } from "../src/index.js";

describe("generateRobotsTxt", () => {
  it("generates AI crawler and scraper block rules by default with voluntary disclaimer", () => {
    const txt = generateRobotsTxt();
    expect(txt).toContain("robots.txt is voluntary");
    expect(txt).toContain("User-agent: GPTBot");
    expect(txt).toContain("User-agent: ClaudeBot");
    expect(txt).toContain("User-agent: Google-Extended");
    expect(txt).toContain("User-agent: Bytespider");
    expect(txt).toContain("User-agent: PerplexityBot");
    expect(txt).toContain("User-agent: Scrapy");
    expect(txt).toContain("Disallow: /");
    expect(txt.endsWith("\n")).toBe(true);
  });

  it("supports allowedBots, allowPaths, crawlDelay, sitemaps, and customRules", () => {
    const txt = generateRobotsTxt({
      allowedBots: ["PerplexityBot"],
      allowPaths: ["/public/"],
      disallowPaths: ["/"],
      crawlDelay: 5,
      sitemaps: ["https://example.com/sitemap.xml"],
      customRules: [{ userAgent: "CustomBot", disallow: ["/private/"] }]
    });

    expect(txt).toContain("User-agent: PerplexityBot\nAllow: /");
    expect(txt).toContain("Allow: /public/");
    expect(txt).toContain("Crawl-delay: 5");
    expect(txt).toContain("Sitemap: https://example.com/sitemap.xml");
    expect(txt).toContain("User-agent: CustomBot\nDisallow: /private/");
    // Allowed bot should not appear twice inside the disallow group.
    expect(txt.match(/User-agent: PerplexityBot/g)).toHaveLength(1);
  });

  it("rejects CRLF injection and unsafe sitemap URLs", () => {
    expect(() =>
      generateRobotsTxt({ additionalBots: ["BadBot\nAllow: /secret"] })
    ).toThrow(/control characters/i);
    expect(() =>
      generateRobotsTxt({ disallowPaths: ["/ok\r\nUser-agent: *"] })
    ).toThrow(/control characters/i);
    expect(() =>
      generateRobotsTxt({ sitemaps: ["javascript:alert(1)"] })
    ).toThrow(/http:\/\/ or https:\/\//i);
    expect(() => generateRobotsTxt({ crawlDelay: -1 })).toThrow(RangeError);
  });
});
