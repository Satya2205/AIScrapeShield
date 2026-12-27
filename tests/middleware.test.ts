import http from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import { aiScrapeShield } from "../src/index.js";
import type { PolicyDecision, RateLimitStore, ShieldLogEvent } from "../src/index.js";

const BROWSER_HEADERS = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36",
  Accept: "text/html,application/xhtml+xml",
  "Accept-Language": "en-US,en;q=0.9"
};

interface TestResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

const activeServers: http.Server[] = [];

async function startApp(app: express.Express): Promise<string> {
  const server = http.createServer(app);
  activeServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as AddressInfo;
  return `http://127.0.0.1:${address.port}`;
}

async function sendRequest(
  baseUrl: string,
  path: string,
  headers: Record<string, string> = {}
): Promise<TestResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request(`${baseUrl}${path}`, { headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => {
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8")
        });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

afterEach(async () => {
  while (activeServers.length > 0) {
    const server = activeServers.pop();
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
});

describe("aiScrapeShield Express middleware", () => {
  it("allows normal browsers and blocks AI crawlers and scrapers in enforce mode", async () => {
    const app = express();
    app.use(
      aiScrapeShield({
        blockAI: true,
        blockScrapers: true,
        mode: "enforce",
        logger: false,
        rateLimit: { windowMs: 60_000, maxRequests: 10 }
      })
    );
    app.get("/content", (_req, res) => {
      res.json({ ok: true });
    });

    const baseUrl = await startApp(app);

    const browser = await sendRequest(baseUrl, "/content", BROWSER_HEADERS);
    expect(browser.status).toBe(200);
    expect(browser.headers["ratelimit-limit"]).toBe("10");
    expect(browser.headers["ratelimit-remaining"]).toBe("9");

    const gpt = await sendRequest(baseUrl, "/content", {
      ...BROWSER_HEADERS,
      "User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"
    });
    expect(gpt.status).toBe(403);
    expect(JSON.parse(gpt.body)).toMatchObject({ rule: "ai-crawler" });

    const scrapy = await sendRequest(baseUrl, "/content", {
      ...BROWSER_HEADERS,
      "User-Agent": "Scrapy/2.11.0"
    });
    expect(scrapy.status).toBe(403);
    expect(JSON.parse(scrapy.body)).toMatchObject({ rule: "scraper" });
  });

  it("logs would-block events without blocking in monitor mode", async () => {
    const events: ShieldLogEvent[] = [];
    const decisions: PolicyDecision[] = [];

    const app = express();
    app.use(
      aiScrapeShield({
        mode: "monitor",
        blockAI: true,
        logger: { sink: (event) => events.push(event) },
        onDecision: (decision) => decisions.push(decision)
      })
    );
    app.get("/", (_req, res) => res.send("hello"));

    const baseUrl = await startApp(app);
    const res = await sendRequest(baseUrl, "/", {
      ...BROWSER_HEADERS,
      "User-Agent": "ClaudeBot/1.0"
    });

    expect(res.status).toBe(200);
    expect(res.body).toBe("hello");
    expect(decisions[0]).toMatchObject({ action: "block", wouldEnforce: true, enforced: false });
    expect(events[0]).toMatchObject({ event: "request-blocked", enforced: false });
  });

  it("enforces rate limiting with 429 and Retry-After headers", async () => {
    const app = express();
    app.use(
      aiScrapeShield({
        logger: false,
        behavior: false,
        rateLimit: { windowMs: 60_000, maxRequests: 2 },
        response: { format: "text", rateLimitMessage: "Slow down!" }
      })
    );
    app.get("/api", (_req, res) => res.send("ok"));

    const baseUrl = await startApp(app);
    expect((await sendRequest(baseUrl, "/api", BROWSER_HEADERS)).status).toBe(200);
    expect((await sendRequest(baseUrl, "/api", BROWSER_HEADERS)).status).toBe(200);
    const third = await sendRequest(baseUrl, "/api", BROWSER_HEADERS);
    expect(third.status).toBe(429);
    expect(third.body).toBe("Slow down!");
    expect(third.headers["retry-after"]).toBeDefined();
  });

  it("skips excluded paths cleanly (including wildcard and stateful /g RegExp)", async () => {
    const app = express();
    app.use(
      aiScrapeShield({
        logger: false,
        excludePaths: ["/health", "/public/*", /^\/status$/g]
      })
    );
    app.get("/health", (_req, res) => res.send("healthy"));
    app.get("/public/info", (_req, res) => res.send("public"));
    app.get("/status", (_req, res) => res.send("ok"));
    app.get("/secret", (_req, res) => res.send("secret"));

    const baseUrl = await startApp(app);
    const botHeaders = { "User-Agent": "GPTBot/1.0" };

    expect((await sendRequest(baseUrl, "/health", botHeaders)).status).toBe(200);
    expect((await sendRequest(baseUrl, "/public/info", botHeaders)).status).toBe(200);
    // Calling twice verifies /g flag does not cause alternating failures.
    expect((await sendRequest(baseUrl, "/status", botHeaders)).status).toBe(200);
    expect((await sendRequest(baseUrl, "/status", botHeaders)).status).toBe(200);
    expect((await sendRequest(baseUrl, "/secret", botHeaders)).status).toBe(403);
  });

  it("supports async rate-limit stores and failOpen / fail-closed error handling", async () => {
    const failingStore: RateLimitStore = {
      async increment() {
        throw new Error("Redis unavailable");
      },
      async reset() {},
      async clear() {}
    };

    const failOpenApp = express();
    failOpenApp.use(
      aiScrapeShield({
        logger: false,
        failOpen: true,
        rateLimit: { store: failingStore }
      })
    );
    failOpenApp.get("/", (_req, res) => res.send("survived"));
    const failOpenUrl = await startApp(failOpenApp);
    expect((await sendRequest(failOpenUrl, "/", BROWSER_HEADERS)).status).toBe(200);

    const failClosedApp = express();
    failClosedApp.use(
      aiScrapeShield({
        logger: false,
        failOpen: false,
        rateLimit: { store: failingStore }
      })
    );
    failClosedApp.get("/", (_req, res) => res.send("unreachable"));
    failClosedApp.use(
      (_err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
        res.status(503).send("unavailable");
      }
    );
    const failClosedUrl = await startApp(failClosedApp);
    expect((await sendRequest(failClosedUrl, "/", BROWSER_HEADERS)).status).toBe(503);
  });

  it("completely bypasses checks when mode is disabled", async () => {
    const app = express();
    app.use(
      aiScrapeShield({
        mode: "disabled",
        ipFilter: { denylist: ["127.0.0.1"] },
        logger: false
      })
    );
    app.get("/", (_req, res) => res.send("bypassed"));

    const baseUrl = await startApp(app);
    expect((await sendRequest(baseUrl, "/", { "User-Agent": "GPTBot/1.0" })).status).toBe(200);
  });
});
