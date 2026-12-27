import express from "express";
import { aiScrapeShield, generateRobotsTxt } from "../dist/esm/index.js";

const mode = process.env.SHIELD_MODE ?? "enforce";
const port = Number(process.env.PORT ?? 3000);

const app = express();

const robotsTxt = generateRobotsTxt({
  blockAI: true,
  blockScrapers: true,
  sitemaps: ["https://example.com/sitemap.xml"]
});

app.get("/robots.txt", (_req, res) => {
  res.type("text/plain").send(robotsTxt);
});

app.use(
  aiScrapeShield({
    mode,
    blockAI: true,
    blockScrapers: true,
    excludePaths: ["/health"],
    rateLimit: {
      windowMs: 30_000,
      maxRequests: 5
    }
  })
);

app.get("/health", (_req, res) => res.send("healthy"));
app.get("/", (_req, res) => res.json({ message: "Welcome, human visitor!" }));

app.listen(port, "127.0.0.1", () => {
  console.log(`AIScrapeShield demo running at http://127.0.0.1:${port} (mode: ${mode})`);
});
