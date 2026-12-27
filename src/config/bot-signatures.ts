import type { BotCategory, BotSignature } from "../types/index.js";

/**
 * Curated database of known AI crawlers, AI user-triggered fetchers,
 * scraping libraries, headless browsers, and major search engines.
 *
 * Ordering matters: more-specific tokens (such as "applebot-extended")
 * MUST appear before less-specific substrings (such as "applebot").
 *
 * Patterns are plain lowercase substrings (not regexes) to guarantee
 * linear-time matching and eliminate ReDoS risk.
 */
const RAW_SIGNATURES: readonly BotSignature[] = [
  // --- AI Crawlers & Training Bots ---
  {
    id: "gptbot",
    name: "GPTBot",
    category: "ai-crawler",
    patterns: ["gptbot"],
    robotsToken: "GPTBot",
    operator: "OpenAI",
    url: "https://platform.openai.com/docs/gptbot",
    description: "OpenAI web crawler used to collect training data."
  },
  {
    id: "oai-searchbot",
    name: "OAI-SearchBot",
    category: "ai-crawler",
    patterns: ["oai-searchbot"],
    robotsToken: "OAI-SearchBot",
    operator: "OpenAI",
    url: "https://platform.openai.com/docs/bots",
    description: "OpenAI crawler used to surface sites in ChatGPT search."
  },
  {
    id: "claudebot",
    name: "ClaudeBot",
    category: "ai-crawler",
    patterns: ["claudebot"],
    robotsToken: "ClaudeBot",
    operator: "Anthropic",
    url: "https://support.anthropic.com",
    description: "Anthropic crawler for Claude model training."
  },
  {
    id: "claude-web",
    name: "Claude-Web",
    category: "ai-crawler",
    patterns: ["claude-web"],
    robotsToken: "Claude-Web",
    operator: "Anthropic",
    description: "Anthropic web crawling agent."
  },
  {
    id: "anthropic-ai",
    name: "anthropic-ai",
    category: "ai-crawler",
    patterns: ["anthropic-ai"],
    robotsToken: "anthropic-ai",
    operator: "Anthropic",
    description: "Legacy Anthropic crawler identifier."
  },
  {
    id: "google-extended",
    name: "Google-Extended",
    category: "ai-crawler",
    patterns: ["google-extended"],
    robotsToken: "Google-Extended",
    operator: "Google",
    url: "https://developers.google.com/search/docs/crawling-indexing/overview-google-crawlers",
    description: "Google control token for Gemini/Vertex AI training and grounding."
  },
  {
    id: "googleother",
    name: "GoogleOther",
    category: "ai-crawler",
    patterns: ["googleother"],
    robotsToken: "GoogleOther",
    operator: "Google",
    description: "Google generic crawler used for R&D and non-search products."
  },
  {
    id: "bytespider",
    name: "Bytespider",
    category: "ai-crawler",
    patterns: ["bytespider"],
    robotsToken: "Bytespider",
    operator: "ByteDance",
    description: "ByteDance crawler associated with AI and recommendation models."
  },
  {
    id: "perplexitybot",
    name: "PerplexityBot",
    category: "ai-crawler",
    patterns: ["perplexitybot"],
    robotsToken: "PerplexityBot",
    operator: "Perplexity",
    url: "https://docs.perplexity.ai/guides/bots",
    description: "Perplexity crawler for indexing web sources."
  },
  {
    id: "ccbot",
    name: "CCBot",
    category: "ai-crawler",
    patterns: ["ccbot"],
    robotsToken: "CCBot",
    operator: "Common Crawl",
    url: "https://commoncrawl.org/ccbot",
    description: "Common Crawl bot producing open web datasets widely used for AI training."
  },
  {
    id: "amazonbot",
    name: "Amazonbot",
    category: "ai-crawler",
    patterns: ["amazonbot"],
    robotsToken: "Amazonbot",
    operator: "Amazon",
    description: "Amazon crawler supporting Alexa and AI services."
  },
  {
    id: "applebot-extended",
    name: "Applebot-Extended",
    category: "ai-crawler",
    patterns: ["applebot-extended"],
    robotsToken: "Applebot-Extended",
    operator: "Apple",
    description: "Apple control token for generative AI training."
  },
  {
    id: "meta-externalagent",
    name: "Meta-ExternalAgent",
    category: "ai-crawler",
    patterns: ["meta-externalagent"],
    robotsToken: "Meta-ExternalAgent",
    operator: "Meta",
    description: "Meta crawler collecting content for AI training and products."
  },
  {
    id: "facebookbot",
    name: "FacebookBot",
    category: "ai-crawler",
    patterns: ["facebookbot"],
    robotsToken: "FacebookBot",
    operator: "Meta",
    description: "Meta crawler supporting speech and AI models."
  },
  {
    id: "cohere-ai",
    name: "cohere-ai",
    category: "ai-crawler",
    patterns: ["cohere-ai"],
    robotsToken: "cohere-ai",
    operator: "Cohere",
    description: "Cohere AI crawler."
  },
  {
    id: "diffbot",
    name: "Diffbot",
    category: "ai-crawler",
    patterns: ["diffbot"],
    robotsToken: "Diffbot",
    operator: "Diffbot",
    description: "Diffbot web extraction and knowledge-graph crawler."
  },
  {
    id: "imagesiftbot",
    name: "ImagesiftBot",
    category: "ai-crawler",
    patterns: ["imagesiftbot"],
    robotsToken: "ImagesiftBot",
    operator: "Hive",
    description: "Image crawling bot used for AI datasets."
  },
  {
    id: "omgilibot",
    name: "omgilibot",
    category: "ai-crawler",
    patterns: ["omgilibot", "omgili/"],
    robotsToken: "omgilibot",
    operator: "Webz.io",
    description: "Webz.io crawler collecting forum and news content."
  },
  {
    id: "webzio-extended",
    name: "Webzio-Extended",
    category: "ai-crawler",
    patterns: ["webzio-extended"],
    robotsToken: "Webzio-Extended",
    operator: "Webz.io",
    description: "Webz.io crawler for AI training feeds."
  },
  {
    id: "youbot",
    name: "YouBot",
    category: "ai-crawler",
    patterns: ["youbot"],
    robotsToken: "YouBot",
    operator: "You.com",
    description: "You.com AI search crawler."
  },
  {
    id: "duckassistbot",
    name: "DuckAssistBot",
    category: "ai-crawler",
    patterns: ["duckassistbot"],
    robotsToken: "DuckAssistBot",
    operator: "DuckDuckGo",
    description: "DuckDuckGo AI answer crawler."
  },
  {
    id: "ai2bot",
    name: "AI2Bot",
    category: "ai-crawler",
    patterns: ["ai2bot"],
    robotsToken: "AI2Bot",
    operator: "Allen Institute for AI",
    description: "AI2 open research crawler."
  },
  {
    id: "timpibot",
    name: "Timpibot",
    category: "ai-crawler",
    patterns: ["timpibot"],
    robotsToken: "Timpibot",
    operator: "Timpi",
    description: "Timpi search and AI index crawler."
  },
  {
    id: "petalbot",
    name: "PetalBot",
    category: "ai-crawler",
    patterns: ["petalbot"],
    robotsToken: "PetalBot",
    operator: "Huawei",
    description: "Huawei search and assistant crawler."
  },

  // --- AI User-Triggered Fetchers ---
  {
    id: "chatgpt-user",
    name: "ChatGPT-User",
    category: "ai-assistant",
    patterns: ["chatgpt-user"],
    robotsToken: "ChatGPT-User",
    operator: "OpenAI",
    description: "User-initiated live page fetch from ChatGPT."
  },
  {
    id: "claude-user",
    name: "Claude-User",
    category: "ai-assistant",
    patterns: ["claude-user"],
    robotsToken: "Claude-User",
    operator: "Anthropic",
    description: "User-initiated live page fetch from Claude."
  },
  {
    id: "perplexity-user",
    name: "Perplexity-User",
    category: "ai-assistant",
    patterns: ["perplexity-user"],
    robotsToken: "Perplexity-User",
    operator: "Perplexity",
    description: "User-initiated live page fetch from Perplexity."
  },
  {
    id: "meta-externalfetcher",
    name: "Meta-ExternalFetcher",
    category: "ai-assistant",
    patterns: ["meta-externalfetcher"],
    robotsToken: "Meta-ExternalFetcher",
    operator: "Meta",
    description: "User-initiated live page fetch from Meta AI."
  },

  // --- Known Scrapers & Automated HTTP Clients ---
  {
    id: "scrapy",
    name: "Scrapy",
    category: "scraper",
    patterns: ["scrapy"],
    robotsToken: "Scrapy",
    description: "Python web scraping framework."
  },
  {
    id: "python-requests",
    name: "python-requests",
    category: "scraper",
    patterns: ["python-requests"],
    robotsToken: "python-requests",
    description: "Default User-Agent for Python requests library."
  },
  {
    id: "python-urllib",
    name: "python-urllib",
    category: "scraper",
    patterns: ["python-urllib"],
    robotsToken: "Python-urllib",
    description: "Default User-Agent for Python urllib."
  },
  {
    id: "aiohttp",
    name: "aiohttp",
    category: "scraper",
    patterns: ["aiohttp/"],
    description: "Default User-Agent for Python aiohttp client."
  },
  {
    id: "httpx",
    name: "python-httpx",
    category: "scraper",
    patterns: ["python-httpx"],
    description: "Default User-Agent for Python httpx client."
  },
  {
    id: "curl",
    name: "curl",
    category: "scraper",
    patterns: ["curl/"],
    description: "Command-line HTTP transfer tool."
  },
  {
    id: "wget",
    name: "Wget",
    category: "scraper",
    patterns: ["wget/"],
    description: "Command-line mirroring and download tool."
  },
  {
    id: "go-http-client",
    name: "Go-http-client",
    category: "scraper",
    patterns: ["go-http-client"],
    description: "Default User-Agent for Go net/http client."
  },
  {
    id: "java-http",
    name: "Java HTTP Client",
    category: "scraper",
    patterns: ["java/", "apache-httpclient", "okhttp/"],
    description: "Default User-Agent for common Java HTTP clients."
  },
  {
    id: "libwww-perl",
    name: "libwww-perl",
    category: "scraper",
    patterns: ["libwww-perl"],
    description: "Perl automated HTTP library."
  },
  {
    id: "axios",
    name: "axios",
    category: "scraper",
    patterns: ["axios/"],
    description: "Default User-Agent for Node.js axios client."
  },
  {
    id: "node-fetch",
    name: "node-fetch",
    category: "scraper",
    patterns: ["node-fetch"],
    description: "Default User-Agent for node-fetch."
  },
  {
    id: "undici",
    name: "undici",
    category: "scraper",
    patterns: ["undici"],
    description: "Default User-Agent for Node.js undici client."
  },
  {
    id: "httrack",
    name: "HTTrack",
    category: "scraper",
    patterns: ["httrack"],
    robotsToken: "HTTrack",
    description: "Website copier and offline browser tool."
  },
  {
    id: "colly",
    name: "Colly",
    category: "scraper",
    patterns: ["colly"],
    description: "Go web scraping framework."
  },
  {
    id: "mechanize",
    name: "Mechanize",
    category: "scraper",
    patterns: ["mechanize"],
    description: "Automated stateful browsing library."
  },

  // --- Headless Browsers & Automation Frameworks ---
  {
    id: "headless-chrome",
    name: "HeadlessChrome",
    category: "headless",
    patterns: ["headlesschrome"],
    description: "Headless Chromium browser instance."
  },
  {
    id: "phantomjs",
    name: "PhantomJS",
    category: "headless",
    patterns: ["phantomjs"],
    description: "Scriptable headless WebKit browser."
  },
  {
    id: "playwright",
    name: "Playwright",
    category: "headless",
    patterns: ["playwright"],
    description: "Browser automation framework."
  },
  {
    id: "puppeteer",
    name: "Puppeteer",
    category: "headless",
    patterns: ["puppeteer"],
    description: "Headless Chromium automation library."
  },
  {
    id: "selenium",
    name: "Selenium",
    category: "headless",
    patterns: ["selenium", "webdriver"],
    description: "WebDriver-based browser automation."
  },

  // --- Search Engines (allowed by default to preserve SEO) ---
  {
    id: "googlebot",
    name: "Googlebot",
    category: "search-engine",
    patterns: ["googlebot"],
    robotsToken: "Googlebot",
    operator: "Google",
    description: "Google Search indexing crawler."
  },
  {
    id: "bingbot",
    name: "Bingbot",
    category: "search-engine",
    patterns: ["bingbot"],
    robotsToken: "Bingbot",
    operator: "Microsoft",
    description: "Microsoft Bing indexing crawler."
  },
  {
    id: "duckduckbot",
    name: "DuckDuckBot",
    category: "search-engine",
    patterns: ["duckduckbot"],
    robotsToken: "DuckDuckBot",
    operator: "DuckDuckGo",
    description: "DuckDuckGo search crawler."
  },
  {
    id: "applebot",
    name: "Applebot",
    category: "search-engine",
    patterns: ["applebot"],
    robotsToken: "Applebot",
    operator: "Apple",
    description: "Apple Search/Siri crawler."
  },
  {
    id: "yandexbot",
    name: "YandexBot",
    category: "search-engine",
    patterns: ["yandexbot"],
    robotsToken: "YandexBot",
    operator: "Yandex",
    description: "Yandex search crawler."
  },
  {
    id: "baiduspider",
    name: "Baiduspider",
    category: "search-engine",
    patterns: ["baiduspider"],
    robotsToken: "Baiduspider",
    operator: "Baidu",
    description: "Baidu search crawler."
  },
  {
    id: "slurp",
    name: "Yahoo Slurp",
    category: "search-engine",
    patterns: ["yahoo! slurp"],
    robotsToken: "Slurp",
    operator: "Yahoo",
    description: "Yahoo search crawler."
  }
];

function freezeSignature(signature: BotSignature): BotSignature {
  return Object.freeze({
    ...signature,
    patterns: Object.freeze([...signature.patterns])
  });
}

export const DEFAULT_BOT_SIGNATURES: readonly BotSignature[] = Object.freeze(
  RAW_SIGNATURES.map(freezeSignature)
);

export function getSignaturesByCategory(
  category: Exclude<BotCategory, "unknown">,
  signatures: readonly BotSignature[] = DEFAULT_BOT_SIGNATURES
): readonly BotSignature[] {
  return signatures.filter((signature) => signature.category === category);
}
