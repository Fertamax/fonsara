#!/usr/bin/env node
// Headless click test for site/index.html (Fonsara consumer
// copy, borrow check). Local only: file:// page, no login,
// no publish. Network calls are the page's own read-only live data and
// recorded hash quorum verification against Horizon testnet plus two
// Soroban RPC providers. VERIFIED only when at least two providers
// agree. UNKNOWN fail-closed otherwise. Set VERIFY_RECORDED_STRICT=1
// to require 31/31 verified.
//
// Needs playwright-core and a Chromium binary. Resolution order:
//   PLAYWRIGHT_CORE_PATH, bare "playwright-core", ~/workspace/camofox-browser
//   CHROMIUM_PATH, ~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome
//
// Usage: node scripts/reset-ui-test.mjs [--screenshots]

import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

async function loadPlaywright() {
  const candidates = [
    process.env.PLAYWRIGHT_CORE_PATH,
    "playwright-core",
    join(homedir(), "workspace/camofox-browser/node_modules/playwright-core/index.mjs"),
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      const mod = await import(c.startsWith("/") ? pathToFileURL(c).href : c);
      if (mod.chromium) return mod;
    } catch { /* try next */ }
  }
  throw new Error("playwright-core not found. Set PLAYWRIGHT_CORE_PATH.");
}
function findChromium() {
  if (process.env.CHROMIUM_PATH && existsSync(process.env.CHROMIUM_PATH)) return process.env.CHROMIUM_PATH;
  const base = join(homedir(), ".cache/ms-playwright");
  if (existsSync(base)) {
    for (const dir of readdirSync(base).filter((d) => d.startsWith("chromium-")).sort().reverse()) {
      const p = join(base, dir, "chrome-linux64/chrome");
      if (existsSync(p)) return p;
    }
    for (const dir of readdirSync(base).filter((d) => d.startsWith("chromium_headless_shell-")).sort().reverse()) {
      const p = join(base, dir, "chrome-headless-shell-linux64/chrome-headless-shell");
      if (existsSync(p)) return p;
    }
  }
  return undefined;
}

const { chromium } = await loadPlaywright();
const pageUrl = new URL("../site/index.html", import.meta.url).href;
const screenshots = process.argv.includes("--screenshots");
let passed = 0, failed = 0;
function check(name, cond, extra = "") {
  if (cond) { passed++; console.log(`PASS ${name}`); }
  else { failed++; console.log(`FAIL ${name} ${extra}`); }
}
const text = async (page, sel) => (await page.locator(sel).textContent())?.trim() ?? "";
async function waitText(page, sel, needle, timeout = 15000) {
  await page.waitForFunction(
    ([s, n]) => document.querySelector(s)?.textContent?.includes(n),
    [sel, needle], { timeout }
  );
}
async function noOverflow(page, label) {
  const m = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    bodyScrollWidth: document.body.scrollWidth,
  }));
  check(`${label} no horizontal overflow`, m.scrollWidth <= m.innerWidth + 1 && m.bodyScrollWidth <= m.innerWidth + 1, JSON.stringify(m));
}

// Chromium does not inherit proxy env vars. If this machine egresses via a
// proxy, hand it to the browser explicitly (never printed) so the page's
// read-only Horizon fetch takes the same route as Node and curl.
function proxyFromEnv() {
  const raw = process.env.https_proxy || process.env.HTTPS_PROXY || process.env.http_proxy || process.env.HTTP_PROXY;
  if (!raw) return undefined;
  try {
    const u = new URL(raw);
    const proxy = { server: `${u.protocol}//${u.host}` };
    if (u.username) proxy.username = decodeURIComponent(u.username);
    if (u.password) proxy.password = decodeURIComponent(u.password);
    return proxy;
  } catch { return undefined; }
}
const browser = await chromium.launch({ executablePath: findChromium(), args: ["--no-sandbox"], proxy: proxyFromEnv() });
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (msg) => { if (msg.type() === "error") errors.push(`console: ${msg.text()}`); });
  await page.goto(pageUrl);
  await waitText(page, "#chain-count", "1");

  check("home page active first", await page.locator("#page-home.active").count() === 1);
  check("console page hidden on home, page to page not scroll", await page.locator("#page-console.active").count() === 0);
  const homeText = await page.locator("#page-home").textContent();
  check("home says what Fonsara provides", homeText.includes("What Fonsara provides"));
  check("home says how to use Fonsara", homeText.includes("How to use Fonsara"));
  check("home says what is inside Fonsara", homeText.includes("What is inside Fonsara"));
  check("home has no project type language", !/two (different )?(project|types)|type one|type two|hackathon/i.test(homeText));
  check("central backend UNKNOWN on local file, fail closed", (await text(page, "#backend-state")).includes("UNKNOWN"));
  await page.click('nav.tabs button[data-page="console"]');
  check("console page active after nav click", await page.locator("#page-console.active").count() === 1);
  check("home page hidden after nav click", await page.locator("#page-home.active").count() === 0);
  check("initial state NO_ATTESTATION", (await text(page, "#guard-state")).includes("NO_ATTESTATION"));
  check("initial reason #1", (await text(page, "#reason-code")).includes("#1"));
  check("simulated label visible", (await page.locator("body").textContent()).includes("Simulated"));
  check("recorded label visible", (await page.locator("body").textContent()).includes("Recorded"));
  await noOverflow(page, "desktop initial");

  // Borrow with no attestation must fail and be recorded.
  await page.click("#btn-borrow");
  await waitText(page, "#out-main", "BORROW STOPPED");
  check("borrow without attestation stopped", true);
  check("failed borrow recorded", Number(await text(page, "#chain-failed")) >= 1);

  // Guided run mirrors the recorded guard run.
  await page.click("#btn-guided");
  await waitText(page, "#out-main", "GUIDED LOOP COMPLETE", 30000);
  check("guided final collateral 15", (await text(page, "#pos-collateral")) === "15 units", await text(page, "#pos-collateral"));
  check("guided final debt $4.00", (await text(page, "#pos-debt")) === "$4.00", await text(page, "#pos-debt"));
  check("guided ends RENEWED_OPEN", (await text(page, "#guard-state")).includes("RENEWED_OPEN"), await text(page, "#guard-state"));
  const failedCount = Number(await text(page, "#chain-failed"));
  check("guided failures kept >= 9", failedCount >= 9, `failed=${failedCount}`);
  const entryCount = Number(await text(page, "#chain-count"));
  check("guided entries >= 25", entryCount >= 25, `entries=${entryCount}`);
  await noOverflow(page, "desktop guided");
  if (screenshots) {
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(500);
    await page.screenshot({ path: new URL("../site/maksimal-2026-12-25-desktop-console.png", import.meta.url).pathname, fullPage: false });
    await page.click('nav.tabs button[data-page="home"]');
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(500);
    await page.screenshot({ path: new URL("../site/maksimal-2026-12-25-desktop-home.png", import.meta.url).pathname, fullPage: false });
    await page.click('nav.tabs button[data-page="console"]');
  }

  const gatesText = await page.locator("#decision-gates").textContent();
  check("decision panel lists eight gates", ["Payment asset provenance","Attestation API SLA and PQ receipt","RWA collateral","Reserve attestation","Oracle price","Borrower credential","Cross-chain provenance","Borrower spending mandate"].every((g) => gatesText.includes(g)));
  check("decision panel verdict open after guided", (await text(page, "#decision-verdict")).includes("DECISION: BORROW OPEN"));

  // Record tab and chain verification.
  await page.click('nav.tabs button[data-page="record"]');
  check("record entries rendered", (await page.locator("#chain-list .entry").count()) === entryCount);
  await page.click("#btn-verify-chain");
  await waitText(page, "#chain-verify-state", "chain intact");
  check("hash chain verifies", true);
  await noOverflow(page, "desktop record");

  // Manual failure shapes.
  await page.click('nav.tabs button[data-page="console"]');
  await page.click("#btn-reset");
  await waitText(page, "#guard-state", "NO_ATTESTATION");
  await page.selectOption("#asset", "fake");
  await page.click("#btn-add");
  await waitText(page, "#out-main", "ASSET MISMATCH");
  check("lookalike asset refused", (await text(page, "#pos-collateral")) === "0 units");
  await page.selectOption("#asset", "official");
  await page.fill("#add-amt", "10");
  await page.click("#btn-add");
  await waitText(page, "#out-main", "COLLATERAL ADDED");
  check("official collateral deposited", (await text(page, "#pos-collateral")) === "10 units");

  await page.click("#btn-provider");
  await waitText(page, "#provider-state", "timeout");
  await page.click("#btn-attest");
  await waitText(page, "#out-main", "PROVIDER TIMEOUT, UNKNOWN");
  check("provider timeout fail-closed UNKNOWN", (await text(page, "#att-stored")) === "none");
  await page.click("#btn-provider");
  await waitText(page, "#provider-state", "online");
  await page.click("#btn-attest");
  await waitText(page, "#guard-state", "FRESH_OPEN");
  check("fresh attestation opens guard", true);
  check("coverage 105 percent", (await text(page, "#att-coverage")).includes("105.0 percent"), await text(page, "#att-coverage"));
  check("deviation 100 bps", (await text(page, "#att-deviation")).includes("100 bps"), await text(page, "#att-deviation"));
  check("purchase merchant signatures 1", (await text(page, "#merchant-sigs")) === "1");
  check("PQ receipt digest present", /^[0-9a-f]{64}$/.test(await text(page, "#receipt-digest")));

  // Fake payment asset stops before signing and consumes nothing.
  await page.selectOption("#payment-asset", "fake");
  await page.click("#btn-attest");
  await waitText(page, "#out-main", "PAYMENT BLOCKED");
  check("fake payment merchant signatures 0", (await text(page, "#merchant-sigs")) === "0");
  check("fake payment keeps stored attestation", (await text(page, "#guard-state")).includes("FRESH_OPEN"));
  await page.selectOption("#payment-asset", "official");

  // SLA breach refunds, bundle not consumed, borrow not attempted.
  await page.selectOption("#sla-mode", "slow");
  await page.click("#btn-attest");
  await waitText(page, "#out-main", "SLA BREACH");
  check("SLA breach keeps stored attestation", (await text(page, "#guard-state")).includes("FRESH_OPEN"));
  await page.selectOption("#sla-mode", "fast");

  await page.fill("#mandate-cap", "10");
  await page.fill("#borrow-amt", "6");
  await page.click("#btn-borrow");
  await waitText(page, "#out-main", "ABOVE LTV CAP");
  check("borrow above LTV refused", (await text(page, "#pos-debt")) === "$0.00");
  await page.fill("#mandate-cap", "5");
  await page.fill("#borrow-amt", "4");
  await page.click("#btn-borrow");
  await waitText(page, "#out-main", "BORROW ALLOWED");
  check("borrow $4 allowed fresh", (await text(page, "#pos-debt")) === "$4.00");

  await page.click("#btn-clock-61m");
  await waitText(page, "#guard-state", "STALE");
  check("clock advance makes stale #2", (await text(page, "#reason-code")).includes("#2"));
  await page.fill("#borrow-amt", "1");
  await page.click("#btn-borrow");
  await waitText(page, "#out-main", "BORROW STOPPED");
  check("borrow stopped while stale", (await text(page, "#pos-debt")) === "$4.00");
  await page.fill("#repay-amt", "1");
  await page.click("#btn-repay");
  await waitText(page, "#out-main", "REPAY ALLOWED");
  check("repay allowed while stale", (await text(page, "#pos-debt")) === "$3.00");
  await page.fill("#add-amt", "5");
  await page.click("#btn-add");
  await waitText(page, "#out-main", "COLLATERAL ADDED");
  check("add collateral allowed while stale", (await text(page, "#pos-collateral")) === "15 units");

  const storedBefore = await text(page, "#att-stored");
  await page.click("#btn-tamper");
  await waitText(page, "#out-main", "ATTESTATION REJECTED");
  check("tamper rejected, stored unchanged", (await text(page, "#att-stored")) === storedBefore);
  await page.click("#btn-wrong");
  await waitText(page, "#out-main", "does not recognize");
  check("wrong attestor rejected", (await text(page, "#att-stored")) === storedBefore);

  await page.click("#btn-under");
  await waitText(page, "#guard-state", "UNDER_RESERVED");
  check("under-reserved closes #3", (await text(page, "#reason-code")).includes("#3"));
  await page.click("#btn-deviation");
  await waitText(page, "#guard-state", "ORACLE_DEVIATION");
  check("oracle deviation closes #4", (await text(page, "#reason-code")).includes("#4"));
  check("deviation 1000 bps shown", (await text(page, "#att-deviation")).includes("1000 bps"), await text(page, "#att-deviation"));

  await page.click("#btn-renew");
  await waitText(page, "#guard-state", "RENEWED_OPEN");
  check("renewal reopens guard", true);
  await page.fill("#borrow-amt", "1");
  await page.click("#btn-borrow");
  await waitText(page, "#out-main", "BORROW ALLOWED");
  check("borrow after renewal, debt $4.00", (await text(page, "#pos-debt")) === "$4.00");

  // Simulated compliance gates feed the same borrow decision.
  await page.selectOption("#credential", "expired");
  await waitText(page, "#guard-state", "CREDENTIAL_BLOCKED");
  await page.fill("#borrow-amt", "1");
  await page.click("#btn-borrow");
  await waitText(page, "#out-main", "BORROW STOPPED, CREDENTIAL");
  check("expired credential blocks borrow, debt unchanged", (await text(page, "#pos-debt")) === "$4.00");
  await page.click("#btn-credential-renew");
  await waitText(page, "#guard-state", "RENEWED_OPEN");
  check("credential renewal reopens decision", true);
  await page.selectOption("#provenance", "mismatch");
  await waitText(page, "#guard-state", "PROVENANCE_BLOCKED");
  await page.click("#btn-borrow");
  await waitText(page, "#out-main", "BORROW STOPPED, PROVENANCE");
  check("provenance mismatch blocks borrow", (await text(page, "#pos-debt")) === "$4.00");
  await page.selectOption("#provenance", "verified");
  await waitText(page, "#guard-state", "RENEWED_OPEN");
  await page.fill("#mandate-cap", "0.5");
  await page.click("#btn-borrow");
  await waitText(page, "#out-main", "BORROWER MANDATE CAP");
  check("borrower mandate cap blocks borrow", (await text(page, "#pos-debt")) === "$4.00");
  await page.fill("#mandate-cap", "5");
  check("freshness limit is 3600s not 24h", !(await page.locator("body").textContent()).includes("24 hours"));

  // Recorded proof: 31 rows, live quorum read-only, fail-closed labels.
  await page.click('nav.tabs button[data-page="recorded"]');
  check("recorded rows = 31", (await page.locator("#recorded-groups .row").count()) === 31);
  await page.click("#btn-verify-recorded");
  await page.waitForFunction(
    () => /verified by at least two providers/.test(document.querySelector("#recorded-summary")?.textContent || ""),
    null, { timeout: 60000 }
  );
  const summary = await text(page, "#recorded-summary");
  console.log(`INFO recorded summary: ${summary}`);
  const m = summary.match(/(\d+) of 31 verified.* (\d+) unknown, (\d+) mismatch/);
  check("recorded summary counts sum to 31", !!m && Number(m[1]) + Number(m[2]) + Number(m[3]) === 31, summary);
  if (process.env.VERIFY_RECORDED_STRICT === "1") {
    check("recorded strict 31/31 verified", !!m && Number(m[1]) === 31, summary);
  }
  await noOverflow(page, "desktop recorded");
  await page.click('nav.tabs button[data-page="limits"]');
  check("limits state no paying customers", (await page.locator("#page-limits").textContent()).includes("No paying customers yet"));
  await noOverflow(page, "desktop limits");

  // Hostile hash cannot inject a selector or markup, page falls to home.
  await page.evaluate(() => { location.hash = '"><img src=x onerror=alert(1)>'; });
  await page.waitForTimeout(300);
  check("hostile hash falls back to home, no injected img", await page.locator("#page-home.active").count() === 1 && await page.locator("img").count() === 0);
  await page.goBack();
  await page.waitForTimeout(300);
  check("browser back returns to a real page", await page.locator("section.page.active").count() === 1);

  // Mobile viewport, fresh page, guided loop again.
  const mobile = await browser.newPage({ viewport: { width: 390, height: 844 } });
  mobile.on("pageerror", (e) => errors.push(`mobile pageerror: ${e.message}`));
  mobile.on("console", (msg) => { if (msg.type() === "error") errors.push(`mobile console: ${msg.text()}`); });
  await mobile.goto(pageUrl);
  await waitText(mobile, "#chain-count", "1");
  await noOverflow(mobile, "mobile home");
  check("mobile home active first", await mobile.locator("#page-home.active").count() === 1);
  await mobile.click("#btn-home-guided");
  await waitText(mobile, "#out-main", "GUIDED LOOP COMPLETE", 30000);
  check("mobile guided final debt $4.00", (await text(mobile, "#pos-debt")) === "$4.00");
  await noOverflow(mobile, "mobile guided");
  await mobile.click('nav.tabs button[data-page="record"]');
  await noOverflow(mobile, "mobile record");
  await mobile.click('nav.tabs button[data-page="recorded"]');
  await noOverflow(mobile, "mobile recorded");
  if (screenshots) {
    await mobile.click('nav.tabs button[data-page="home"]');
    await mobile.evaluate(() => window.scrollTo(0, 0));
    await mobile.waitForTimeout(500);
    await mobile.screenshot({ path: new URL("../site/maksimal-2026-12-25-mobile-home.png", import.meta.url).pathname, fullPage: false });
    await mobile.click('nav.tabs button[data-page="console"]');
    await mobile.evaluate(() => window.scrollTo(0, 0));
    await mobile.waitForTimeout(500);
    await mobile.screenshot({ path: new URL("../site/maksimal-2026-12-25-mobile-console.png", import.meta.url).pathname, fullPage: false });
    await mobile.click('nav.tabs button[data-page="recorded"]');
    await mobile.evaluate(() => window.scrollTo(0, 0));
    await mobile.waitForTimeout(500);
    await mobile.screenshot({ path: new URL("../site/maksimal-2026-12-25-mobile-proof.png", import.meta.url).pathname, fullPage: false });
  }
  await mobile.close();

  // Horizon fetch failures in a proxied VM surface as resource console
  // errors and UNKNOWN rows. That is the fail-closed path, reported as
  // INFO, not hidden. Any other page or console error still fails.
  const resourceErrors = errors.filter((e) => e.includes("Failed to load resource"));
  const realErrors = errors.filter((e) => !e.includes("Failed to load resource"));
  if (resourceErrors.length) console.log(`INFO ${resourceErrors.length} resource load errors (Horizon fetch route in this VM), rows stayed UNKNOWN fail-closed`);
  check("no page or console errors besides Horizon resource route", realErrors.length === 0, realErrors.join(" | "));
} finally {
  await browser.close();
}
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
