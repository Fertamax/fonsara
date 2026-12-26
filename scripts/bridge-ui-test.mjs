#!/usr/bin/env node
// Headless click test for the Fonsara bridge checkout page, staging
// local only. file:// page, no login, no publish, no secret. The
// page's own read-only live refresh may reach Horizon testnet or
// stay UNKNOWN, this test does not depend on it. External requests
// are aborted so the result is deterministic offline.
//
// Usage: node scripts/bridge-ui-test.mjs [--screenshots]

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
const pageUrl = new URL("../site/index.html#bridge", import.meta.url).href;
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
    [sel, needle], { timeout },
  );
}
async function noOverflow(page, label) {
  const m = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    bodyScrollWidth: document.body.scrollWidth,
  }));
  check(`${label} no horizontal overflow`,
    m.scrollWidth <= m.innerWidth + 1 && m.bodyScrollWidth <= m.innerWidth + 1,
    JSON.stringify(m));
}

async function scenario(browser, label, viewport, shotPath) {
  const context = await browser.newContext({ viewport });
  const page = await context.newPage();
  await page.route("https://**", (route) => route.abort());
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(pageUrl);
  await page.waitForSelector("#page-bridge.active");
  check(`${label} bridge page active`, true);
  check(`${label} honesty banner`, (await text(page, "#page-bridge")).includes("not a real bridge"));
  check(`${label} no secret asked copy`, (await text(page, "#page-bridge")).includes("never asks for a secret"));

  // Real wallet absent in this browser, honest WALLET_NOT_FOUND.
  await page.selectOption("#bridge-route", "solana_usdc_bridge");
  await page.click("#btn-bridge-wallet");
  await waitText(page, "#bridge-wallet-status", "WALLET_NOT_FOUND");
  check(`${label} real wallet not found honest`, true);
  await page.selectOption("#bridge-route", "idr_anchor_onramp");
  // Wallet mock connect, non custody, separate labeled simulation.
  await page.click("#btn-bridge-mock");
  await waitText(page, "#bridge-wallet-status", "CONNECTED_MOCK_NON_CUSTODY");
  check(`${label} mock wallet connected`, (await text(page, "#bridge-wallet-address")).startsWith("mock-wallet-"));

  // Rupiah route quote, unsigned confirm blocked, sign, confirm, pay refresh.
  await page.click("#btn-bridge-quote");
  await waitText(page, "#bridge-status", "QUOTED_SIMULATED_TESTNET");
  check(`${label} idr net 99.45`, (await text(page, "#bridge-net")).includes("99.45"));
  check(`${label} idr fee shown`, (await text(page, "#bridge-q-fee")).includes("0.55"));
  await page.click("#btn-bridge-confirm");
  await waitText(page, "#bridge-status", "BLOCKED_UNKNOWN");
  check(`${label} unsigned confirm blocked`, (await text(page, "#bridge-out")).includes("wallet_intent_unsigned_UNKNOWN"));
  await page.click("#btn-bridge-sign");
  await waitText(page, "#bridge-wallet-intent", "INTENT_SIGNED_MOCK");
  await page.click("#btn-bridge-confirm");
  await waitText(page, "#bridge-status", "COMPLETED_SIMULATED_TESTNET");
  check(`${label} idr completed simulated`, (await text(page, "#bridge-sigs")) === "0");
  await page.click("#btn-bridge-pay-refresh");
  await waitText(page, "#bridge-status", "PAID_SIMULATED_TESTNET");
  check(`${label} refresh api paid simulated`, (await text(page, "#bridge-out")).includes("attestation refresh API"));

  // Cross chain routes Solana, BNB, ETH.
  const routes = [
    ["solana_usdc_bridge", "99.69"],
    ["bnb_usdc_bridge", "99.64"],
    ["eth_usdc_bridge", "99.58"],
  ];
  for (const [route, net] of routes) {
    await page.selectOption("#bridge-route", route);
    await page.click("#btn-bridge-quote");
    await waitText(page, "#bridge-net", net);
    check(`${label} ${route} net ${net}`, true);
    await page.click("#btn-bridge-sign");
    await waitText(page, "#bridge-wallet-intent", "INTENT_SIGNED_MOCK");
    await page.click("#btn-bridge-confirm");
    await waitText(page, "#bridge-status", "COMPLETED_SIMULATED_TESTNET");
    check(`${label} ${route} completed simulated`, (await text(page, "#bridge-out")).includes("DESCRIPTOR_OK_SOURCE_FINALITY_UNKNOWN"));
  }
  if (screenshots) {
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: shotPath });
    console.log(`SCREENSHOT ${shotPath}`);
  }

  // Unknown bridge descriptor fails closed.
  await page.selectOption("#bridge-operator", "unknown-bridge");
  await page.click("#btn-bridge-quote");
  await waitText(page, "#bridge-status", "QUOTED_SIMULATED_TESTNET");
  await page.click("#btn-bridge-sign");
  await page.click("#btn-bridge-confirm");
  await waitText(page, "#bridge-status", "BLOCKED_UNKNOWN");
  check(`${label} unknown bridge blocked`, (await text(page, "#bridge-out")).includes("provenance_bridge_not_allowlisted_UNKNOWN"));
  await page.selectOption("#bridge-operator", "fonsara-testnet-bridge-descriptor-1");

  // Adapter UNKNOWN fails closed.
  await page.selectOption("#bridge-adapter", "UNKNOWN");
  await page.click("#btn-bridge-quote");
  await waitText(page, "#bridge-out", "adapter_state_UNKNOWN_fail_closed");
  check(`${label} adapter UNKNOWN blocked`, (await text(page, "#bridge-status")) === "BLOCKED_UNKNOWN");
  await page.selectOption("#bridge-adapter", "simulated_ready");

  // Expiry fails closed.
  await page.selectOption("#bridge-route", "idr_anchor_onramp");
  await page.click("#btn-bridge-quote");
  await waitText(page, "#bridge-status", "QUOTED_SIMULATED_TESTNET");
  await page.click("#btn-bridge-sign");
  await page.click("#btn-bridge-expire");
  await page.click("#btn-bridge-confirm");
  await waitText(page, "#bridge-out", "quote_expired");
  check(`${label} expired quote blocked`, (await text(page, "#bridge-status")) === "BLOCKED_UNKNOWN");

  // Record chain intact with blocked entries kept.
  await page.click("#btn-bridge-verify");
  await waitText(page, "#bridge-chain-verify", "chain intact");
  const entries = Number(await text(page, "#bridge-chain-count"));
  const blockedCount = Number(await text(page, "#bridge-chain-blocked"));
  check(`${label} chain entries kept`, entries >= 15, `entries=${entries}`);
  check(`${label} blocked entries kept`, blockedCount >= 4, `blocked=${blockedCount}`);
  check(`${label} no page errors`, errors.length === 0, errors.join(" | "));
  await noOverflow(page, label);
  await context.close();
}

const browser = await chromium.launch({ executablePath: findChromium(), args: ["--no-sandbox"] });
try {
  await scenario(browser, "desktop", { width: 1280, height: 900 },
    new URL("../site/bridge-checkout-2026-12-25-desktop.png", import.meta.url).pathname);
  await scenario(browser, "mobile", { width: 390, height: 844 },
    new URL("../site/bridge-checkout-2026-12-25-mobile.png", import.meta.url).pathname);
} finally {
  await browser.close();
}
console.log(`BRIDGE_UI ${passed}/${passed + failed} passed`);
if (failed) process.exitCode = 1;
