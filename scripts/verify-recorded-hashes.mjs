#!/usr/bin/env node
// Read-only verification of the recorded Stellar testnet hashes in
// evidence/attested-collateral-run.json against Horizon testnet.
//
// Fail-closed contract:
// - A hash is VERIFIED only when Horizon returns HTTP 200, the returned
//   hash equals the recorded hash, successful === true, and the ledger
//   equals the recorded ledger.
// - Any network error, timeout, non-200, or field mismatch is reported as
//   UNKNOWN or MISMATCH. Nothing is ever upgraded to verified on a guess.
// - Exit code 0 only when every recorded hash verifies. Otherwise exit 2.
// - Read-only: GET requests only. No keys, no signing, no mainnet.
//
// Usage:
//   node scripts/verify-recorded-hashes.mjs [--out evidence/recorded-hash-verification.json]
//   HORIZON_TESTNET_URL=https://horizon-testnet.stellar.org node scripts/verify-recorded-hashes.mjs

import { readFile, writeFile } from "node:fs/promises";

const HORIZON = (process.env.HORIZON_TESTNET_URL || "https://horizon-testnet.stellar.org").replace(/\/$/, "");
const TIMEOUT_MS = Number(process.env.HORIZON_TIMEOUT_MS || 8000);
const CONCURRENCY = 4;

const evidenceUrl = new URL("../evidence/attested-collateral-run.json", import.meta.url);
const evidence = JSON.parse(await readFile(evidenceUrl, "utf8"));

function collect() {
  const rows = [];
  const push = (label, hash, ledger) => {
    rows.push({ label, hash, recordedLedger: ledger ?? null });
  };
  push("testAsset.upload", evidence.testAsset?.uploadHash, evidence.testAsset?.uploadLedger);
  push("testAsset.create", evidence.testAsset?.createHash, evidence.testAsset?.createLedger);
  push("guard.upload", evidence.guard?.uploadHash, evidence.guard?.uploadLedger);
  push("guard.create", evidence.guard?.createHash, evidence.guard?.createLedger);
  for (const [label, step] of Object.entries(evidence.steps || {})) {
    // Simulations have neither field. Keep incomplete records visible as failures.
    if (step && typeof step === "object" && ("hash" in step || "ledger" in step)) {
      push(`steps.${label}`, step.hash, step.ledger);
    }
  }
  const seen = new Set();
  return rows.filter((row) => {
    const key = JSON.stringify([row.hash, row.recordedLedger]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

async function verifyOne(row) {
  if (typeof row.hash !== "string" || !/^[0-9a-f]{64}$/.test(row.hash)
      || !Number.isSafeInteger(row.recordedLedger) || row.recordedLedger <= 0) {
    return { ...row, status: "UNKNOWN", reason: "invalid recorded hash or ledger", ms: 0 };
  }
  const url = `${HORIZON}/transactions/${row.hash}`;
  const started = Date.now();
  let res;
  try {
    res = await fetch(url, {
      method: "GET",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (err) {
    return {
      ...row,
      status: "UNKNOWN",
      reason: err?.name === "TimeoutError" || err?.name === "AbortError"
        ? `timeout after ${TIMEOUT_MS}ms`
        : `network error: ${err?.cause?.code || err?.message || String(err)}`,
      ms: Date.now() - started,
    };
  }
  const ms = Date.now() - started;
  if (res.status !== 200) {
    return { ...row, status: "UNKNOWN", reason: `Horizon HTTP ${res.status}`, ms };
  }
  let body;
  try {
    body = await res.json();
  } catch {
    return { ...row, status: "UNKNOWN", reason: "Horizon returned non-JSON body", ms };
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ...row, status: "UNKNOWN", reason: "Horizon returned invalid transaction data", ms };
  }
  const problems = [];
  if (body.hash !== row.hash) problems.push(`hash mismatch: horizon=${body.hash}`);
  if (body.successful !== true) problems.push(`successful=${body.successful}`);
  if (body.ledger !== row.recordedLedger) {
    problems.push(`ledger mismatch: recorded=${row.recordedLedger} horizon=${body.ledger}`);
  }
  if (problems.length) {
    return { ...row, status: "MISMATCH", reason: problems.join("; "), horizonLedger: body.ledger ?? null, ms };
  }
  return {
    ...row,
    status: "VERIFIED",
    horizonLedger: body.ledger,
    successful: true,
    createdAt: body.created_at ?? null,
    sourceAccount: body.source_account ?? null,
    operationCount: body.operation_count ?? null,
    ms,
  };
}

const rows = collect();
const results = new Array(rows.length);
let next = 0;
async function worker() {
  while (next < rows.length) {
    const i = next++;
    results[i] = await verifyOne(rows[i]);
  }
}
await Promise.all(Array.from({ length: Math.min(CONCURRENCY, rows.length) }, worker));

const verified = results.filter((r) => r.status === "VERIFIED").length;
const summary = {
  product: "Fonsara Attested Collateral Guard, recorded hash verification",
  network: "stellar:testnet",
  horizon: HORIZON,
  checkedAt: new Date().toISOString(),
  sourceEvidence: "evidence/attested-collateral-run.json",
  recordedAt: evidence.recordedAt ?? null,
  guardContractId: evidence.guard?.contractId ?? null,
  testAssetContractId: evidence.testAsset?.contractId ?? null,
  total: results.length,
  verified,
  unknown: results.filter((r) => r.status === "UNKNOWN").length,
  mismatch: results.filter((r) => r.status === "MISMATCH").length,
  verdict: verified === results.length && results.length > 0 ? "ALL_VERIFIED" : "FAIL_CLOSED_NOT_ALL_VERIFIED",
  claimLimits: [
    "Horizon verification proves these transactions exist on Stellar testnet, succeeded, and sit in the recorded ledgers.",
    "It does not prove a real-world asset, real reserves, a production attestor, custody, liquidation, or mainnet readiness.",
    "Rejected borrows and tampered attestations in the spike were RPC simulations with exact contract errors, so they have no transaction hash to verify.",
  ],
  results,
};

for (const r of results) {
  const ledger = r.horizonLedger ?? r.recordedLedger ?? "-";
  console.log(`${r.status.padEnd(8)} ${r.label.padEnd(34)} ledger=${ledger} ${r.hash}${r.reason ? ` (${r.reason})` : ""}`);
}
console.log(`\n${summary.verdict}: ${verified}/${results.length} recorded testnet hashes verified via Horizon read-only (${HORIZON}).`);

const outIdx = process.argv.indexOf("--out");
if (outIdx !== -1 && process.argv[outIdx + 1]) {
  const outUrl = new URL(`../${process.argv[outIdx + 1]}`, import.meta.url);
  await writeFile(outUrl, JSON.stringify(summary, null, 2) + "\n");
  console.log(`Wrote ${process.argv[outIdx + 1]}`);
}

process.exit(summary.verdict === "ALL_VERIFIED" ? 0 : 2);
