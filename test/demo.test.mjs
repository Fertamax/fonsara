import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

function runDemo(t, { status = 200, successful = true, bodyMissing = false, step } = {}) {
  const cwd = mkdtempSync(join(tmpdir(), "fonsara-demo-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  mkdirSync(join(cwd, "scripts"));
  mkdirSync(join(cwd, "evidence"));
  const script = "scripts/verify-recorded-hashes.mjs";
  copyFileSync(new URL("../" + script, import.meta.url), join(cwd, script));
  const evidence = {
    testAsset: { uploadHash: "a".repeat(64), uploadLedger: 1, createHash: "b".repeat(64), createLedger: 1 },
    guard: { uploadHash: "c".repeat(64), uploadLedger: 1, createHash: "d".repeat(64), createLedger: 1 },
    steps: { simulation: { error: 2 }, borrow: step },
  };
  writeFileSync(join(cwd, "evidence/attested-collateral-run.json"), JSON.stringify(evidence));

  // Vary only the first response. Later successes must preserve a failure.
  const mock = `
    globalThis.fetch = async (url) => {
      const hash = url.split("/").pop();
      const first = hash === "a".repeat(64);
      const body = { hash, ledger: 1, successful: first ? ${successful} : true };
      return Response.json(first && ${bodyMissing} ? null : body, { status: first ? ${status} : 200 });
    };
    await import("./${script}");
  `;
  return spawnSync(process.execPath, ["--input-type=module", "-e", mock], { cwd, encoding: "utf8" });
}

test("demo verifies all recorded transactions and skips simulations", (t) => {
  const result = runDemo(t);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /ALL_VERIFIED: 4\/4/);
});

for (const [label, options] of [
  ["unsuccessful transaction", { successful: false }],
  ["unexpected HTTP success status", { status: 202 }],
  ["null Horizon response", { bodyMissing: true }],
  ["malformed recorded hash", { step: { hash: "invalid", ledger: 1 } }],
  ["missing recorded ledger", { step: { hash: "e".repeat(64) } }],
]) {
  test("demo fails closed on " + label, (t) => {
    const result = runDemo(t, options);
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stdout, /FAIL_CLOSED_NOT_ALL_VERIFIED/);
  });
}
