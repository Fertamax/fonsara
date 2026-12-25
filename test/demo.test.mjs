import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

// Run the real CLI with offline Horizon and Soroban reads. Only the first
// transaction varies, so later successful reads must preserve a failure.
function runDemo(firstTransaction) {
  const script = `
    import { rpc } from "@stellar/stellar-sdk";
    rpc.Server.prototype.getLedgerEntries = async () => ({ entries: [] });
    let first = true;
    globalThis.fetch = async (url) => {
      if (url.includes("/accounts/")) return Response.json({ flags: {} });
      const result = first ? ${JSON.stringify(firstTransaction)} : { successful: true };
      first = false;
      return Response.json(result);
    };
    await import("./scripts/demo.mjs");
  `;
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    cwd: new URL("../", import.meta.url),
    encoding: "utf8",
  });
  assert.match(result.stdout, /Demo finished/, result.stderr);
  return result.status;
}

test("demo requires explicit success for every recorded transaction", () => {
  assert.equal(runDemo({ successful: true }), 0);
  assert.equal(runDemo({ successful: false }), 1);
  assert.equal(runDemo({}), 1);
});
