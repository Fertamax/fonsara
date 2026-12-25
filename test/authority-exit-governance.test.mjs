import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  buildAuthorityGraph,
  evaluateStrictAuthority,
  issuerFlagsDrift,
} from "../src/authority-graph.mjs";
import { RegistryGovernance } from "../src/registry-governance.mjs";
import { planLiquidation, planFullExit, exitActionsForReason } from "../src/exit-path.mjs";

const S = 10_000_000n;
const NOW = 1_800_000_000;

test("authority graph with no evidence is UNKNOWN, never SAFE", () => {
  const graph = buildAuthorityGraph();
  assert.equal(graph.verdict, "UNKNOWN");
  assert.equal(graph.safeClaim, false);
  assert.ok(graph.unknownCapabilities.includes("mint"));
  assert.ok(graph.unknownCapabilities.includes("clawback"));
  const strict = evaluateStrictAuthority(graph, { reject: ["clawback"] });
  assert.equal(strict.ok, false);
  assert.ok(strict.reasons.includes("authority_unknown:clawback"));
  assert.equal(strict.actions.borrow, false);
  assert.equal(strict.actions.repay, true);
  assert.equal(strict.actions.addCollateral, true);
});

test("complete function list proves present and absent within scope", () => {
  const graph = buildAuthorityGraph({
    asset: {
      id: "CASSET", kind: "soroban", admin: "GADMIN",
      functions: ["mint", "freeze_account", "clawback", "redeem", "transfer", "balance"],
      functionsComplete: true,
    },
    guard: {
      id: "CGUARD", admin: "GADMIN",
      functions: ["borrow", "repay", "liquidate", "set_paused", "rotate_attestor", "propose_admin", "accept_admin"],
      functionsComplete: true,
    },
  });
  assert.equal(graph.capabilities.mint.status, "PRESENT");
  assert.equal(graph.capabilities.freeze.status, "PRESENT");
  assert.equal(graph.capabilities.clawback.status, "PRESENT");
  assert.equal(graph.capabilities.upgrade.status, "ABSENT_IN_EVIDENCE");
  assert.equal(graph.capabilities.pause_borrow.status, "PRESENT");
  assert.equal(graph.verdict, "UNKNOWN"); // credential and origin governance not in list
  const strict = evaluateStrictAuthority(graph, { reject: ["clawback", "freeze"] });
  assert.equal(strict.ok, false);
  assert.ok(strict.reasons.includes("authority_rejected_present:clawback"));
  assert.ok(strict.reasons.includes("authority_rejected_present:freeze"));
  assert.ok(!strict.reasons.includes("authority_unknown:upgrade"));
});

test("incomplete function list leaves missing capabilities UNKNOWN", () => {
  const graph = buildAuthorityGraph({
    asset: { id: "CASSET", kind: "soroban", admin: "GADMIN", functions: ["transfer"], functionsComplete: false },
  });
  assert.equal(graph.capabilities.mint.status, "UNKNOWN");
  assert.equal(graph.capabilities.upgrade.status, "UNKNOWN");
});

test("classic issuer flags bind freeze clawback and flag upgrade", () => {
  const graph = buildAuthorityGraph({
    asset: {
      id: "USDC:GISSUER", kind: "classic", issuer: "GISSUER",
      issuerFlags: { auth_required: false, auth_revocable: true, auth_immutable: false, auth_clawback_enabled: false },
      issuerFlagsSource: "horizon test read",
    },
  });
  assert.equal(graph.capabilities.freeze.status, "PRESENT");
  assert.equal(graph.capabilities.clawback.status, "ABSENT_IN_EVIDENCE");
  assert.equal(graph.capabilities.mint.status, "PRESENT");
  assert.equal(graph.capabilities.upgrade.status, "PRESENT");
  const drift = issuerFlagsDrift(
    { auth_required: false, auth_revocable: true, auth_immutable: false, auth_clawback_enabled: false },
    { auth_required: false, auth_revocable: true, auth_immutable: false, auth_clawback_enabled: true },
  );
  assert.equal(drift.drift, true);
  assert.deepEqual(drift.changed, ["auth_clawback_enabled"]);
  assert.equal(issuerFlagsDrift(null, null).verdict, "UNKNOWN");
});

test("registry governance rotate revoke expiry and audit chain", () => {
  const registry = new RegistryGovernance();
  registry.addAttestor("key-old", { now: NOW });
  registry.registerCredential("cred-1", {
    subject: "key-old", issuerHash: "ih", scopeHash: "sh", expiresAt: NOW + 3600, now: NOW,
  });
  registry.registerOrigin("origin-1", {
    chainId: 1, bridgeHash: "bh", originAssetHash: "ah", expiresAt: NOW + 7200, now: NOW,
  });
  assert.equal(registry.attestorStatusAt("key-old", NOW, 1).recognized, true);
  assert.equal(registry.credentialStatusAt("cred-1", NOW, { subject: "key-old", expectedVersion: 1 }).valid, true);

  const rotated = registry.rotateAttestor("key-old", "key-new", { expiresAt: NOW + 86400, now: NOW + 10 });
  assert.equal(rotated.version, 2);
  assert.equal(registry.attestorStatusAt("key-old", NOW + 11).recognized, false);
  assert.equal(registry.attestorStatusAt("key-new", NOW + 11, 1).recognized, false);
  assert.equal(registry.attestorStatusAt("key-new", NOW + 11, 2).recognized, true);
  assert.equal(registry.attestorStatusAt("key-new", NOW + 86401, 2).reason, "AttestorExpired");

  const suspended = registry.setCredentialStatus("cred-1", 1, { now: NOW + 20 });
  assert.equal(suspended.version, 2);
  assert.equal(registry.credentialStatusAt("cred-1", NOW + 21).reason, "CredentialSuspended");
  registry.setCredentialStatus("cred-1", 2, { now: NOW + 30 });
  assert.throws(() => registry.setCredentialStatus("cred-1", 0, { now: NOW + 40 }), /terminal/);
  assert.equal(registry.credentialStatusAt("cred-1", NOW + 4000).reason, "CredentialRevoked");

  registry.registerCredential("cred-2", {
    subject: "key-new", issuerHash: "ih", scopeHash: "sh", expiresAt: NOW + 100, now: NOW + 50,
  });
  assert.equal(registry.credentialStatusAt("cred-2", NOW + 101).reason, "CredentialExpired");
  const expiring = registry.expiryReport(NOW + 50, 3600);
  assert.ok(expiring.some((e) => e.kind === "credential" && e.id === "cred-2"));

  registry.setOriginActive("origin-1", false, { now: NOW + 60 });
  assert.equal(registry.originStatusAt("origin-1", NOW + 61).reason, "OriginInactive");

  const chain = registry.verifyAuditChain();
  assert.equal(chain.valid, true);
  assert.ok(chain.entries >= 8);
  registry.audit[2].detail = { tampered: true };
  assert.equal(registry.verifyAuditChain().valid, false);
});

test("registry governance refuses removing the last attestor", () => {
  const registry = new RegistryGovernance();
  registry.addAttestor("only", { now: NOW });
  assert.throws(() => registry.removeAttestor("only", { now: NOW + 1 }), /LastAttestor/);
});

test("liquidation plan mirrors guard math and names uncovered debt", () => {
  const plan = planLiquidation({
    collateralBaseUnits: 10n * S,
    debtScaled: 4n * S,
    navScaled: 5n * S / 10n,
    oracleScaled: 505n * S / 1000n,
    repayAmountScaled: 2n * S,
  });
  assert.equal(plan.liquidatable, true);
  assert.equal(plan.repaidScaled, 2n * S);
  assert.equal(plan.seizedBaseUnits, 42n * S / 10n);
  assert.equal(plan.debtAfterScaled, 2n * S);
  assert.equal(plan.collateralAfterBaseUnits, 58n * S / 10n);
  assert.equal(plan.uncoveredDebtAfterScaled, 0n);

  const healthy = planLiquidation({
    collateralBaseUnits: 10n * S, debtScaled: 4n * S,
    navScaled: S, oracleScaled: S, repayAmountScaled: S,
  });
  assert.equal(healthy.liquidatable, false);

  const badDebt = planLiquidation({
    collateralBaseUnits: 1n * S, debtScaled: 4n * S,
    navScaled: S / 10n, oracleScaled: S / 10n, repayAmountScaled: 2n * S,
  });
  assert.equal(badDebt.fullySeized, true);
  assert.ok(badDebt.uncoveredDebtAfterScaled > 0n);
});

test("full exit plan and closed guard action table keep exit open", () => {
  const plan = planFullExit({ collateralBaseUnits: 58n * S / 10n, debtScaled: 2n * S });
  assert.deepEqual(plan.steps.map((s) => s.action), ["repay", "withdraw_collateral", "redeem_asset"]);
  for (const reason of [0, 1, 2, 3, 4, 8, 10, 11]) {
    const actions = exitActionsForReason(reason);
    assert.equal(actions.repay, true);
    assert.equal(actions.addCollateral, true);
    assert.equal(actions.withdrawWithNoDebt, true);
  }
  assert.equal(exitActionsForReason(3).liquidate, true);
  assert.equal(exitActionsForReason(2).liquidate, false);
  assert.equal(exitActionsForReason(1).liquidate, false);
  assert.equal(exitActionsForReason(10).borrow, false);
});

test("type declarations cover every runtime export of new modules", async () => {
  const modules = [
    ["../src/authority-graph.mjs", "src/authority-graph.d.ts"],
    ["../src/registry-governance.mjs", "src/registry-governance.d.ts"],
    ["../src/exit-path.mjs", "src/exit-path.d.ts"],
    ["../src/guard-client.mjs", "src/guard-client.d.ts"],
  ];
  for (const [runtime, types] of modules) {
    const mod = await import(runtime);
    const declaration = readFileSync(new URL(`../${types}`, import.meta.url), "utf8");
    for (const name of Object.keys(mod)) {
      assert.ok(
        new RegExp(`export (const|function|class|interface|type) ${name}\\b`).test(declaration),
        `${types} is missing export ${name}`,
      );
    }
  }
});
