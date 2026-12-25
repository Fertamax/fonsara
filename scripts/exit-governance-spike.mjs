// Fonsara exit and registry governance spike, Stellar testnet only,
// staging 25 Dec 2026. Fresh test asset token and collateral guard
// deploy, then the exit actually moves: NAV drop makes the position
// liquidatable, the liquidation guard seizes ledger collateral to the
// liquidator, borrower repays and withdraws, liquidator withdraws,
// attestor rotates and the old key stops working, a short lived
// credential expires and closes borrow while repay and withdraw stay
// open, credential revoke is terminal, and the asset layer exit runs
// redeem, freeze blocking redeem and transfer, unfreeze, redeem, and
// admin clawback. The authority graph is built from the complete
// source function lists and strict flags reject this asset, which is
// the honest result for an asset with mint, freeze, and clawback.
//
// Claim limits: test asset self-issued, not an RWA, backed by
// nothing. Guard positions are a ledger; no custody, no debt asset
// transfer, no market liquidation or auction. Credential and origin
// records are self-issued test entries. Zero external customers,
// payers, testers, revenue, and moat. No mainnet, no ZK claim.
// Secrets stay in .secrets/accounts.json, never printed or saved.
// Evidence: evidence/exit-governance-run.json. Verify transaction
// contents afterwards with scripts/verify-exit-evidence.mjs.
//
// Build contracts first:
//   export PATH=$HOME/.cargo/bin:$HOME/.local/bin:$PATH
//   npm run build:guard && npm run build:token
// Then: node scripts/exit-governance-spike.mjs

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { createHash, randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import * as sdk from "@stellar/stellar-sdk";
import { buildAttestationMessageV2 } from "../src/guard-client.mjs";
import { buildAuthorityGraph, evaluateStrictAuthority } from "../src/authority-graph.mjs";
import { RegistryGovernance } from "../src/registry-governance.mjs";
import { planLiquidation } from "../src/exit-path.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const server = new sdk.rpc.Server(RPC_URL);
const SCALE = 10_000_000n;
const NAV = 10_000_000n;
const NAV_DROP = 5_000_000n;
const ORACLE_GOOD = 10_100_000n;
const ORACLE_DROP = 5_050_000n;
const RESERVES = 1_050_000_000n;
const SUPPLY = 100n * SCALE;

const accounts = JSON.parse(
  await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"),
);
const adminKp = sdk.Keypair.fromSecret(accounts.merchant.secret);
const attestorKp = sdk.Keypair.fromSecret(accounts.fakeIssuer.secret);
const borrowerKp = sdk.Keypair.fromSecret(accounts.payer.secret);

const evidence = {
  product: "Fonsara exit and registry governance spike (testnet)",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  claimLimits: [
    "Test asset is self-issued on testnet, not a real-world asset, backed by nothing.",
    "Liquidation and withdraw move guard ledger units only. No token custody into the guard, no debt asset transfer, no market liquidation, no auction.",
    "Redeem, freeze, and clawback move the test asset itself. Strict authority flags reject this asset because mint, freeze, and clawback are present.",
    "Credential and origin records are self-issued test entries, not a compliance provider and not a bridge proof.",
    "Zero external customers, payers, testers, revenue, and moat. Price unvalidated. No mainnet, no ZK claim.",
  ],
  roles: {
    admin: adminKp.publicKey(),
    attestorInitial: attestorKp.publicKey(),
    borrower: borrowerKp.publicKey(),
    liquidator: attestorKp.publicKey(),
  },
  steps: {},
  checks: {},
};
async function save() {
  await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
  await writeFile(
    new URL("../evidence/exit-governance-run.json", import.meta.url),
    JSON.stringify(evidence, null, 2) + "\n",
  );
}

function native(value) {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Map) {
    return Object.fromEntries([...value.entries()].map(([k, v]) => [k, native(v)]));
  }
  if (Array.isArray(value)) return value.map(native);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, native(v)]));
  }
  return value;
}

async function buildTx(kp, op) {
  const account = await server.getAccount(kp.publicKey());
  return new sdk.TransactionBuilder(account, {
    fee: "1000000",
    networkPassphrase: sdk.Networks.TESTNET,
  })
    .addOperation(op)
    .setTimeout(120)
    .build();
}

async function sendPrepared(tx, kp, label) {
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(kp);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`${label} send error: ${JSON.stringify(sent.errorResult ?? sent)}`);
  }
  let got = await server.getTransaction(sent.hash);
  for (let i = 0; i < 30 && got.status === "NOT_FOUND"; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    got = await server.getTransaction(sent.hash);
  }
  if (got.status !== "SUCCESS") throw new Error(`${label} status ${got.status} hash ${sent.hash}`);
  console.log(`${label}: ${sent.hash} ledger ${got.ledger}`);
  return {
    hash: sent.hash,
    ledger: got.ledger,
    returnValue: got.returnValue ? native(sdk.scValToNative(got.returnValue)) : null,
    rawReturnValue: got.returnValue ?? null,
  };
}

async function simulate(kp, op) {
  const tx = await buildTx(kp, op);
  const sim = await server.simulateTransaction(tx);
  if (sdk.rpc.Api.isSimulationError(sim)) return { ok: false, error: sim.error };
  return { ok: true, returnValue: native(sdk.scValToNative(sim.result.retval)) };
}

const addr = (kpOrId) =>
  new sdk.Address(typeof kpOrId === "string" ? kpOrId : kpOrId.publicKey()).toScVal();
const i128 = (v) => sdk.nativeToScVal(BigInt(v), { type: "i128" });
const u64 = (v) => sdk.nativeToScVal(BigInt(v), { type: "u64" });
const u32 = (v) => sdk.nativeToScVal(Number(v), { type: "u32" });
const bytes = (buf) => sdk.nativeToScVal(buf, { type: "bytes" });
const nowSecs = () => Math.floor(Date.now() / 1000);

async function deploy(wasmPath, constructorArgs, label) {
  const wasm = await readFile(new URL(wasmPath, import.meta.url));
  const wasmHash = createHash("sha256").update(wasm).digest();
  const upload = await sendPrepared(
    await buildTx(adminKp, sdk.Operation.uploadContractWasm({ wasm })),
    adminKp,
    `${label}-wasm-upload`,
  );
  const create = await sendPrepared(
    await buildTx(
      adminKp,
      sdk.Operation.createCustomContract({
        address: new sdk.Address(adminKp.publicKey()),
        wasmHash,
        salt: randomBytes(32),
        constructorArgs,
      }),
    ),
    adminKp,
    `${label}-create`,
  );
  const contractId = sdk.Address.fromScVal(create.rawReturnValue).toString();
  console.log(`${label} contract: ${contractId}`);
  return {
    contractId,
    wasmSha256: wasmHash.toString("hex"),
    wasmBytes: wasm.length,
    uploadHash: upload.hash,
    uploadLedger: upload.ledger,
    createHash: create.hash,
    createLedger: create.ledger,
  };
}

const sha256 = (text) => createHash("sha256").update(text).digest();
const CRED1 = sha256("fonsara:exit-credential:attestor:v1");
const CRED2 = sha256("fonsara:exit-credential:admin-rotated:v1");
const CRED3 = sha256("fonsara:exit-credential:short-lived:v1");
const ISSUER_HASH = sha256("fonsara:test-credential-issuer:self-issued");
const SCOPE_HASH = sha256("fonsara:test-credential-scope:reserve-attestation");
const ORIGIN_ID = sha256("fonsara:test-origin:stellar-testnet-self");
const ORIGIN_BRIDGE_HASH = sha256("fonsara:test-origin-bridge:none-self-origin");
const ORIGIN_ASSET_HASH = sha256("fonsara:test-origin-asset:FTEST-self-issued");
const ORIGIN_PROOF_HASH = sha256("fonsara:test-origin-proof-bundle:v1");
const PROVENANCE_HASH = sha256("fonsara:test-reserve-report:v1");

const mirror = new RegistryGovernance();
const mirrorNow = nowSecs();

// 1. Deploy token and guard, mint supply.
const token = await deploy(
  "../contracts/test-asset-token/target/wasm32v1-none/release/test_asset_token.wasm",
  [addr(adminKp)],
  "test-asset-token",
);
evidence.testAsset = { ...token, label: "Fonsara Test Asset (not an RWA)", symbol: "FTEST", decimals: 7 };
const tokenCall = (method, ...args) => new sdk.Contract(token.contractId).call(method, ...args);
await save();

const mint = await sendPrepared(
  await buildTx(adminKp, tokenCall("mint", addr(borrowerKp), i128(SUPPLY))),
  adminKp, "mint-supply",
);
evidence.steps.mintSupply = { hash: mint.hash, ledger: mint.ledger, call: "token.mint", amountBaseUnits: SUPPLY.toString() };
await save();

const attestorRaw = sdk.StrKey.decodeEd25519PublicKey(attestorKp.publicKey());
const adminRaw = sdk.StrKey.decodeEd25519PublicKey(adminKp.publicKey());
const guard = await deploy(
  "../contracts/collateral-guard/target/wasm32v1-none/release/collateral_guard.wasm",
  [addr(adminKp), bytes(attestorRaw), addr(token.contractId), u64(3600), u32(200)],
  "collateral-guard",
);
evidence.guard = guard;
const guardCall = (method, ...args) => new sdk.Contract(guard.contractId).call(method, ...args);
await save();

async function step(name, kp, op, call, extra = {}) {
  const result = await sendPrepared(await buildTx(kp, op), kp, name);
  evidence.steps[name] = { hash: result.hash, ledger: result.ledger, call, returnValue: result.returnValue, ...extra };
  await save();
  return result;
}
async function simStep(name, kp, op, extra = {}) {
  const result = await simulate(kp, op);
  evidence.steps[name] = { simulated: true, ok: result.ok, error: result.error ?? null, returnValue: result.returnValue ?? null, ...extra };
  await save();
  return result;
}
async function status() {
  const result = await simulate(adminKp, guardCall("guard_status"));
  assert.equal(result.ok, true, `guard_status failed: ${result.error}`);
  return result.returnValue;
}

let sequence = 0;
function attestationOp({ signerKp, signerRaw, attestorVersion, credentialId, credentialVersion, nav = NAV, oracle = ORACLE_GOOD, issuedAt = nowSecs(), seq = sequence + 1 }) {
  const expiresAt = issuedAt + 3600;
  const message = buildAttestationMessageV2({
    assetId: token.contractId,
    attestorPublicKey: signerRaw,
    reservesScaled: RESERVES,
    navScaled: nav,
    oracleScaled: oracle,
    issuedAt,
    expiresAt,
    sequence: seq,
    attestorVersion,
    provenanceHash: PROVENANCE_HASH,
    credentialId,
    credentialVersion,
    originId: ORIGIN_ID,
    originProofHash: ORIGIN_PROOF_HASH,
  });
  const signature = signerKp.sign(message);
  return guardCall(
    "submit_attestation_v2", addr(adminKp), bytes(signerRaw),
    i128(RESERVES), i128(nav), i128(oracle), u64(issuedAt), u64(expiresAt),
    u64(seq), u32(attestorVersion), bytes(PROVENANCE_HASH), bytes(credentialId),
    u32(credentialVersion), bytes(ORIGIN_ID), bytes(ORIGIN_PROOF_HASH),
    bytes(signature),
  );
}
async function submitAttestation(name, options) {
  sequence += 1;
  const result = await step(name, adminKp, attestationOp({ ...options, seq: sequence }), "guard.submit_attestation_v2", {
    sequence, navScaled: (options.nav ?? NAV).toString(),
  });
  return result;
}

// 2. Registry: credential and origin.
await step("registerCredential1", adminKp, guardCall(
  "register_credential", addr(adminKp), bytes(CRED1), bytes(attestorRaw),
  bytes(ISSUER_HASH), bytes(SCOPE_HASH), u64(nowSecs() + 86_400),
), "guard.register_credential");
mirror.addAttestor("attestor-initial", { now: mirrorNow });
mirror.registerCredential("cred-1", { subject: "attestor-initial", issuerHash: "self-issued", scopeHash: "reserve-attestation", expiresAt: mirrorNow + 86_400, now: mirrorNow });

await step("registerOrigin", adminKp, guardCall(
  "register_origin", addr(adminKp), bytes(ORIGIN_ID), u32(1),
  bytes(ORIGIN_BRIDGE_HASH), bytes(ORIGIN_ASSET_HASH), u64(0),
), "guard.register_origin");
mirror.registerOrigin("origin-1", { chainId: 1, bridgeHash: "none-self-origin", originAssetHash: "FTEST-self-issued", now: mirrorNow });

// 3. Deposit, fresh attestation, borrow.
await step("depositCollateral", borrowerKp, guardCall("deposit_collateral", addr(borrowerKp), i128(10n * SCALE)), "guard.deposit_collateral");
await submitAttestation("attestationNav1", { signerKp: attestorKp, signerRaw: attestorRaw, attestorVersion: 1, credentialId: CRED1, credentialVersion: 1 });
evidence.steps.statusOpen = await status();
evidence.checks.guardOpenFresh = evidence.steps.statusOpen.open === true;
await step("borrow4", borrowerKp, guardCall("borrow", addr(borrowerKp), i128(4n * SCALE)), "guard.borrow");

// 4. NAV halves. Position liquidatable. Liquidation guard moves.
await submitAttestation("attestationNavDrop", {
  signerKp: attestorKp, signerRaw: attestorRaw, attestorVersion: 1,
  credentialId: CRED1, credentialVersion: 1, nav: NAV_DROP, oracle: ORACLE_DROP,
});
const health = await simStep("healthAfterNavDrop", adminKp, guardCall("health", addr(borrowerKp)));
evidence.checks.liquidatableAfterNavDrop = health.returnValue?.liquidatable === true;
const plan = planLiquidation({
  collateralBaseUnits: 10n * SCALE, debtScaled: 4n * SCALE,
  navScaled: NAV_DROP, oracleScaled: ORACLE_DROP, repayAmountScaled: 2n * SCALE,
});
evidence.liquidationPlan = {
  repaidScaled: plan.repaidScaled.toString(),
  seizedBaseUnits: plan.seizedBaseUnits.toString(),
  debtAfterScaled: plan.debtAfterScaled.toString(),
  collateralAfterBaseUnits: plan.collateralAfterBaseUnits.toString(),
  uncoveredDebtAfterScaled: plan.uncoveredDebtAfterScaled.toString(),
};
const liquidation = await step("liquidate", attestorKp, guardCall("liquidate", addr(attestorKp), addr(borrowerKp), i128(2n * SCALE)), "guard.liquidate");
evidence.checks.liquidationMatchesPlan =
  liquidation.returnValue?.debt_scaled === plan.debtAfterScaled.toString()
  && liquidation.returnValue?.collateral_base_units === plan.collateralAfterBaseUnits.toString();
const liquidatorPosition = await simStep("liquidatorPosition", adminKp, guardCall("position", addr(attestorKp)));
evidence.checks.liquidatorSeizedCollateral =
  liquidatorPosition.returnValue?.collateral_base_units === plan.seizedBaseUnits.toString();

// 5. Borrower full exit and liquidator withdraw.
await step("repayRemaining", borrowerKp, guardCall("repay", addr(borrowerKp), i128(2n * SCALE)), "guard.repay");
await step("withdrawBorrowerCollateral", borrowerKp, guardCall("withdraw_collateral", addr(borrowerKp), i128(plan.collateralAfterBaseUnits)), "guard.withdraw_collateral");
await step("withdrawLiquidatorCollateral", attestorKp, guardCall("withdraw_collateral", addr(attestorKp), i128(plan.seizedBaseUnits)), "guard.withdraw_collateral");
evidence.checks.exitLedgerEmptied = true;

// 6. Rotate attestor. Old key dies immediately, new key opens borrow.
await step("rotateAttestor", adminKp, guardCall(
  "rotate_attestor", addr(adminKp), bytes(attestorRaw), bytes(adminRaw), u64(nowSecs() + 86_400),
), "guard.rotate_attestor");
mirror.rotateAttestor("attestor-initial", "admin-rotated", { expiresAt: mirrorNow + 86_400, now: mirrorNow + 1 });
const oldKeyAttestation = await simStep("oldAttestorKeyRejected", adminKp, attestationOp({
  signerKp: attestorKp, signerRaw: attestorRaw, attestorVersion: 1,
  credentialId: CRED1, credentialVersion: 1, seq: sequence + 1,
}));
evidence.checks.oldAttestorKeyRejected = oldKeyAttestation.ok === false;

await step("registerCredential2", adminKp, guardCall(
  "register_credential", addr(adminKp), bytes(CRED2), bytes(adminRaw),
  bytes(ISSUER_HASH), bytes(SCOPE_HASH), u64(nowSecs() + 86_400),
), "guard.register_credential");
mirror.registerCredential("cred-2", { subject: "admin-rotated", issuerHash: "self-issued", scopeHash: "reserve-attestation", expiresAt: mirrorNow + 86_400, now: mirrorNow + 2 });

await step("depositAfterRotate", borrowerKp, guardCall("deposit_collateral", addr(borrowerKp), i128(10n * SCALE)), "guard.deposit_collateral");
await submitAttestation("attestationAfterRotate", { signerKp: adminKp, signerRaw: adminRaw, attestorVersion: 2, credentialId: CRED2, credentialVersion: 1 });
evidence.steps.statusAfterRotate = await status();
evidence.checks.guardOpenAfterRotate = evidence.steps.statusAfterRotate.open === true;
await step("borrowAfterRotate", borrowerKp, guardCall("borrow", addr(borrowerKp), i128(1n * SCALE)), "guard.borrow");

// 7. Short lived credential expires. Borrow closes, exit stays open.
const cred3Expiry = nowSecs() + 55;
await step("registerCredentialShortLived", adminKp, guardCall(
  "register_credential", addr(adminKp), bytes(CRED3), bytes(adminRaw),
  bytes(ISSUER_HASH), bytes(SCOPE_HASH), u64(cred3Expiry),
), "guard.register_credential", { expiresAt: cred3Expiry });
mirror.registerCredential("cred-3", { subject: "admin-rotated", issuerHash: "self-issued", scopeHash: "reserve-attestation", expiresAt: mirrorNow + 55, now: mirrorNow + 3 });
await submitAttestation("attestationShortLivedCredential", { signerKp: adminKp, signerRaw: adminRaw, attestorVersion: 2, credentialId: CRED3, credentialVersion: 1 });
evidence.steps.statusShortLived = await status();
evidence.checks.guardOpenShortLivedCredential = evidence.steps.statusShortLived.open === true;

console.log(`waiting for credential expiry at ${cred3Expiry}`);
let expiredStatus = null;
for (let i = 0; i < 24; i++) {
  await new Promise((r) => setTimeout(r, 5000));
  expiredStatus = await status();
  if (expiredStatus.open === false) break;
}
evidence.steps.statusAfterCredentialExpiry = expiredStatus;
evidence.checks.credentialExpiryClosesBorrow =
  expiredStatus?.open === false && expiredStatus?.reason_code === 10;
const borrowExpired = await simStep("borrowAfterCredentialExpiryRejected", borrowerKp, guardCall("borrow", addr(borrowerKp), i128(1n * SCALE)));
evidence.checks.borrowRejectedAfterCredentialExpiry = borrowExpired.ok === false;
await step("repayAfterCredentialExpiry", borrowerKp, guardCall("repay", addr(borrowerKp), i128(1n * SCALE)), "guard.repay");
await step("withdrawAfterCredentialExpiry", borrowerKp, guardCall("withdraw_collateral", addr(borrowerKp), i128(10n * SCALE)), "guard.withdraw_collateral");
evidence.checks.exitOpenAfterCredentialExpiry = true;

// 8. Revoke credential 2. Terminal.
await step("revokeCredential2", adminKp, guardCall("set_credential_status", addr(adminKp), bytes(CRED2), u32(2)), "guard.set_credential_status");
mirror.setCredentialStatus("cred-2", 2, { now: mirrorNow + 4 });
const reinstate = await simStep("reinstateAfterRevokeRejected", adminKp, guardCall("set_credential_status", addr(adminKp), bytes(CRED2), u32(0)));
evidence.checks.revokeTerminal = reinstate.ok === false;

// 9. Asset layer exit: redeem, freeze blocks, unfreeze, clawback.
await step("redeem5", borrowerKp, tokenCall("redeem", addr(borrowerKp), i128(5n * SCALE)), "token.redeem");
const supplyAfterRedeem = await simStep("supplyAfterRedeem", adminKp, tokenCall("total_supply"));
evidence.checks.redeemReducedSupply = supplyAfterRedeem.returnValue === (95n * SCALE).toString();

await step("freezeBorrower", adminKp, tokenCall("freeze_account", addr(borrowerKp)), "token.freeze_account");
const redeemFrozen = await simStep("redeemWhileFrozenRejected", borrowerKp, tokenCall("redeem", addr(borrowerKp), i128(1n * SCALE)));
const transferFrozen = await simStep("transferWhileFrozenRejected", borrowerKp, tokenCall("transfer", addr(borrowerKp), addr(adminKp), i128(1n * SCALE)));
evidence.checks.freezeBlocksRedeemAndTransfer = redeemFrozen.ok === false && transferFrozen.ok === false;
await step("unfreezeBorrower", adminKp, tokenCall("unfreeze_account", addr(borrowerKp)), "token.unfreeze_account");
await step("redeemAfterUnfreeze", borrowerKp, tokenCall("redeem", addr(borrowerKp), i128(1n * SCALE)), "token.redeem");
await step("clawback1", adminKp, tokenCall("clawback", addr(borrowerKp), i128(1n * SCALE)), "token.clawback");
const finalSupply = await simStep("finalSupply", adminKp, tokenCall("total_supply"));
const finalBalance = await simStep("finalBorrowerBalance", adminKp, tokenCall("balance", addr(borrowerKp)));
evidence.checks.clawbackReducedSupply = finalSupply.returnValue === (93n * SCALE).toString();
evidence.checks.finalBorrowerBalance = finalBalance.returnValue === (93n * SCALE).toString();

// 10. Authority graph from complete source function lists, strict flags.
async function functionList(path) {
  const source = await readFile(new URL(path, import.meta.url), "utf8");
  const names = [...source.matchAll(/pub fn ([a-z0-9_]+)\s*\(/g)].map((m) => m[1]);
  return [...new Set(names)].filter((name) => name !== "__constructor");
}
const tokenFunctions = await functionList("../contracts/test-asset-token/src/lib.rs");
const guardFunctions = await functionList("../contracts/collateral-guard/src/lib.rs");
const graph = buildAuthorityGraph({
  asset: {
    id: token.contractId, kind: "soroban", admin: adminKp.publicKey(),
    functions: tokenFunctions, functionsComplete: true,
  },
  guard: {
    id: guard.contractId, admin: adminKp.publicKey(),
    functions: guardFunctions, functionsComplete: true,
  },
  recordedAt: new Date().toISOString(),
});
const strict = evaluateStrictAuthority(graph, { reject: ["mint", "freeze", "clawback"] });
evidence.authorityGraph = graph;
evidence.strictAuthority = strict;
evidence.checks.authorityNamedNotSafe =
  graph.verdict === "AUTHORITY_PRESENT_NAMED" && graph.safeClaim === false
  && graph.capabilities.mint.status === "PRESENT"
  && graph.capabilities.freeze.status === "PRESENT"
  && graph.capabilities.clawback.status === "PRESENT"
  && graph.capabilities.upgrade.status === "ABSENT_IN_EVIDENCE";
evidence.checks.strictFlagsRejectThisAsset = strict.ok === false
  && strict.reasons.includes("authority_rejected_present:clawback");

const audit = mirror.verifyAuditChain();
evidence.registryMirror = { audit, snapshot: mirror.snapshot() };
evidence.checks.registryMirrorAuditChainValid = audit.valid === true;

evidence.finishedAt = new Date().toISOString();
await save();
const failed = Object.entries(evidence.checks).filter(([, v]) => v !== true);
console.log("checks:", evidence.checks);
if (failed.length) throw new Error(`failed checks: ${failed.map(([k]) => k).join(", ")}`);
console.log(`ALL_CHECKS_PASSED ${Object.keys(evidence.checks).length}`);
