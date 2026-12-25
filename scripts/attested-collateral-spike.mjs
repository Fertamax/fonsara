// Fonsara Attested Collateral Guard spike, Stellar testnet only.
// One integrated loop: deploy test asset token (self-issued, NOT an
// RWA) and collateral guard, register the attestor credential and the
// cross-chain origin provenance record, mint supply, deposit
// collateral, borrow blocked with no attestation, fresh signed
// attestation binding reserves, NAV, oracle, provenance, credential,
// and origin proof opens borrow, expiry blocks borrow while repay and
// adding collateral stay open, tampered and wrong-attestor
// attestations are rejected by onchain ed25519 verification,
// under-reserved and oracle-deviation attestations block borrow,
// suspending the credential and deactivating the origin each block
// borrow, and renewal reopens borrow. Every state change records its
// hash. The credential is a self-issued test registry entry, not a
// compliance provider check. The origin record binds descriptor
// hashes for a self-origin test asset, it is not a bridge proof and
// verifies nothing on another chain. No ZK or post-quantum claim.
// Secrets stay in .secrets/accounts.json and are never printed or saved.
// Public evidence goes to evidence/attested-collateral-run.json.
//
// Build contracts first:
//   export PATH=$HOME/.cargo/bin:$HOME/.local/bin:$PATH
//   export STELLAR_CLI_VERSION=30.1.0
//   (cd contracts/test-asset-token && cargo build --target wasm32v1-none --release --offline)
//   (cd contracts/collateral-guard && cargo build --target wasm32v1-none --release --offline)
// Then: node scripts/attested-collateral-spike.mjs

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { createHash, randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import * as sdk from "@stellar/stellar-sdk";
import { buildAttestationMessageV2 } from "../src/guard-client.mjs";

const RPC_URL = "https://soroban-testnet.stellar.org";
const server = new sdk.rpc.Server(RPC_URL);
const SCALE = 10_000_000n;
const NAV = 10_000_000n; // $1.00 per token, 7 decimals
const ORACLE_GOOD = 10_100_000n; // $1.01, 100 bps from NAV
const ORACLE_BAD = 11_000_000n; // $1.10, 1000 bps from NAV
const RESERVES_GOOD = 1_050_000_000n; // $105 against $100 required
const RESERVES_UNDER = 900_000_000n; // $90 against $100 required
const SUPPLY = 100n * SCALE; // 100 test tokens
const MAX_AGE_SECS = 3600;
const MAX_DEVIATION_BPS = 200;

const accounts = JSON.parse(
  await readFile(new URL("../.secrets/accounts.json", import.meta.url), "utf8"),
);
const adminKp = sdk.Keypair.fromSecret(accounts.merchant.secret);
const attestorKp = sdk.Keypair.fromSecret(accounts.fakeIssuer.secret);
const borrowerKp = sdk.Keypair.fromSecret(accounts.payer.secret);

const evidence = {
  product: "Fonsara Attested Collateral Guard (testnet spike)",
  network: "stellar:testnet",
  recordedAt: new Date().toISOString(),
  claimLimits: [
    "Test asset is self-issued on testnet, not a real-world asset, backed by nothing.",
    "Positions are a guard ledger. No debt asset transfer, token custody into the guard not proven, liquidation is a ledger guard only and not exercised as a real liquidation here.",
    "Attestor is a recognized testnet account. Production attestor recognition and real reserve verification are outside this spike.",
    "Credential is a self-issued test registry entry, not a compliance provider check. Origin record binds descriptor hashes, not a bridge proof, and verifies nothing on another chain.",
    "No ZK proof, no post-quantum claim, no mainnet, no payer or customer claimed.",
  ],
  roles: {
    admin: adminKp.publicKey(),
    attestor: attestorKp.publicKey(),
    borrower: borrowerKp.publicKey(),
  },
  parameters: {
    supplyBaseUnits: SUPPLY.toString(),
    navScaled: NAV.toString(),
    maxAgeSecs: MAX_AGE_SECS,
    maxDeviationBps: MAX_DEVIATION_BPS,
    ltvBps: 5000,
  },
  steps: {},
  checks: {},
};
async function save() {
  await mkdir(new URL("../evidence/", import.meta.url), { recursive: true });
  await writeFile(
    new URL("../evidence/attested-collateral-run.json", import.meta.url),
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
    uploadHash: upload.hash,
    uploadLedger: upload.ledger,
    createHash: create.hash,
    createLedger: create.ledger,
  };
}

const sha256 = (text) => createHash("sha256").update(text).digest();
const CREDENTIAL_ID = sha256("fonsara:test-credential:attestor:v1");
const CREDENTIAL_ISSUER_HASH = sha256("fonsara:test-credential-issuer:self-issued");
const CREDENTIAL_SCOPE_HASH = sha256("fonsara:test-credential-scope:reserve-attestation");
const ORIGIN_ID = sha256("fonsara:test-origin:stellar-testnet-self");
const ORIGIN_BRIDGE_HASH = sha256("fonsara:test-origin-bridge:none-self-origin");
const ORIGIN_ASSET_HASH = sha256("fonsara:test-origin-asset:FTEST-self-issued");
const ORIGIN_PROOF_HASH = sha256("fonsara:test-origin-proof-bundle:v1");
const PROVENANCE_HASH = sha256("fonsara:test-reserve-report:v1");
let attestationSequence = 0;
let credentialVersion = 1;

function attestationMessage(assetId, attestorRawPublicKey, { reserves, nav, oracle, issuedAt, expiresAt, sequence }) {
  return buildAttestationMessageV2({
    assetId,
    attestorPublicKey: attestorRawPublicKey,
    reservesScaled: reserves,
    navScaled: nav,
    oracleScaled: oracle,
    issuedAt,
    expiresAt,
    sequence,
    attestorVersion: 1,
    provenanceHash: PROVENANCE_HASH,
    credentialId: CREDENTIAL_ID,
    credentialVersion,
    originId: ORIGIN_ID,
    originProofHash: ORIGIN_PROOF_HASH,
  });
}

// 1. Deploy test asset token, mint supply to borrower.
const token = await deploy(
  "../contracts/test-asset-token/target/wasm32v1-none/release/test_asset_token.wasm",
  [addr(adminKp)],
  "test-asset-token",
);
evidence.testAsset = { ...token, label: "Fonsara Test Asset (not an RWA)", symbol: "FTEST", decimals: 7 };
await save();

const mint = await sendPrepared(
  await buildTx(adminKp, new sdk.Contract(token.contractId).call("mint", addr(borrowerKp), i128(SUPPLY))),
  adminKp,
  "mint-supply",
);
evidence.steps.mintSupply = { hash: mint.hash, ledger: mint.ledger, to: borrowerKp.publicKey(), amountBaseUnits: SUPPLY.toString() };
await save();

// 2. Deploy collateral guard bound to the token and the attestor key.
const attestorRawPublicKey = sdk.StrKey.decodeEd25519PublicKey(attestorKp.publicKey());
const guard = await deploy(
  "../contracts/collateral-guard/target/wasm32v1-none/release/collateral_guard.wasm",
  [addr(adminKp), bytes(attestorRawPublicKey), addr(token.contractId), u64(MAX_AGE_SECS), u32(MAX_DEVIATION_BPS)],
  "collateral-guard",
);
evidence.guard = guard;
await save();

const guardCall = (method, ...args) => new sdk.Contract(guard.contractId).call(method, ...args);
const nowSecs = () => Math.floor(Date.now() / 1000);

// 2b. Register the attestor credential and the origin provenance
// record. Both are required by default before any attestation can
// open borrowing.
const registerCredential = await sendPrepared(
  await buildTx(adminKp, guardCall(
    "register_credential", addr(adminKp), bytes(CREDENTIAL_ID), bytes(attestorRawPublicKey),
    bytes(CREDENTIAL_ISSUER_HASH), bytes(CREDENTIAL_SCOPE_HASH), u64(nowSecs() + 86_400),
  )),
  adminKp,
  "register-credential",
);
evidence.steps.registerCredential = { hash: registerCredential.hash, ledger: registerCredential.ledger };
const registerOrigin = await sendPrepared(
  await buildTx(adminKp, guardCall(
    "register_origin", addr(adminKp), bytes(ORIGIN_ID), u32(1),
    bytes(ORIGIN_BRIDGE_HASH), bytes(ORIGIN_ASSET_HASH), u64(0),
  )),
  adminKp,
  "register-origin",
);
evidence.steps.registerOrigin = { hash: registerOrigin.hash, ledger: registerOrigin.ledger, chainId: 1, note: "self-origin test descriptor, not a bridge proof" };
await save();

async function submitAttestation(label, { reserves, nav = NAV, oracle = ORACLE_GOOD, issuedAt, expiresAt = issuedAt + 3600 }) {
  attestationSequence += 1;
  const sequence = attestationSequence;
  const signature = attestorKp.sign(attestationMessage(
    token.contractId, attestorRawPublicKey,
    { reserves, nav, oracle, issuedAt, expiresAt, sequence },
  ));
  const result = await sendPrepared(
    await buildTx(adminKp, guardCall(
      "submit_attestation_v2", addr(adminKp), bytes(attestorRawPublicKey),
      i128(reserves), i128(nav), i128(oracle), u64(issuedAt), u64(expiresAt),
      u64(sequence), u32(1), bytes(PROVENANCE_HASH), bytes(CREDENTIAL_ID),
      u32(credentialVersion), bytes(ORIGIN_ID), bytes(ORIGIN_PROOF_HASH),
      bytes(signature),
    )),
    adminKp,
    label,
  );
  evidence.steps[label] = {
    hash: result.hash, ledger: result.ledger,
    reservesScaled: reserves.toString(), navScaled: nav.toString(),
    oracleScaled: oracle.toString(), issuedAt, expiresAt, sequence, credentialVersion,
  };
  await save();
  return result;
}

async function simulateAttestation({ reserves, nav = NAV, oracle = ORACLE_GOOD, issuedAt, signerKp = attestorKp, signValues = null }) {
  const expiresAt = issuedAt + 3600;
  const sequence = attestationSequence + 1;
  const signed = signValues ?? { reserves, nav, oracle, issuedAt };
  const signature = signerKp.sign(attestationMessage(
    token.contractId, attestorRawPublicKey,
    { ...signed, expiresAt: signed.issuedAt + 3600, sequence },
  ));
  return simulate(adminKp, guardCall(
    "submit_attestation_v2", addr(adminKp), bytes(attestorRawPublicKey),
    i128(reserves), i128(nav), i128(oracle), u64(issuedAt), u64(expiresAt),
    u64(sequence), u32(1), bytes(PROVENANCE_HASH), bytes(CREDENTIAL_ID),
    u32(credentialVersion), bytes(ORIGIN_ID), bytes(ORIGIN_PROOF_HASH),
    bytes(signature),
  ));
}

async function borrowSim(amount) {
  return simulate(borrowerKp, guardCall("borrow", addr(borrowerKp), i128(amount)));
}
async function status() {
  const result = await simulate(adminKp, guardCall("guard_status"));
  assert.equal(result.ok, true, `guard_status simulation failed: ${result.error}`);
  return result.returnValue;
}

// 3. Deposit collateral (always allowed), borrow blocked: no attestation.
const deposit1 = await sendPrepared(
  await buildTx(borrowerKp, guardCall("deposit_collateral", addr(borrowerKp), i128(10n * SCALE))),
  borrowerKp,
  "deposit-collateral-1",
);
evidence.steps.depositCollateral1 = { hash: deposit1.hash, ledger: deposit1.ledger, amountBaseUnits: (10n * SCALE).toString(), position: deposit1.returnValue };
const borrowNoAtt = await borrowSim(40_000_000n);
evidence.steps.borrowNoAttestation = { rejected: !borrowNoAtt.ok, error: borrowNoAtt.error ?? null };
evidence.checks.borrowBlockedNoAttestation = !borrowNoAtt.ok;
console.log("borrow no attestation rejected:", !borrowNoAtt.ok, borrowNoAtt.error ?? "");
await save();

// 4. Fresh signed attestation opens borrow.
await submitAttestation("attestationFresh", { reserves: RESERVES_GOOD, issuedAt: nowSecs() });
evidence.steps.statusFresh = await status();
evidence.checks.guardOpenFresh = evidence.steps.statusFresh.open === true;
const borrow1 = await sendPrepared(
  await buildTx(borrowerKp, guardCall("borrow", addr(borrowerKp), i128(40_000_000n))),
  borrowerKp,
  "borrow-1",
);
evidence.steps.borrow1 = { hash: borrow1.hash, ledger: borrow1.ledger, amountScaled: "40000000", position: borrow1.returnValue };
evidence.checks.borrowAllowedFresh = true;
await save();

// 5. Expired attestation blocks borrow; repay and adding collateral
// stay open. A short expiry is used because sequence and issued_at
// are monotonic, so an old attestation cannot be replayed as stale.
const staleIssuedAt = nowSecs();
await submitAttestation("attestationStale", {
  reserves: RESERVES_GOOD, issuedAt: staleIssuedAt, expiresAt: staleIssuedAt + 2,
});
await new Promise((resolve) => setTimeout(resolve, 5000));
evidence.steps.statusStale = await status();
const borrowStale = await borrowSim(10_000_000n);
evidence.steps.borrowStale = { rejected: !borrowStale.ok, error: borrowStale.error ?? null };
evidence.checks.borrowBlockedStale = !borrowStale.ok && evidence.steps.statusStale.reason_code === 2;
console.log("borrow stale rejected:", !borrowStale.ok, borrowStale.error ?? "");

const repay = await sendPrepared(
  await buildTx(borrowerKp, guardCall("repay", addr(borrowerKp), i128(10_000_000n))),
  borrowerKp,
  "repay-while-stale",
);
evidence.steps.repayWhileStale = { hash: repay.hash, ledger: repay.ledger, amountScaled: "10000000", position: repay.returnValue };
evidence.checks.repayAllowedWhileStale = true;

const deposit2 = await sendPrepared(
  await buildTx(borrowerKp, guardCall("deposit_collateral", addr(borrowerKp), i128(5n * SCALE))),
  borrowerKp,
  "deposit-collateral-while-stale",
);
evidence.steps.depositCollateralWhileStale = { hash: deposit2.hash, ledger: deposit2.ledger, amountBaseUnits: (5n * SCALE).toString(), position: deposit2.returnValue };
evidence.checks.depositAllowedWhileStale = true;
await save();

// 6. Tampered attestation (inflated reserves, signature over true values)
// and wrong-attestor signature are rejected by onchain verification.
const tamperIssuedAt = nowSecs();
const tamper = await simulateAttestation({
  reserves: 9_999_000_000_000n,
  issuedAt: tamperIssuedAt,
  signValues: { reserves: RESERVES_GOOD, nav: NAV, oracle: ORACLE_GOOD, issuedAt: tamperIssuedAt },
});
evidence.steps.attestationTampered = { rejected: !tamper.ok, error: tamper.error ?? null };
evidence.checks.tamperedAttestationRejected = !tamper.ok;
console.log("tampered attestation rejected:", !tamper.ok, tamper.error ?? "");

const wrongAttestor = await simulateAttestation({
  reserves: RESERVES_GOOD, issuedAt: nowSecs(), signerKp: adminKp,
});
evidence.steps.attestationWrongAttestor = { rejected: !wrongAttestor.ok, error: wrongAttestor.error ?? null };
evidence.checks.wrongAttestorRejected = !wrongAttestor.ok;
console.log("wrong attestor rejected:", !wrongAttestor.ok, wrongAttestor.error ?? "");
await save();

// 7. Under-reserved attestation blocks borrow.
await submitAttestation("attestationUnderReserved", { reserves: RESERVES_UNDER, issuedAt: nowSecs() });
evidence.steps.statusUnderReserved = await status();
const borrowUnder = await borrowSim(10_000_000n);
evidence.steps.borrowUnderReserved = { rejected: !borrowUnder.ok, error: borrowUnder.error ?? null };
evidence.checks.borrowBlockedUnderReserved =
  !borrowUnder.ok && evidence.steps.statusUnderReserved.reason_code === 3;
console.log("borrow under-reserved rejected:", !borrowUnder.ok, borrowUnder.error ?? "");
await save();

// 8. Oracle deviation beyond bound blocks borrow.
await submitAttestation("attestationOracleDeviation", {
  reserves: RESERVES_GOOD, oracle: ORACLE_BAD, issuedAt: nowSecs(),
});
evidence.steps.statusOracleDeviation = await status();
const borrowDeviation = await borrowSim(10_000_000n);
evidence.steps.borrowOracleDeviation = { rejected: !borrowDeviation.ok, error: borrowDeviation.error ?? null };
evidence.checks.borrowBlockedOracleDeviation =
  !borrowDeviation.ok && evidence.steps.statusOracleDeviation.reason_code === 4;
console.log("borrow oracle deviation rejected:", !borrowDeviation.ok, borrowDeviation.error ?? "");
await save();

// 9. Renewal with a fresh valid attestation reopens borrow.
await submitAttestation("attestationRenewal", { reserves: RESERVES_GOOD, issuedAt: nowSecs() });
evidence.steps.statusRenewal = await status();
evidence.checks.guardOpenRenewal = evidence.steps.statusRenewal.open === true;
const borrow2 = await sendPrepared(
  await buildTx(borrowerKp, guardCall("borrow", addr(borrowerKp), i128(10_000_000n))),
  borrowerKp,
  "borrow-after-renewal",
);
evidence.steps.borrowAfterRenewal = { hash: borrow2.hash, ledger: borrow2.ledger, amountScaled: "10000000", position: borrow2.returnValue };
evidence.checks.borrowAllowedAfterRenewal = true;
await save();

// 10. Suspending the credential closes borrowing on the stored
// attestation. Repay stays open. Reinstatement bumps the credential
// version, so renewal must sign the new version.
const suspendCredential = await sendPrepared(
  await buildTx(adminKp, guardCall("set_credential_status", addr(adminKp), bytes(CREDENTIAL_ID), u32(1))),
  adminKp,
  "suspend-credential",
);
evidence.steps.suspendCredential = { hash: suspendCredential.hash, ledger: suspendCredential.ledger };
evidence.steps.statusCredentialSuspended = await status();
const borrowSuspended = await borrowSim(10_000_000n);
evidence.steps.borrowCredentialSuspended = { rejected: !borrowSuspended.ok, error: borrowSuspended.error ?? null };
evidence.checks.borrowBlockedCredentialSuspended =
  !borrowSuspended.ok && evidence.steps.statusCredentialSuspended.reason_code === 10;
console.log("borrow credential suspended rejected:", !borrowSuspended.ok, borrowSuspended.error ?? "");
const reinstateCredential = await sendPrepared(
  await buildTx(adminKp, guardCall("set_credential_status", addr(adminKp), bytes(CREDENTIAL_ID), u32(0))),
  adminKp,
  "reinstate-credential",
);
evidence.steps.reinstateCredential = { hash: reinstateCredential.hash, ledger: reinstateCredential.ledger };
credentialVersion = 3;
await submitAttestation("attestationAfterCredentialRenewal", { reserves: RESERVES_GOOD, issuedAt: nowSecs() });
evidence.steps.statusAfterCredentialRenewal = await status();
evidence.checks.guardOpenAfterCredentialRenewal = evidence.steps.statusAfterCredentialRenewal.open === true;
await save();

// 11. Deactivating the origin record closes borrowing the same way.
const deactivateOrigin = await sendPrepared(
  await buildTx(adminKp, guardCall("set_origin_active", addr(adminKp), bytes(ORIGIN_ID), sdk.nativeToScVal(false, { type: "bool" }))),
  adminKp,
  "deactivate-origin",
);
evidence.steps.deactivateOrigin = { hash: deactivateOrigin.hash, ledger: deactivateOrigin.ledger };
evidence.steps.statusOriginDeactivated = await status();
const borrowOriginOff = await borrowSim(10_000_000n);
evidence.steps.borrowOriginDeactivated = { rejected: !borrowOriginOff.ok, error: borrowOriginOff.error ?? null };
evidence.checks.borrowBlockedOriginDeactivated =
  !borrowOriginOff.ok && evidence.steps.statusOriginDeactivated.reason_code === 11;
console.log("borrow origin deactivated rejected:", !borrowOriginOff.ok, borrowOriginOff.error ?? "");
const reactivateOrigin = await sendPrepared(
  await buildTx(adminKp, guardCall("set_origin_active", addr(adminKp), bytes(ORIGIN_ID), sdk.nativeToScVal(true, { type: "bool" }))),
  adminKp,
  "reactivate-origin",
);
evidence.steps.reactivateOrigin = { hash: reactivateOrigin.hash, ledger: reactivateOrigin.ledger };
await submitAttestation("attestationAfterOriginRenewal", { reserves: RESERVES_GOOD, issuedAt: nowSecs() });
evidence.steps.statusAfterOriginRenewal = await status();
evidence.checks.guardOpenAfterOriginRenewal = evidence.steps.statusAfterOriginRenewal.open === true;
await save();

const finalPosition = await simulate(adminKp, guardCall("position", addr(borrowerKp)));
evidence.steps.finalPosition = finalPosition.returnValue;
evidence.explorer = {
  testAsset: `https://stellar.expert/explorer/testnet/contract/${token.contractId}`,
  guard: `https://stellar.expert/explorer/testnet/contract/${guard.contractId}`,
};
await save();

console.log("checks:", JSON.stringify(evidence.checks, null, 2));
assert.deepEqual(evidence.checks, {
  borrowBlockedNoAttestation: true,
  guardOpenFresh: true,
  borrowAllowedFresh: true,
  borrowBlockedStale: true,
  repayAllowedWhileStale: true,
  depositAllowedWhileStale: true,
  tamperedAttestationRejected: true,
  wrongAttestorRejected: true,
  borrowBlockedUnderReserved: true,
  borrowBlockedOracleDeviation: true,
  guardOpenRenewal: true,
  borrowAllowedAfterRenewal: true,
  borrowBlockedCredentialSuspended: true,
  guardOpenAfterCredentialRenewal: true,
  borrowBlockedOriginDeactivated: true,
  guardOpenAfterOriginRenewal: true,
});
console.log("evidence written to evidence/attested-collateral-run.json");
