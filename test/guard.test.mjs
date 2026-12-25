import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import * as sdk from "@stellar/stellar-sdk";
import {
  buildAttestationMessageV2,
  guardReasonLabel,
  oracleDeviationBps,
  positionHealth,
  validateGuardConfig,
  ZERO_HASH,
} from "../src/guard-client.mjs";

const ASSET_ID = "CBSYOQZR3KDRN22OXT2KBNMY3IV4UCQTALEXFUYX2V4M7VWUZNNIWODO";
const hash = (text) => createHash("sha256").update(text).digest();

function sampleMessage(overrides = {}) {
  const attestor = sdk.Keypair.random();
  return {
    attestor,
    message: buildAttestationMessageV2({
      assetId: ASSET_ID,
      attestorPublicKey: sdk.StrKey.decodeEd25519PublicKey(attestor.publicKey()),
      reservesScaled: 1_050_000_000n,
      navScaled: 10_000_000n,
      oracleScaled: 10_100_000n,
      issuedAt: 1_800_000_000,
      expiresAt: 1_800_003_600,
      sequence: 1,
      attestorVersion: 1,
      provenanceHash: hash("reserve-report"),
      credentialId: hash("credential-1"),
      credentialVersion: 1,
      originId: hash("origin-stellar-testnet"),
      originProofHash: hash("origin-proof-bundle"),
      ...overrides,
    }),
  };
}

test("attestation message has the exact v2 layout and verifies", () => {
  const { attestor, message } = sampleMessage();
  // domain 31 + asset 56 + key 32 + 3*i128 48 + 3*u64 24 + u32 4
  // + provenance 32 + credential 32 + u32 4 + origin 32 + proof 32
  assert.equal(message.length, 327);
  assert.equal(message.subarray(0, 31).toString("utf8"), "fonsara:attested-collateral:v2:");
  assert.equal(message.subarray(31, 87).toString("utf8"), ASSET_ID);
  const signature = attestor.sign(message);
  assert.equal(attestor.verify(message, signature), true);
});

test("tampering any bound field breaks the signature", () => {
  const { attestor, message } = sampleMessage();
  const signature = attestor.sign(message);
  for (const overrides of [
    { reservesScaled: 2_000_000_000n },
    { navScaled: 11_000_000n },
    { oracleScaled: 9_000_000n },
    { sequence: 2 },
    { credentialId: hash("credential-2") },
    { credentialVersion: 2 },
    { originId: hash("origin-other-chain") },
    { originProofHash: hash("forged-proof") },
    { provenanceHash: hash("other-report") },
  ]) {
    const tampered = sampleMessage(overrides).message;
    // Rebuild with the same attestor key so only the field differs.
    const rebuilt = buildAttestationMessageV2({
      assetId: ASSET_ID,
      attestorPublicKey: sdk.StrKey.decodeEd25519PublicKey(attestor.publicKey()),
      reservesScaled: 1_050_000_000n,
      navScaled: 10_000_000n,
      oracleScaled: 10_100_000n,
      issuedAt: 1_800_000_000,
      expiresAt: 1_800_003_600,
      sequence: 1,
      attestorVersion: 1,
      provenanceHash: hash("reserve-report"),
      credentialId: hash("credential-1"),
      credentialVersion: 1,
      originId: hash("origin-stellar-testnet"),
      originProofHash: hash("origin-proof-bundle"),
      ...overrides,
    });
    assert.notDeepEqual(rebuilt, message);
    assert.equal(attestor.verify(rebuilt, signature), false);
    assert.ok(tampered.length === message.length);
  }
});

test("message builder rejects malformed inputs", () => {
  assert.throws(() => sampleMessage({ assetId: "SHORT" }), /56 character/);
  assert.throws(
    () =>
      buildAttestationMessageV2({
        assetId: ASSET_ID,
        attestorPublicKey: Buffer.alloc(31),
        reservesScaled: 1n,
        navScaled: 1n,
        oracleScaled: 1n,
        issuedAt: 1,
        expiresAt: 2,
        sequence: 1,
        attestorVersion: 1,
      }),
    /32 bytes/,
  );
  assert.equal(ZERO_HASH.length, 32);
});

test("config validation mirrors the contract bounds", () => {
  assert.deepEqual(
    validateGuardConfig({
      maxAgeSecs: 3600,
      maxDeviationBps: 200,
      ltvBps: 5000,
      liquidationThresholdBps: 7500,
      closeFactorBps: 5000,
      liquidationBonusBps: 500,
    }),
    [],
  );
  const problems = validateGuardConfig({
    maxAgeSecs: 59,
    maxDeviationBps: 5001,
    ltvBps: 7500,
    liquidationThresholdBps: 7500,
    closeFactorBps: 99,
    liquidationBonusBps: 2001,
  });
  assert.equal(problems.length, 5);
});

test("health math matches the contract liquidation boundary", () => {
  const healthy = positionHealth({
    collateralBaseUnits: 100_000_000n,
    debtScaled: 40_000_000n,
    navScaled: 10_000_000n,
    oracleScaled: 10_100_000n,
  });
  assert.equal(healthy.maxDebtScaled, 50_000_000n);
  assert.equal(healthy.liquidationValueScaled, 75_000_000n);
  assert.equal(healthy.healthBps, 18_750);
  assert.equal(healthy.liquidatable, false);
  // NAV drops to 0.60 with 5.00 debt on 10 tokens.
  const stressed = positionHealth({
    collateralBaseUnits: 100_000_000n,
    debtScaled: 50_000_000n,
    navScaled: 6_000_000n,
    oracleScaled: 6_000_000n,
  });
  assert.equal(stressed.healthBps, 9_000);
  assert.equal(stressed.liquidatable, true);
  const noDebt = positionHealth({
    collateralBaseUnits: 0n,
    debtScaled: 0n,
    navScaled: 10_000_000n,
    oracleScaled: 10_000_000n,
  });
  assert.equal(noDebt.healthBps, 1_000_000);
  assert.equal(noDebt.liquidatable, false);
});

test("deviation and reason labels cover the integrated loop", () => {
  assert.equal(oracleDeviationBps(10_000_000n, 10_100_000n), 100);
  assert.equal(oracleDeviationBps(10_000_000n, 11_000_000n), 1000);
  assert.match(guardReasonLabel(10), /credential/);
  assert.match(guardReasonLabel(11), /cross-chain origin/);
  assert.equal(guardReasonLabel(0), "open");
});
