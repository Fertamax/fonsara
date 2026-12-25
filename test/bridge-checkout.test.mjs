// Bridge checkout staging tests. Deterministic fixture only, no
// network, no keys, no real bridge, no mainnet claim anywhere.

import test from "node:test";
import assert from "node:assert/strict";
import {
  BRIDGE_ROUTES,
  BridgeCheckoutSession,
  confirmBridgeCheckout,
  connectMockWallet,
  payRefreshApiFromCheckout,
  quoteBridgeCheckout,
  signCheckoutIntentMock,
  verifyBridgeRecordChain,
} from "../src/bridge-checkout.mjs";

const NOW = 1_800_000_000;
const SOLANA_TX = "5".repeat(88);

test("rupiah anchor onramp quote is deterministic with fee slippage expiry", () => {
  const input = { routeId: "idr_anchor_onramp", amountIn: 1600000, maxSlippageBps: 100, now: NOW, nonce: "a" };
  const first = quoteBridgeCheckout(input);
  const second = quoteBridgeCheckout(input);
  assert.equal(first.ok, true);
  assert.equal(first.status, "QUOTED_SIMULATED_TESTNET");
  assert.deepEqual(first.quote, second.quote);
  assert.equal(first.quote.grossDest, 100);
  assert.equal(first.quote.feeDest, 0.55);
  assert.equal(first.quote.netDest, 99.45);
  assert.equal(first.quote.minReceivedDest, 98.4555);
  assert.equal(first.quote.expiresAt, NOW + 120);
  assert.equal(first.quote.rateStatus, "FIXTURE_NOT_LIVE_UNKNOWN_REAL_RATE");
  assert.equal(first.quote.realBridgeExecuted, false);
  assert.equal(first.quote.mainnetClaimed, false);
  assert.equal(first.quote.bridgeSignatures, 0);
  assert.ok(first.quote.unknowns.includes("anchor_partner_UNKNOWN"));
});

test("solana provenance route completes simulated only and binds provenance hash", () => {
  const session = new BridgeCheckoutSession();
  const wallet = session.connectWallet({ label: "tester", now: NOW });
  assert.equal(wallet.secretRequested, false);
  assert.equal(wallet.realWalletConnected, false);
  const quoted = session.requestQuote({
    routeId: "solana_usdc_bridge", amountIn: 100, maxSlippageBps: 50, now: NOW, nonce: "b",
  });
  assert.equal(session.signIntent({ now: NOW + 1 }).ok, true);
  assert.equal(quoted.ok, true);
  assert.equal(quoted.quote.feeDest, 0.31);
  assert.equal(quoted.quote.netDest, 99.69);
  const done = session.confirm({
    now: NOW + 10,
    provenance: {
      originChain: "solana:devnet",
      originAsset: "USDC",
      bridgeId: "fonsara-testnet-bridge-descriptor-1",
      sourceTxDescriptor: SOLANA_TX,
      amountIn: 100,
    },
  });
  assert.equal(done.ok, true);
  assert.equal(done.status, "COMPLETED_SIMULATED_TESTNET");
  assert.equal(done.record.settlementStatus, "UNKNOWN_NO_REAL_SETTLEMENT");
  assert.equal(done.record.provenanceStatus, "DESCRIPTOR_OK_SOURCE_FINALITY_UNKNOWN");
  assert.match(done.record.provenanceHash, /^[0-9a-f]{64}$/);
  assert.equal(done.record.bridgeSignatures, 0);
  assert.equal(done.record.walletStatus, "MOCK_INTENT_OK_NOT_CRYPTOGRAPHIC");
  assert.equal(session.verify().ok, true);
  assert.equal(session.entries.length, 4);
});

test("unknown adapter route asset chain and amount all fail closed", () => {
  const cases = [
    { routeId: "idr_anchor_onramp", amountIn: 1600000, adapterState: "UNKNOWN", now: NOW },
    { routeId: "mystery_route", amountIn: 10, now: NOW },
    { routeId: "idr_anchor_onramp", amountIn: 1600000, destinationChain: "stellar:mainnet", now: NOW },
    { routeId: "idr_anchor_onramp", amountIn: 1600000, destinationAsset: "EURC", now: NOW },
    { routeId: "idr_anchor_onramp", amountIn: 0, now: NOW },
    { routeId: "idr_anchor_onramp", amountIn: 9999, now: NOW },
    { routeId: "solana_usdc_bridge", amountIn: 10001, now: NOW },
    { routeId: "idr_anchor_onramp", amountIn: 1600000, maxSlippageBps: 10, now: NOW },
  ];
  for (const input of cases) {
    const result = quoteBridgeCheckout(input);
    assert.equal(result.ok, false, JSON.stringify(input));
    assert.equal(result.status, "BLOCKED_UNKNOWN");
    assert.equal(result.bridgeSignatures, 0);
    assert.equal(result.quote, undefined);
  }
});

test("expired tampered and provenance mismatch confirmations fail closed and stay recorded", () => {
  const session = new BridgeCheckoutSession();
  session.connectWallet({ label: "tester", now: NOW });
  const quoted = session.requestQuote({
    routeId: "solana_usdc_bridge", amountIn: 50, maxSlippageBps: 50, now: NOW, nonce: "c",
  });
  assert.equal(quoted.ok, true);
  assert.equal(session.signIntent({ now: NOW + 1 }).ok, true);

  const mismatch = session.confirm({
    now: NOW + 5,
    provenance: {
      originChain: "solana:devnet",
      originAsset: "USDC",
      bridgeId: "unknown-bridge",
      sourceTxDescriptor: SOLANA_TX,
      amountIn: 50,
    },
  });
  assert.equal(mismatch.ok, false);
  assert.ok(mismatch.reasons.includes("provenance_bridge_not_allowlisted_UNKNOWN"));

  const expired = session.confirm({
    now: NOW + 121,
    provenance: {
      originChain: "solana:devnet",
      originAsset: "USDC",
      bridgeId: "fonsara-testnet-bridge-descriptor-1",
      sourceTxDescriptor: SOLANA_TX,
      amountIn: 50,
    },
  });
  assert.equal(expired.ok, false);
  assert.ok(expired.reasons.includes("quote_expired"));

  const tamperedQuote = { ...quoted.quote, netDest: 9999 };
  const tampered = confirmBridgeCheckout({ quote: tamperedQuote, now: NOW + 5 });
  assert.equal(tampered.ok, false);
  assert.ok(tampered.reasons.includes("quote_tampered_hash_mismatch"));

  // Blocked attempts are kept in the chain, never dropped.
  assert.equal(session.entries.length, 5);
  assert.equal(session.entries[3].outcome, "blocked_unknown");
  assert.equal(session.entries[4].outcome, "blocked_unknown");
  assert.equal(session.verify().ok, true);

  const edited = structuredClone(session.entries);
  edited[3].outcome = "completed_simulated_testnet";
  const check = verifyBridgeRecordChain(edited);
  assert.equal(check.ok, false);
  assert.equal(check.reason, "record_hash_mismatch");
});

test("routes never claim a real bridge or mainnet", () => {
  for (const route of Object.values(BRIDGE_ROUTES)) {
    assert.equal(route.destination.chain, "stellar:testnet");
    assert.equal(route.source.partnerStatus, "UNKNOWN");
    assert.ok(route.unknowns.length >= 4);
  }
});

test("bnb and eth provenance routes quote confirm and pay refresh api", () => {
  const evmTx = "0x" + "11".repeat(32);
  const cases = [
    { routeId: "bnb_usdc_bridge", originChain: "bnb:testnet", feeDest: 0.36, netDest: 99.64 },
    { routeId: "eth_usdc_bridge", originChain: "ethereum:sepolia", feeDest: 0.42, netDest: 99.58 },
  ];
  for (const c of cases) {
    const session = new BridgeCheckoutSession();
    session.connectWallet({ label: "tester", now: NOW });
    const quoted = session.requestQuote({
      routeId: c.routeId, amountIn: 100, maxSlippageBps: 50, now: NOW, nonce: c.routeId,
    });
    assert.equal(quoted.ok, true, c.routeId);
    assert.equal(quoted.quote.feeDest, c.feeDest);
    assert.equal(quoted.quote.netDest, c.netDest);
    assert.equal(session.signIntent({ now: NOW + 1 }).ok, true);
    const done = session.confirm({
      now: NOW + 10,
      provenance: {
        originChain: c.originChain, originAsset: "USDC",
        bridgeId: "fonsara-testnet-bridge-descriptor-1",
        sourceTxDescriptor: evmTx, amountIn: 100,
      },
    });
    assert.equal(done.ok, true, c.routeId);
    const paid = session.payRefreshApi({ now: NOW + 20 });
    assert.equal(paid.ok, true);
    assert.equal(paid.payment.priceUsdc, 0.01);
    assert.equal(paid.payment.checkoutRecordHash, done.record.recordHash);
    assert.equal(paid.payment.remainingDest, Math.round((c.netDest - 0.01) * 1e6) / 1e6);
    assert.equal(session.verify().ok, true);
  }
});

test("mock wallet is deterministic non custody and unsigned intent fails closed", () => {
  const first = connectMockWallet({ label: "same" });
  const second = connectMockWallet({ label: "same" });
  assert.deepEqual(first, second);
  assert.equal(first.secretRequested, false);
  assert.equal(first.custody, "non_custody_fonsara_holds_no_key");

  const session = new BridgeCheckoutSession();
  const quoted = session.requestQuote({
    routeId: "idr_anchor_onramp", amountIn: 1600000, maxSlippageBps: 100, now: NOW, nonce: "w",
  });
  assert.equal(quoted.ok, true);
  const unsigned = session.confirm({ now: NOW + 5 });
  assert.equal(unsigned.ok, false);
  assert.ok(unsigned.reasons.includes("wallet_intent_unsigned_UNKNOWN"));

  const noWalletSign = signCheckoutIntentMock({ wallet: null, quote: quoted.quote, now: NOW });
  assert.equal(noWalletSign.ok, false);

  session.connectWallet({ label: "tester", now: NOW });
  const signed = session.signIntent({ now: NOW + 6 });
  assert.equal(signed.ok, true);
  assert.equal(signed.intent.signatureKind, "MOCK_SIGNATURE_NOT_CRYPTOGRAPHIC");
  const done = session.confirm({ now: NOW + 7 });
  assert.equal(done.ok, true);

  const unpaid = payRefreshApiFromCheckout({ record: null, now: NOW });
  assert.equal(unpaid.ok, false);
  assert.equal(unpaid.status, "BLOCKED_UNKNOWN");
});
