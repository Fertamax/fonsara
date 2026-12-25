// Bridge checkout inside the Fonsara web surface, staging only,
// 25 Dec 2026 night WIB.
//
// What this is: a deterministic testnet adapter plus checkout state
// machine that lives inside Fonsara, so a user never has to trust an
// outside platform page to see a quote, a fee, slippage, expiry, a
// status, and a hash chained record. Two routes:
//
//   1. idr_anchor_onramp: rupiah in through a Stellar anchor onramp
//      descriptor, USDC on Stellar testnet out.
//   2. solana_usdc_bridge: USDC with a Solana devnet provenance
//      descriptor in, USDC on Stellar testnet out.
//   3. bnb_usdc_bridge: USDC with a BNB Smart Chain testnet
//      provenance descriptor in, USDC on Stellar testnet out.
//   4. eth_usdc_bridge: USDC with an Ethereum Sepolia provenance
//      descriptor in, USDC on Stellar testnet out.
//
// Wallet connection is non custody. Fonsara never holds a key and
// never asks for a secret, seed, or private key. In staging the user
// signature step is a deterministic mock signer only, clearly
// labeled not cryptographic. A completed simulated checkout can then
// pay the attestation refresh API price, 0.01 USDC, as a simulated
// payment record binding the checkout record hash. That closes the
// loop back into the two type product: bridge in, buy attestation,
// guard decides.
//
// What this is not: a real bridge, a real anchor, a real rate, a
// real Solana verification, custody, or mainnet. The anchor partner,
// the bridge operator, live rates, KYC, payment rails, and source
// chain finality are all UNKNOWN. The adapter answers with a fixed
// deterministic fixture so the checkout math and the fail closed
// behaviour can be tested end to end. Every result carries
// realBridgeExecuted false, mainnetClaimed false, and zero bridge
// signatures. Anything unknown, mismatched, expired, or tampered
// fails closed as BLOCKED_UNKNOWN and is kept in the record chain.
//
// No network, no keys, no real signing, no transaction is sent anywhere.

import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";

export const BRIDGE_ADAPTER_ID = "fonsara-deterministic-testnet-adapter-v1";
export const BRIDGE_GENESIS_HASH = "0".repeat(64);
export const QUOTE_TTL_SECS = 120;

export const BRIDGE_ROUTES = Object.freeze({
  idr_anchor_onramp: Object.freeze({
    routeId: "idr_anchor_onramp",
    label: "Rupiah anchor onramp to Stellar stablecoin",
    source: Object.freeze({
      chain: "fiat:idr",
      asset: "IDR",
      descriptor: "stellar-anchor-onramp-descriptor",
      partnerStatus: "UNKNOWN",
    }),
    destination: Object.freeze({
      chain: "stellar:testnet",
      asset: "USDC",
      descriptor: "stellar-testnet-usdc",
    }),
    // Deterministic fixture only. This is not a live rate and must
    // never be shown as one. A real anchor quote is UNKNOWN.
    fixtureRateSourcePerDest: 16000,
    feeBps: 50,
    fixedFeeDest: 0.05,
    expectedSlippageBps: 25,
    minAmountIn: 10000,
    maxAmountIn: 100000000,
    provenanceRequired: false,
    unknowns: Object.freeze([
      "anchor_partner_UNKNOWN",
      "live_rate_UNKNOWN",
      "kyc_and_payment_rail_UNKNOWN",
      "settlement_UNKNOWN",
    ]),
  }),
  solana_usdc_bridge: Object.freeze({
    routeId: "solana_usdc_bridge",
    label: "Solana USDC cross chain provenance to Stellar stablecoin",
    source: Object.freeze({
      chain: "solana:devnet",
      asset: "USDC",
      descriptor: "solana-devnet-usdc-descriptor",
      partnerStatus: "UNKNOWN",
    }),
    destination: Object.freeze({
      chain: "stellar:testnet",
      asset: "USDC",
      descriptor: "stellar-testnet-usdc",
    }),
    fixtureRateSourcePerDest: 1,
    feeBps: 30,
    fixedFeeDest: 0.01,
    expectedSlippageBps: 10,
    minAmountIn: 1,
    maxAmountIn: 10000,
    provenanceRequired: true,
    allowedBridgeIds: Object.freeze(["fonsara-testnet-bridge-descriptor-1"]),
    sourceTxPattern: "solana_base58",
    unknowns: Object.freeze([
      "bridge_operator_UNKNOWN",
      "source_chain_finality_UNKNOWN",
      "live_rate_UNKNOWN",
      "settlement_UNKNOWN",
    ]),
  }),
  bnb_usdc_bridge: Object.freeze({
    routeId: "bnb_usdc_bridge",
    label: "BNB Chain USDC cross chain provenance to Stellar stablecoin",
    source: Object.freeze({
      chain: "bnb:testnet",
      asset: "USDC",
      descriptor: "bnb-testnet-usdc-descriptor",
      partnerStatus: "UNKNOWN",
    }),
    destination: Object.freeze({
      chain: "stellar:testnet",
      asset: "USDC",
      descriptor: "stellar-testnet-usdc",
    }),
    fixtureRateSourcePerDest: 1,
    feeBps: 35,
    fixedFeeDest: 0.01,
    expectedSlippageBps: 12,
    minAmountIn: 1,
    maxAmountIn: 10000,
    provenanceRequired: true,
    allowedBridgeIds: Object.freeze(["fonsara-testnet-bridge-descriptor-1"]),
    sourceTxPattern: "evm_hex",
    unknowns: Object.freeze([
      "bridge_operator_UNKNOWN",
      "source_chain_finality_UNKNOWN",
      "live_rate_UNKNOWN",
      "settlement_UNKNOWN",
    ]),
  }),
  eth_usdc_bridge: Object.freeze({
    routeId: "eth_usdc_bridge",
    label: "Ethereum USDC cross chain provenance to Stellar stablecoin",
    source: Object.freeze({
      chain: "ethereum:sepolia",
      asset: "USDC",
      descriptor: "ethereum-sepolia-usdc-descriptor",
      partnerStatus: "UNKNOWN",
    }),
    destination: Object.freeze({
      chain: "stellar:testnet",
      asset: "USDC",
      descriptor: "stellar-testnet-usdc",
    }),
    fixtureRateSourcePerDest: 1,
    feeBps: 40,
    fixedFeeDest: 0.02,
    expectedSlippageBps: 15,
    minAmountIn: 1,
    maxAmountIn: 10000,
    provenanceRequired: true,
    allowedBridgeIds: Object.freeze(["fonsara-testnet-bridge-descriptor-1"]),
    sourceTxPattern: "evm_hex",
    unknowns: Object.freeze([
      "bridge_operator_UNKNOWN",
      "source_chain_finality_UNKNOWN",
      "live_rate_UNKNOWN",
      "settlement_UNKNOWN",
    ]),
  }),
});

const SOURCE_TX_RES = {
  solana_base58: /^[1-9A-HJ-NP-Za-km-z]{43,88}$/,
  evm_hex: /^0x[0-9a-fA-F]{64}$/,
};

function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

function round6(value) {
  return Math.round(value * 1e6) / 1e6;
}

function blocked(reasons, extra = {}) {
  return {
    ok: false,
    status: "BLOCKED_UNKNOWN",
    reasons,
    realBridgeExecuted: false,
    mainnetClaimed: false,
    bridgeSignatures: 0,
    ...extra,
  };
}

/**
 * Deterministic quote. Same inputs and same now give the same quote
 * and the same quote hash. adapterState must be "simulated_ready";
 * anything else, including "UNKNOWN", fails closed with no quote.
 */
export function quoteBridgeCheckout({
  routeId,
  amountIn,
  maxSlippageBps = 100,
  destinationAsset = "USDC",
  destinationChain = "stellar:testnet",
  adapterState = "simulated_ready",
  now,
  nonce = "0",
} = {}) {
  if (!Number.isInteger(now)) {
    return blocked(["now_required_integer_seconds"]);
  }
  if (adapterState !== "simulated_ready") {
    return blocked(["adapter_state_UNKNOWN_fail_closed"]);
  }
  const route = BRIDGE_ROUTES[routeId];
  if (!route) return blocked(["route_UNKNOWN"]);
  if (destinationChain !== "stellar:testnet") {
    return blocked(["destination_chain_not_stellar_testnet_mainnet_not_claimed"]);
  }
  if (destinationAsset !== route.destination.asset) {
    return blocked(["destination_asset_UNKNOWN_for_route"]);
  }
  if (typeof amountIn !== "number" || !Number.isFinite(amountIn) || amountIn <= 0) {
    return blocked(["amount_invalid"]);
  }
  if (amountIn < route.minAmountIn) return blocked(["amount_below_route_minimum"]);
  if (amountIn > route.maxAmountIn) return blocked(["amount_above_testnet_cap"]);
  if (!Number.isInteger(maxSlippageBps) || maxSlippageBps < 0 || maxSlippageBps > 1000) {
    return blocked(["max_slippage_invalid"]);
  }
  if (route.expectedSlippageBps > maxSlippageBps) {
    return blocked(["expected_slippage_above_user_tolerance"]);
  }

  const grossDest = amountIn / route.fixtureRateSourcePerDest;
  const feeDest = grossDest * (route.feeBps / 10000) + route.fixedFeeDest;
  const netDest = grossDest - feeDest;
  if (netDest <= 0) return blocked(["fee_consumes_amount"]);
  const minReceivedDest = netDest * (1 - maxSlippageBps / 10000);

  const quote = {
    adapterId: BRIDGE_ADAPTER_ID,
    adapterMode: "deterministic_testnet_fixture",
    routeId: route.routeId,
    label: route.label,
    source: { ...route.source },
    destination: { ...route.destination },
    amountIn,
    amountInAsset: route.source.asset,
    fixtureRateSourcePerDest: route.fixtureRateSourcePerDest,
    rateStatus: "FIXTURE_NOT_LIVE_UNKNOWN_REAL_RATE",
    grossDest: round6(grossDest),
    feeBps: route.feeBps,
    fixedFeeDest: route.fixedFeeDest,
    feeDest: round6(feeDest),
    netDest: round6(netDest),
    expectedSlippageBps: route.expectedSlippageBps,
    maxSlippageBps,
    minReceivedDest: round6(minReceivedDest),
    issuedAt: now,
    expiresAt: now + QUOTE_TTL_SECS,
    nonce: String(nonce),
    provenanceRequired: route.provenanceRequired,
    unknowns: [...route.unknowns],
    realBridgeExecuted: false,
    mainnetClaimed: false,
    bridgeSignatures: 0,
  };
  quote.quoteHash = sha256(canonicalJson(quote));
  return { ok: true, status: "QUOTED_SIMULATED_TESTNET", quote };
}

export function provenanceHash(provenance) {
  return sha256(canonicalJson({
    originChain: provenance?.originChain ?? null,
    originAsset: provenance?.originAsset ?? null,
    bridgeId: provenance?.bridgeId ?? null,
    sourceTxDescriptor: provenance?.sourceTxDescriptor ?? null,
    amountIn: provenance?.amountIn ?? null,
  }));
}

function checkProvenance(route, quote, provenance) {
  if (!route.provenanceRequired) {
    return { ok: true, status: "ANCHOR_PARTNER_UNKNOWN_SIMULATED_ONLY" };
  }
  if (!provenance || typeof provenance !== "object") {
    return { ok: false, reasons: ["provenance_missing_UNKNOWN"] };
  }
  const reasons = [];
  if (provenance.originChain !== route.source.chain) reasons.push("provenance_origin_chain_mismatch");
  if (provenance.originAsset !== route.source.asset) reasons.push("provenance_origin_asset_mismatch");
  if (!route.allowedBridgeIds.includes(provenance.bridgeId)) reasons.push("provenance_bridge_not_allowlisted_UNKNOWN");
  const txRe = SOURCE_TX_RES[route.sourceTxPattern] ?? SOURCE_TX_RES.solana_base58;
  if (typeof provenance.sourceTxDescriptor !== "string" || !txRe.test(provenance.sourceTxDescriptor)) {
    reasons.push("provenance_source_tx_descriptor_invalid_UNKNOWN");
  }
  if (provenance.amountIn !== quote.amountIn) reasons.push("provenance_amount_mismatch");
  if (reasons.length) return { ok: false, reasons };
  // Descriptor shape and allowlist pass. Whether that source
  // transaction exists or finalized on Solana is still UNKNOWN,
  // because this adapter reads no chain. Simulated record only.
  return { ok: true, status: "DESCRIPTOR_OK_SOURCE_FINALITY_UNKNOWN" };
}


export const MOCK_SIGNER_ID = "fonsara-staging-mock-signer-v1";
export const REFRESH_API_PRICE_USDC = 0.01;

/**
 * Non custody wallet connection, staging mock only. No secret, seed,
 * or private key is ever asked for, accepted, or stored. The address
 * is a deterministic descriptor derived from a public label, so the
 * connect and sign steps can be tested. It is not a real wallet, the
 * mock signature is not cryptographic, and it authorizes nothing.
 * In a real future flow the user wallet signs on the user device and
 * Fonsara still holds no key. That flow is not claimed here.
 */
export function connectMockWallet({ label = "staging-user" } = {}) {
  const cleanLabel = String(label).slice(0, 64) || "staging-user";
  const addressDescriptor = "mock-wallet-" + sha256(
    canonicalJson({ signer: MOCK_SIGNER_ID, label: cleanLabel }),
  ).slice(0, 40);
  return {
    ok: true,
    status: "CONNECTED_MOCK_NON_CUSTODY",
    signerId: MOCK_SIGNER_ID,
    label: cleanLabel,
    addressDescriptor,
    custody: "non_custody_fonsara_holds_no_key",
    secretRequested: false,
    realWalletConnected: false,
    mainnetClaimed: false,
  };
}

export function signCheckoutIntentMock({ wallet, quote, now } = {}) {
  if (!wallet || wallet.status !== "CONNECTED_MOCK_NON_CUSTODY"
    || typeof wallet.addressDescriptor !== "string") {
    return blocked(["wallet_not_connected_UNKNOWN"]);
  }
  if (!quote || typeof quote.quoteHash !== "string") {
    return blocked(["quote_missing_UNKNOWN"]);
  }
  if (!Number.isInteger(now)) return blocked(["now_required_integer_seconds"]);
  if (now > quote.expiresAt) return blocked(["quote_expired"], { quoteHash: quote.quoteHash });
  const intent = {
    signerId: MOCK_SIGNER_ID,
    addressDescriptor: wallet.addressDescriptor,
    quoteHash: quote.quoteHash,
    routeId: quote.routeId,
    amountIn: quote.amountIn,
    netDest: quote.netDest,
    signedAt: now,
    signatureKind: "MOCK_SIGNATURE_NOT_CRYPTOGRAPHIC",
    custody: "non_custody_fonsara_holds_no_key",
    secretRequested: false,
  };
  intent.mockSignature = sha256(canonicalJson(intent));
  return { ok: true, status: "INTENT_SIGNED_MOCK", intent };
}

function checkWalletIntent(quote, walletIntent, requireWalletIntent) {
  if (!walletIntent) {
    return requireWalletIntent
      ? { ok: false, reasons: ["wallet_intent_unsigned_UNKNOWN"] }
      : { ok: true, status: "NO_WALLET_INTENT_SIMULATED_ONLY" };
  }
  const { mockSignature, ...unsigned } = walletIntent;
  const reasons = [];
  if (walletIntent.signerId !== MOCK_SIGNER_ID) reasons.push("wallet_signer_UNKNOWN");
  if (walletIntent.quoteHash !== quote.quoteHash) reasons.push("wallet_intent_quote_mismatch");
  if (walletIntent.signatureKind !== "MOCK_SIGNATURE_NOT_CRYPTOGRAPHIC") reasons.push("wallet_signature_kind_UNKNOWN");
  if (typeof mockSignature !== "string" || sha256(canonicalJson(unsigned)) !== mockSignature) {
    reasons.push("wallet_intent_tampered_hash_mismatch");
  }
  if (reasons.length) return { ok: false, reasons };
  return { ok: true, status: "MOCK_INTENT_OK_NOT_CRYPTOGRAPHIC" };
}

/**
 * Pay the attestation refresh API from a completed simulated
 * checkout. Price 0.01 USDC testnet hypothesis, unvalidated. The
 * payment record binds the checkout record hash, so bridge in to
 * attestation purchase is one auditable chain. Simulated only, no
 * settlement is claimed.
 */
export function payRefreshApiFromCheckout({ record, priceUsdc = REFRESH_API_PRICE_USDC, now } = {}) {
  if (!Number.isInteger(now)) return blocked(["now_required_integer_seconds"]);
  if (!record || record.status !== "COMPLETED_SIMULATED_TESTNET"
    || typeof record.recordHash !== "string") {
    return blocked(["checkout_not_completed_UNKNOWN"]);
  }
  if (typeof priceUsdc !== "number" || !Number.isFinite(priceUsdc) || priceUsdc <= 0) {
    return blocked(["refresh_price_invalid"]);
  }
  if (record.netDest < priceUsdc) return blocked(["insufficient_net_dest_for_refresh"]);
  const payment = {
    adapterId: BRIDGE_ADAPTER_ID,
    purpose: "attestation_refresh_api",
    checkoutRecordHash: record.recordHash,
    routeId: record.routeId,
    priceUsdc,
    priceStatus: "UNVALIDATED_HYPOTHESIS",
    netDestBefore: record.netDest,
    remainingDest: round6(record.netDest - priceUsdc),
    destination: { ...record.destination },
    paidAt: now,
    status: "PAID_SIMULATED_TESTNET",
    settlementStatus: "UNKNOWN_NO_REAL_SETTLEMENT",
    realBridgeExecuted: false,
    mainnetClaimed: false,
    bridgeSignatures: 0,
  };
  payment.paymentHash = sha256(canonicalJson(payment));
  return { ok: true, status: payment.status, payment };
}

/**
 * Confirm a quote inside the simulated checkout. Expired, tampered,
 * mismatched provenance, or unknown adapter state all fail closed.
 * A pass seals a simulated testnet record. It moves no funds.
 */
export function confirmBridgeCheckout({ quote, provenance = null, adapterState = "simulated_ready", walletIntent = null, requireWalletIntent = false, now } = {}) {
  if (!Number.isInteger(now)) return blocked(["now_required_integer_seconds"]);
  if (adapterState !== "simulated_ready") return blocked(["adapter_state_UNKNOWN_fail_closed"]);
  if (!quote || typeof quote !== "object" || typeof quote.quoteHash !== "string") {
    return blocked(["quote_missing_UNKNOWN"]);
  }
  const { quoteHash, ...unsigned } = quote;
  if (sha256(canonicalJson(unsigned)) !== quoteHash) {
    return blocked(["quote_tampered_hash_mismatch"]);
  }
  const route = BRIDGE_ROUTES[quote.routeId];
  if (!route) return blocked(["route_UNKNOWN"]);
  if (now > quote.expiresAt) {
    return blocked(["quote_expired"], { quoteHash, expiresAt: quote.expiresAt });
  }
  const provenanceCheck = checkProvenance(route, quote, provenance);
  if (!provenanceCheck.ok) {
    return blocked(provenanceCheck.reasons, { quoteHash });
  }
  const walletCheck = checkWalletIntent(quote, walletIntent, requireWalletIntent);
  if (!walletCheck.ok) {
    return blocked(walletCheck.reasons, { quoteHash });
  }
  const record = {
    adapterId: BRIDGE_ADAPTER_ID,
    routeId: quote.routeId,
    quoteHash,
    provenanceHash: route.provenanceRequired ? provenanceHash(provenance) : null,
    provenanceStatus: provenanceCheck.status,
    walletStatus: walletCheck.status,
    walletAddressDescriptor: walletIntent?.addressDescriptor ?? null,
    amountIn: quote.amountIn,
    amountInAsset: quote.amountInAsset,
    netDest: quote.netDest,
    minReceivedDest: quote.minReceivedDest,
    destination: { ...quote.destination },
    confirmedAt: now,
    status: "COMPLETED_SIMULATED_TESTNET",
    settlementStatus: "UNKNOWN_NO_REAL_SETTLEMENT",
    realBridgeExecuted: false,
    mainnetClaimed: false,
    bridgeSignatures: 0,
    unknowns: [...quote.unknowns],
  };
  record.recordHash = sha256(canonicalJson(record));
  return { ok: true, status: record.status, record };
}

/**
 * Append only hash chained record for one checkout session. Blocked
 * attempts are kept, never dropped, matching the Fonsara record rule.
 */
export class BridgeCheckoutSession {
  constructor() {
    this.entries = [];
    this.head = BRIDGE_GENESIS_HASH;
    this.quote = null;
    this.wallet = null;
    this.walletIntent = null;
    this.record = null;
  }

  append(type, outcome, detail, now) {
    const entry = {
      seq: this.entries.length + 1,
      prevHash: this.head,
      type,
      outcome,
      detail,
      at: now,
    };
    entry.hash = sha256(canonicalJson(entry));
    this.entries.push(entry);
    this.head = entry.hash;
    return entry;
  }

  connectWallet({ label = "staging-user", now } = {}) {
    this.wallet = connectMockWallet({ label });
    this.append("wallet_connect", "connected_mock_non_custody", {
      addressDescriptor: this.wallet.addressDescriptor,
      secretRequested: false,
    }, Number.isInteger(now) ? now : 0);
    return this.wallet;
  }

  signIntent({ now } = {}) {
    const result = signCheckoutIntentMock({ wallet: this.wallet, quote: this.quote, now });
    if (result.ok) {
      this.walletIntent = result.intent;
      this.append("wallet_sign_intent", "intent_signed_mock", {
        quoteHash: result.intent.quoteHash,
        addressDescriptor: result.intent.addressDescriptor,
        signatureKind: result.intent.signatureKind,
      }, now);
    } else {
      this.walletIntent = null;
      this.append("wallet_sign_intent", "blocked_unknown", { reasons: result.reasons },
        Number.isInteger(now) ? now : 0);
    }
    return result;
  }

  payRefreshApi({ priceUsdc = REFRESH_API_PRICE_USDC, now } = {}) {
    const result = payRefreshApiFromCheckout({ record: this.record, priceUsdc, now });
    if (result.ok) {
      this.append("refresh_api_payment", "paid_simulated_testnet", {
        checkoutRecordHash: result.payment.checkoutRecordHash,
        paymentHash: result.payment.paymentHash,
        priceUsdc: result.payment.priceUsdc,
        remainingDest: result.payment.remainingDest,
      }, now);
    } else {
      this.append("refresh_api_payment", "blocked_unknown", { reasons: result.reasons },
        Number.isInteger(now) ? now : 0);
    }
    return result;
  }

  requestQuote(input) {
    const result = quoteBridgeCheckout(input);
    if (result.ok) {
      this.quote = result.quote;
      this.walletIntent = null;
      this.append("bridge_quote", "quoted_simulated_testnet", {
        routeId: result.quote.routeId,
        quoteHash: result.quote.quoteHash,
        amountIn: result.quote.amountIn,
        netDest: result.quote.netDest,
        expiresAt: result.quote.expiresAt,
      }, input.now);
    } else {
      this.quote = null;
      this.walletIntent = null;
      this.append("bridge_quote", "blocked_unknown", {
        routeId: input?.routeId ?? null,
        reasons: result.reasons,
      }, Number.isInteger(input?.now) ? input.now : 0);
    }
    return result;
  }

  confirm({ provenance = null, adapterState = "simulated_ready", now } = {}) {
    if (!this.quote) {
      const result = blocked(["no_active_quote_UNKNOWN"]);
      this.append("bridge_confirm", "blocked_unknown", { reasons: result.reasons },
        Number.isInteger(now) ? now : 0);
      return result;
    }
    const result = confirmBridgeCheckout({ quote: this.quote, provenance, adapterState, walletIntent: this.walletIntent, requireWalletIntent: true, now });
    if (result.ok) {
      this.record = result.record;
      this.append("bridge_confirm", "completed_simulated_testnet", {
        routeId: result.record.routeId,
        quoteHash: result.record.quoteHash,
        recordHash: result.record.recordHash,
        provenanceHash: result.record.provenanceHash,
        provenanceStatus: result.record.provenanceStatus,
      }, now);
    } else {
      this.append("bridge_confirm", "blocked_unknown", {
        routeId: this.quote.routeId,
        quoteHash: this.quote.quoteHash,
        reasons: result.reasons,
      }, Number.isInteger(now) ? now : 0);
    }
    return result;
  }

  verify() {
    return verifyBridgeRecordChain(this.entries);
  }
}

export function verifyBridgeRecordChain(entries) {
  let prevHash = BRIDGE_GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry.seq !== i + 1) {
      return { ok: false, atSeq: entry.seq ?? i + 1, reason: "sequence_gap", records: entries.length, head: prevHash };
    }
    if (entry.prevHash !== prevHash) {
      return { ok: false, atSeq: entry.seq, reason: "prev_hash_mismatch", records: entries.length, head: prevHash };
    }
    const { hash, ...unsigned } = entry;
    if (sha256(canonicalJson(unsigned)) !== hash) {
      return { ok: false, atSeq: entry.seq, reason: "record_hash_mismatch", records: entries.length, head: prevHash };
    }
    prevHash = hash;
  }
  return { ok: true, records: entries.length, head: prevHash };
}
