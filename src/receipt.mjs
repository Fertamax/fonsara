// Unsigned decision receipts.
//
// A receipt digest only proves agreement with the recorded contents.
// Anyone can recompute it. It is not a signature, not proof of payment,
// and not proof the verdict was correct. Anchoring a digest onchain
// (src/anchor.mjs) proves the digest and a settlement hash were recorded
// together, still not that the verdict was correct. The label travels
// inside the receipt so it cannot be quoted without the boundary.

import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";
import { registryInfo } from "./registry.mjs";

export const RECEIPT_PROOF_STATUS = {
  signed: false,
  anchoredOnchain: false,
  label: "UNSIGNED RECEIPT, NOT ANCHORED ONCHAIN. The digest only proves agreement with the recorded contents. Anyone can recompute it, so it is not proof of payment or of this verdict by itself.",
};

/**
 * Build an unsigned receipt for one decision.
 * @param {{challenge: object, decision: object, settlementHash?: string|null}} input
 * @returns {object} Receipt body plus receiptDigest.
 */
export function makeReceipt({ challenge, decision, settlementHash = null }) {
  const body = {
    product: "Fonsara",
    scope: "Pre-signature asset provenance and policy check for Stellar x402 payment requirements. Testnet payment authorization only for registry assets with proven settlement.",
    challenge,
    decision: {
      verdict: decision.verdict,
      reasons: decision.reasons,
      origin: decision.evidence?.origin ?? null,
      issuerFlags: decision.evidence?.issuerFlags ?? null,
      issuerHomeDomain: decision.evidence?.issuer?.homeDomain ?? null,
      paymentContext: decision.evidence?.paymentContext ?? null,
      registry: decision.evidence?.registry ?? registryInfo(),
      providerStatus: decision.evidence?.providerStatus ?? null,
      checkedAt: decision.checkedAt,
      verdictExpiresAt: decision.verdictExpiresAt ?? null,
      binding: decision.evidence?.binding ?? null,
    },
    settlementHash,
    proofStatus: RECEIPT_PROOF_STATUS,
  };
  const digest = createHash("sha256").update(canonicalJson(body)).digest("hex");
  return { ...body, receiptDigest: digest };
}

// Official registry, Stellar testnet. Registry membership and proven
// settlement are different claims, kept separate on purpose: USDC and EURC
// are Circle issued and PYUSD is Paxos issued, all verified live in this
// registry. x402 settlement proven with a hash: official USDC, and official
// EURC at exactly 0.000045 EURC on 24 Dec 2026 (evidence/multi-asset-spike.json).
// PYUSD settlement failed to prove and is not claimed.
// Issuer flags and home domains below were read live on Horizon and cross
// checked against RPC account entries on 24 Dec 2026; a live mismatch fails
// closed until the registry version is deliberately bumped.
