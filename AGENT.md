# Fonsara agent manual

Fonsara traces every asset back to its source.

Use this manual when an AI agent is about to pay an x402 endpoint on Stellar and must know whether the asset is genuine before signing.

## The one rule

Never trust a symbol. A token can report symbol USDC and still be an impostor. Trust only asset origin: the asset contract in the challenge, read back from Soroban RPC, matched against the canonical Stellar Asset Contract for the expected code and issuer.

## Check before paying

Run the endpoint checker first. It never pays.

```bash
node scripts/check-endpoint.mjs https://example.com/paid
```

Read the verdict field. ALLOWED means provenance and policy passed. BLOCKED means do not create a payment payload. Report the reasons exactly as printed. Do not retry a blocked payment with a different asset unless the human asks.

## Embed the guard

Import verifyPaymentRequirement and identifySacOrigin from src/verifier.mjs. Call the verifier inside the x402 client hook that runs before payment creation. If the verdict is not ALLOWED, abort creation. That ordering is the product: a blocked payment must leave the merchant with zero payment signatures.

Set policy limits for the task: per transaction limit, daily limit and spent today, and an allowed payTo when the merchant is known in advance. Unknown upstream data must fail closed.

## Prove it

```bash
npm run demo
npm run suite
```

The demo needs no wallet and no API key. It verifies recorded settlement hashes on Horizon and re-runs live provenance checks. The suite score and every case label are in evidence/attack-suite.json.

## Limits

Testnet proof only. No custody. The current policy allows exactly one asset, Circle issued USDC on Stellar testnet. The hero run receipt digest 680674b32ff864b156f8492b9ba29a899be0dea54478f8d19b08a6eb78beda5d binds that run challenge, decision, and settlement hash a0b383539772b10a0716840f600183987a8b585c865e5095b1ab36f9d6c03cb1, and is not anchored onchain yet. If Horizon or Soroban RPC cannot be read, Fonsara blocks. That is intended behavior, not an error to bypass.
