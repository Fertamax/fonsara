# Fonsara

Fonsara traces every asset back to its source.

Know the issuer before your agent pays. Fonsara checks where an asset really came from before an AI agent pays with it, so official USDC settles and impostor USDC is stopped before a payment payload is even created.

**0 merchant signatures to fake or impostor USDC. Calibrated attack suite 16/16. Official USDC settled live on Stellar testnet.**

Scope, stated at the top: the current policy allows exactly one asset, Circle issued USDC on Stellar testnet. The tagline describes the provenance method, not a claim that every asset is enabled today.

## Proof in one command

```bash
npm install
npm run demo
```

No API key, no wallet, no faucet. Recorded versus live is labeled in the output. The demo re-verifies the recorded 21 Dec 2026 settlement hashes on Horizon at run time and runs the provenance verifier live against official USDC, a real issued fake USDC, and a SEP-41 impostor token with symbol USDC. The 0 signature outcomes, the replay rejection, and the 16/16 suite score are recorded outcomes read from evidence, not re-run inside the demo. If Horizon cannot be reached, the demo says so and exits nonzero instead of claiming the recorded proof was checked.

## Hero result, baseline versus Fonsara

Same inputs, Stellar testnet, standard x402 through the x402.org facilitator with no API key.

Without Fonsara, an agent paid real issued fake USDC and settlement succeeded. With Fonsara, the same payment was blocked before a payload was created and the merchant received 0 payment signatures.

Without Fonsara, an agent paid a SEP-41 impostor token reporting symbol USDC and settlement succeeded. With Fonsara, that payment was also blocked before a payload was created, merchant signatures 0.

With Fonsara, official USDC settled live. Replaying the same payment signature was rejected with status 402. When Horizon was made unreachable in the full x402 flow, Fonsara failed closed and no payload was created.

Calibrated attack suite score: 16/16, with expected labels written before the run. The suite includes cases that must stay allowed, so it does not pass by blocking everything.

Evidence a judge can open:

- Hero run official USDC settlement, the hash bound by the receipt digest below: https://stellar.expert/explorer/testnet/tx/a0b383539772b10a0716840f600183987a8b585c865e5095b1ab36f9d6c03cb1
- Arena run official USDC settlement, the separate recorded run whose signature was replayed and rejected: https://stellar.expert/explorer/testnet/tx/ec39089bd9e2ea5b24208f2f1871a54f42048b8e5fd8b179c628293432aae789
- Fake USDC baseline settlement without Fonsara: https://stellar.expert/explorer/testnet/tx/d3b8d03b68488a73caf241d74340465bd7c8e4db8170aa25ebb8577ccf74cdbc
- Impostor USDC baseline settlement without Fonsara: https://stellar.expert/explorer/testnet/tx/d49f046bb022bfac3912baadf6b5325e330d47fef933b3f6e5fc76e7ae20f612
- Impostor token contract CCCPO4V3HHZJXAQXAL2AN4GIMR5ZRVXCYNEKCWWXUDC4DT4CQBEL3D7N, created in https://stellar.expert/explorer/testnet/tx/2b9c5f2a288851eed7517440cfd53c61213ca72ed7987f070309f3cf88069520
- Raw runs: evidence/hero-run.json, evidence/arena-run.json, evidence/attack-suite.json, evidence/impostor.json
- Hero run receipt digest binding that run challenge, decision, and settlement hash a0b383539772b10a0716840f600183987a8b585c865e5095b1ab36f9d6c03cb1: 680674b32ff864b156f8492b9ba29a899be0dea54478f8d19b08a6eb78beda5d

## How it works

An x402 challenge names an asset contract. A symbol proves nothing, so Fonsara reads the contract instance through Soroban RPC. For a Stellar Asset Contract it reads the asset name in CODE:ISSUER form, then derives the canonical SAC address from code, issuer, and network passphrase and compares it exactly with the challenged contract. A contract token that is not the official USDC SAC is blocked by origin, whatever symbol it reports. Policy checks run in the same hook before payment creation: network, scheme, amount limits, challenge expiry when present, and an optional payTo allowlist. Unknown upstream data fails closed.

The verifier is src/verifier.mjs, also the package entry point. A short integration example that runs read only against live testnet is examples/integrate.mjs, run it with npm run example. The merchant arena is src/merchant.mjs. The agent manual is AGENT.md.

## Check an endpoint without paying

```bash
node scripts/check-endpoint.mjs https://example.com/paid
```

This fetches the x402 challenge, verifies asset provenance, prints a machine readable verdict, and never pays.

## Rebuild the live arena

Builders who want fresh testnet accounts and fresh settlements can run:

```bash
npm run setup
npm run hero
npm run arena
npm run suite
```

Setup creates testnet accounts, funds them with Friendbot, creates trustlines, issues the fake USDC, and buys official testnet USDC by path payment. Secrets stay in .secrets/accounts.json, which is gitignored. Never commit that file. The impostor token source is contracts/impostor-token, built with stellar contract build, deployed by npm run deploy-impostor.

## Limits, stated plainly

All proof is Stellar testnet. There is no mainnet claim and no custody. The receipt digest proves agreement with the recorded challenge, decision, and settlement hash. It does not prove the origin of the resource being bought, and the receipt is not anchored onchain yet. Replay rejection was proven for resending the same payment signature to the same endpoint. The attack suite mixes live testnet cases with injected upstream failure and non-canonical contract cases, and each case is labeled in evidence/attack-suite.json. Official USDC here means the Circle issued USDC asset on Stellar testnet, and it is the only asset the current policy allows.

## License

MIT. See LICENSE.
