# Fonsara

Built for Stellar Hacks: Full Orbit. Live demo: https://fonsara.pages.dev/#guided

Fonsara traces every asset back to its source.

Provenance inside the x402 challenge, before a payload exists. Not a paywall and not a symbol check. Whatever asset a standard x402 challenge names, Fonsara traces that contract to its issuer before signing. The registry covers Circle USDC and EURC and Paxos PYUSD, with Tether USDT0, MoneyGram MGUSD, Figure YLDS, Franklin Templeton BENJI, AllUnity EURAU, and Ondo USDY verified read only on mainnet. On Stellar testnet, fake and impostor USDC settled without the guard, stopped at 0 merchant signatures with it, and official USDC settled.

**0 merchant signatures to fake or impostor USDC. Calibrated attack suite 16/16. Official USDC settled live on Stellar testnet.**

Scope, stated at the top: The official registry holds Circle USDC and EURC plus Paxos PYUSD on Stellar testnet, and nine entries verified read only on mainnet: Circle USDC and EURC, Paxos PYUSD, Tether USDT0, MoneyGram MGUSD, Figure YLDS, Franklin Templeton BENJI, AllUnity EURAU, and Ondo USDY. Lookup can trace any contract address to its source. The x402 settlement proven with a hash is official USDC on testnet. Settlement for every other asset, and mainnet settlement, are not claimed.

Website: https://fonsara.pages.dev (backup: https://fertamax.github.io/fonsara/)

Guided demo, about 90 seconds, no install, wallet, or login: https://fonsara.pages.dev/#guided

Provenance lookup, live and read only: https://fonsara.pages.dev/#lookup

## Provenance lookup and the official registry

Lookup traces any Stellar testnet contract address back to its source, read only, with no wallet and no payment. Verdicts are official, foreign-sac, contract-token, native, and unknown. Unknown or unreadable origin fails closed.

```bash
npm run lookup
node scripts/lookup.mjs CCUUDM434BMZMYWYDITHFXHDMIVTGGD6T2I5UKNX5BSLXLW7HVR4MCGZ
```

With no address, the lookup command runs seven labeled examples live on testnet: official USDC, official EURC, official PYUSD, fake USDC, impostor SEP-41 token, native XLM, and an unknown contract.

Registry and settlement are separate claims, kept apart on purpose. Testnet registry: Circle USDC, Circle EURC, Paxos PYUSD. Mainnet registry, read only, nine entries: Circle USDC, Circle EURC, Paxos PYUSD, Tether USDT0 via LayerZero, MoneyGram MGUSD, Figure YLDS, Franklin Templeton BENJI, AllUnity EURAU, and Ondo USDY, verified live against issuer stellar.toml, Stellar developer docs for USDT0, and Horizon on 23 and 24 Dec 2026. Lookup can trace any contract address to its source. The x402 settlement proven with a hash is official USDC on testnet. The other eight are verified live in the registry, and their settlement is not claimed. XLM is recognized as native in lookup, not a payment hero asset. Registry membership alone never means an asset is allowed to settle a payment.

## Why this check is missing

598 different issuers use the code USDC on Stellar mainnet, counted live from Horizon on 24 Dec 2026, with 113 issuers using the code EURC, 124 using PYUSD, 10 using USDT0, 15 using USDE, 13 using MGUSD, 5 using YLDS, and 54 using USDY the same day. Every major asset code is copied. An earlier Horizon scan reported by StellarScan on 14 Dec 2026 found 582: https://stellarscan.org/guides/usdc-on-stellar

Same code is not the same asset, and no count means proven scams. A symbol cannot tell an agent which one the real issuer issued. Stellar's x402 seller and agent guide warns that discovery listings are untrusted seller data and tells agents to check price, network, and recipient: https://developers.stellar.org/docs/build/agentic-payments/x402/seller-and-agent-guide

Asset origin is not on that list. Fonsara fills that missing check before a payment payload is created.

## Defense in depth: spendControls plus provenance, tested together

Combined spike, 23 Dec 2026, selection and pre-payment hook only. The hook always aborted before payload creation, the dummy signer could not sign, and the merchant received 0 payment signatures in every case. No new signature, settlement, key, or capital.

- Default spendControls plus Fonsara, fake USDC: rejected by spendControls as a non-default asset before the Fonsara hook ran.
- Default spendControls plus Fonsara, impostor token: rejected the same way.
- Default spendControls plus Fonsara, official USDC: passed selection, Fonsara verdict ALLOWED, spike stopped before payload creation.
- Opt-in to any asset (`allowedAssets: true`) plus Fonsara, fake and impostor: passed spendControls, Fonsara verdict BLOCKED before a payload existed, merchant signatures 0.
- Opt-in to any asset plus Fonsara, official USDC: passed both layers, spike stopped before payload creation.
- Tight USD cap plus Fonsara, official USDC: rejected by spendControls before the hook ran.

So the honest claim is narrower. Default spendControls already bound non-default assets and amounts, and Fonsara does not claim that layer. When an agent opts into non-default assets, the case discovery creates, Fonsara names the source inside the challenge and blocks fake or impostor origin before signing. The recorded arena baseline relaxed `allowedAssets` so the guard was the only variable. Use both layers, and know which one stopped what.

## Proof in one command

```bash
npm install
npm run demo
```

No API key, no wallet, no faucet. An earlier public clone run on 22 Dec 2026 passed the demo in 2.680 seconds and the suite 16/16 from the then 27 public files. The published repo has 29 files including scripts/check-mpp.mjs. A fresh clone run from the published repo is still pending, so clone proof is not claimed for the current code yet. Recorded versus live is labeled in the output. The demo re-verifies the recorded 21 Dec 2026 settlement hashes on Horizon at run time and runs the provenance verifier live against official USDC, a real issued fake USDC, and a SEP-41 impostor token with symbol USDC. The 0 signature outcomes, the replay rejection, and the 16/16 suite score are recorded outcomes read from evidence, not re-run inside the demo. If Horizon cannot be reached, the demo says so and exits nonzero instead of claiming the recorded proof was checked.

## Hero result, baseline versus Fonsara

Same inputs, Stellar testnet, standard x402 through the x402.org facilitator with no API key.

Without Fonsara, an agent paid real issued fake USDC and settlement succeeded. With Fonsara, the same payment was blocked before a payload was created and the merchant received 0 payment signatures.

Without Fonsara, an agent paid a SEP-41 impostor token reporting symbol USDC and settlement succeeded. With Fonsara, that payment was also blocked before a payload was created, merchant signatures 0.

With Fonsara, official USDC settled live. Replaying the same payment signature was rejected with status 402. When Horizon was made unreachable in the full x402 flow, Fonsara failed closed and no payload was created.

Calibrated attack suite score: 16/16, with expected labels written before the run. The suite includes cases that must stay allowed, so it does not pass by blocking everything.

## What the evidence shows, and does not show

Shows: fake and impostor USDC settled without the guard on testnet; with Fonsara on the same inputs both blocked before a payload existed with 0 merchant signatures; official USDC settled through standard x402 on testnet; default spendControls already reject non-default assets, and after opt-in Fonsara blocked fake and impostor in the combined spike; lookup traces testnet contracts live across USDC, EURC, and PYUSD, batch lookup traces up to 10 pairs with an exportable receipt digest, the endpoint checker evaluates every x402 accepts entry, an MPP charge challenge checker runs the same verifier, CCTP preflight blocks a lookalike spender, and the website verifies nine mainnet registry entries read only; calibrated suite 16/16 including legitimate cases.

Does not show: mainnet settlement, custody, or an EURC, PYUSD, USDT0, or USDY settlement hash; a fresh settlement on every demo run; receipt anchoring onchain or bought-resource origin; replay to a different endpoint; clone proof for the current published code; users, or who pays. Those stay stated as limits or UNKNOWN.

Evidence a judge can open:

- Hero run official USDC settlement, the hash bound by the receipt digest below: https://stellar.expert/explorer/testnet/tx/a0b383539772b10a0716840f600183987a8b585c865e5095b1ab36f9d6c03cb1
- Arena run official USDC settlement, the separate recorded run whose signature was replayed and rejected: https://stellar.expert/explorer/testnet/tx/ec39089bd9e2ea5b24208f2f1871a54f42048b8e5fd8b179c628293432aae789
- Fake USDC baseline settlement without Fonsara: https://stellar.expert/explorer/testnet/tx/d3b8d03b68488a73caf241d74340465bd7c8e4db8170aa25ebb8577ccf74cdbc
- Impostor USDC baseline settlement without Fonsara: https://stellar.expert/explorer/testnet/tx/d49f046bb022bfac3912baadf6b5325e330d47fef933b3f6e5fc76e7ae20f612
- Impostor token contract CCCPO4V3HHZJXAQXAL2AN4GIMR5ZRVXCYNEKCWWXUDC4DT4CQBEL3D7N, created in https://stellar.expert/explorer/testnet/tx/2b9c5f2a288851eed7517440cfd53c61213ca72ed7987f070309f3cf88069520
- Raw runs: evidence/hero-run.json, evidence/arena-run.json, evidence/attack-suite.json, evidence/impostor.json
- Hero run receipt digest binding that run challenge, decision, and settlement hash a0b383539772b10a0716840f600183987a8b585c865e5095b1ab36f9d6c03cb1: 680674b32ff864b156f8492b9ba29a899be0dea54478f8d19b08a6eb78beda5d

## How it works

An x402 challenge names an asset contract. A symbol proves nothing. Official USDC must match the verified registry SAC exactly, with issuer flags read live on Horizon. For any other contract, Fonsara reads the contract instance through Soroban RPC. For a Stellar Asset Contract it reads the asset name in CODE:ISSUER form, then derives the canonical SAC address from code, issuer, and network passphrase and compares it exactly with the challenged contract. A contract token that is not the official USDC SAC is blocked by origin, whatever symbol it reports. The payment policy still allows only the settlement-proven asset, official USDC, while lookup and the registry also recognize EURC and PYUSD on testnet and USDY on mainnet without claiming their settlement. Policy checks run in the same hook before payment creation: network, scheme, amount limits, challenge expiry when present, and an optional payTo allowlist. Unknown upstream data fails closed.

The verifier is src/verifier.mjs, also the package entry point. A short integration example that runs read only against live testnet is examples/integrate.mjs, run it with npm run example. The merchant arena is src/merchant.mjs. The agent manual is AGENT.md.

## Check an endpoint without paying

```bash
node scripts/check-endpoint.mjs <paid-endpoint-url>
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

Settlement proof is Stellar testnet. The website mainnet panel is read-only registry and lookup only. No mainnet settlement, no custody, and no wallet is asked for. The receipt digest proves agreement with the recorded challenge, decision, and settlement hash. It does not prove the origin of the resource being bought, and the receipt is not anchored onchain yet. Replay rejection was proven for resending the same payment signature to the same endpoint. The attack suite mixes live testnet cases with injected upstream failure and non-canonical contract cases, and each case is labeled in evidence/attack-suite.json. The official registry holds Circle USDC and EURC plus Paxos PYUSD on Stellar testnet, and nine entries verified read only on mainnet. Lookup can trace any contract address to its source. The x402 settlement proven with a hash is official USDC on testnet. Settlement for the other eight registry assets is not claimed.

## License

MIT. See LICENSE.

## Seven new dollars, mapped honestly

The official mixtape list is USDC, EURC, PYUSD, USDT0, USDE, MGUSD, YLDS.
Fonsara does not treat them as equal. USDC, EURC, and PYUSD are registry
verified from primary issuer sources. USDT0 is registry verified read only
on mainnet from Stellar developer docs, bridged unified supply via
LayerZero, clawback enabled, mainnet only. MGUSD is permissioned and registry verified from the
mgusd.moneygram.com stellar.toml. YLDS is yield-bearing, permissioned,
and registry verified from the ylds.com stellar.toml. USDE is synthetic
and bridged and stays classified, not a registry entry. None is
authorized to pay. BENJI and EURAU join the mainnet registry as a fund
share and an official SEP-41 contract, labeled as what they are. USDY is a
separate RWA yield row. Same-code issuer counts move daily and are dated
wherever shown.

## More pairs, more surfaces, same gate

Batch lookup traces up to 10 unique contract addresses live and exports a
receipt JSON whose digest binds verdicts, network, source, and claim
boundary: `node scripts/lookup.mjs --receipt <addr> <addr>`. The endpoint
checker evaluates every x402 accepts entry and classes each ALLOWED,
REGISTRY_ONLY, or BLOCKED: `npm run check-endpoint -- <url>`. The MPP
charge checker parses the official draft challenge and runs the same
verifier before signing: `npm run check-mpp -- <url>`. CCTP preflight
blocks an approve to a lookalike spender before any allowance signature.
None of these pays, signs, bridges, or claims settlement beyond official
USDC on testnet.

## Stellar themes, claimed only where proven

Agent payments: x402 gate proven with a hash, MPP charge checker read
only, MPP settlement not claimed. Stablecoins: registry pairs above,
settlement only USDC testnet. Cross-chain: USDT0 LayerZero provenance and
CCTP preflight, no bridge transfer claimed. Post-quantum: ML-DSA contract
accounts are live on mainnet since Protocol 30 and the provenance verdict
does not depend on signer type, but Fonsara claims no post-quantum signer
or ML-DSA hash. ZK: BN254 and Poseidon host functions are live, official
private payments are still developer preview, Fonsara verdicts stay public
and auditable, no privacy or ZK proof is claimed.
