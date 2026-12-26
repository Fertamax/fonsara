# Fonsara

Borrow only against fresh, proven reserves.

Fonsara checks fresh reserve proof before a tokenized asset can be
used as collateral. A lending agent buys a signed reserve and NAV
attestation refresh, a fake payment asset stops before signing at
zero merchant signatures, and the guard answers borrow open or
borrow stopped with the reason named. A post quantum receipt binds
the payment hash, attestation hash, and guard decision together.
Stale attestation or late delivery keeps new borrowing closed.
Repay and add collateral stay open.

## What Fonsara provides

- Collateral guard for repo, lending, and vault positions. New
  borrowing opens only while a fresh signed attestation covers the
  asset supply and the oracle price stays close to attested NAV.
- Attestation refresh API, bought per use by the agent that
  consumes it, timed against an SLA, refunded when late.
- Agent payment checks that block a lookalike payment asset before
  signing.
- ML-DSA post quantum receipt binding payment, attestation, and
  decision into one auditable record.
- Backend with central data, registry, guard decisions, metrics,
  and a hash chained indexer where failures are kept. Auth, rate
  limit, and idempotency are on.
- Bridge checkout for rupiah, Solana, BNB Chain, and Ethereum
  routes into Stellar testnet USDC. Simulated in this beta.
  Partner, live rate, KYC, finality, and settlement are UNKNOWN,
  and it moves no real funds.

## How to use it

Open https://fonsara.pages.dev, try the borrow check in the
console, break it on purpose with a stale or tampered attestation,
fund the refresh in bridge checkout, then check the record and
verify the recorded hashes on the proof page. Nothing on the site
asks for a secret, seed, or private key, and the console signs and
pays nothing. For integration, the API contract is at
https://fonsara.pages.dev/openapi.json. Clone this repo, run the
tests, and run the demo before trusting any claim here.

## What is inside

The guard contract, attestation refresh API, agent payment
checks, post quantum receipt verifier, backend with central data
and indexer, bridge checkout, and the web console. Recorded
testnet evidence is below.

Status, stated plainly: testnet beta at
https://fonsara.pages.dev. No paying customers, external testers,
integrators, or revenue yet. The pilot price hypothesis is 499
dollars per month per protocol or asset, and 0.01 USDC per
attestation refresh. Neither is validated by a paying customer.
Mainnet is a future matter and is not claimed. No real world
asset, real offchain reserves, production attestor, independent
oracle feed, real bridge, real credential provider, market
liquidation, redemption against real reserves, custody, or debt
asset transfer is claimed. A guard ledger liquidation and test
asset redeem, freeze, and clawback exit run is recorded below,
bounded as testnet evidence. Zero knowledge proof is not claimed.
The post quantum receipt gives no privacy: payer, payee, asset,
and amount stay public, Stellar transaction signatures remain
Ed25519, and the PQ signer was a test account.

## Parameters, same on every surface

- Attestation freshness limit: 3600 seconds.
- Oracle deviation limit: 200 basis points against NAV.
- Loan to value cap: 50 percent.
- Reserve coverage: reserves must cover supply times NAV.
- Example recorded position: supply 100 FTEST, NAV 1 dollar, required
  reserves 100 dollars, fresh attestation reserves 105 dollars.

## What is proven with testnet hashes

Guard contract on Stellar testnet, checks 16 of 16, plus terminal revocation 4 of 4.
FTEST is a self issued test asset, not a real world asset, backed by
nothing. Positions are a guard ledger.

- Test asset FTEST: CALVDZGVU2MCZC7Q433UESFSPLSEIX4RSM53GWW5UY7ZJQUEFE36SAU3
- Guard v2: CAWV7HPU4EBQ6Y3K7C5JFGZA2ZJKJSIJJ2HENWV74QS45SZ3SSHYONK7
- Fresh attestation, reserves 105 dollars, oracle 1.01 dollars:
  830c3f81117b19fc64a8771b0f099b42395df286232cc0502525784bc0252482
- Borrow 4 dollars while fresh:
  a8a0e45d1625e62f6ada5bfd6c04f9dd9131bfbc3b0a2f29f171a8ac4522ac47
- Stale attestation stored, borrow refused with Contract error 2.
  Repay while stale:
  e26afa7cd7ddef7160605b472f39216549dfc71b3d1287151a1b50d882ce4141
  Add collateral while stale:
  27a1e4d540e02868c8b02d5f30a5c822eb7dbe896ccce09e85c35222ce9b19a0
- Under reserved and oracle deviation attestations each refused borrow
  with Contract errors 3 and 4. Tampered values and a wrong attestor
  were refused by signature verification. Refusals were proven by RPC
  simulation returning the exact contract error, so they have no
  transaction hash and none is invented for them.
- Renewal attestation:
  232300aba80422aab078270ad599e12890939dae780f00e91d1cfcdf13cbc662
- Borrow again after renewal:
  4d5c6a277ff95748bda180b480f385ebc9318e65ddf7993408de3b6259b7f7e1
- Final recorded position: collateral 15 units, debt 4 dollars.
- Credential registry entry registered e487c39d40f80b907af8e20f6f919cb9ff025f3efc710a39a48cb06de763b14e, suspended 7d8c05922c25dc956a599a96498c91717ccba0bcb1e0c0720ceefaf1c5fb50f2 with borrow refused Contract error 27, reinstated a2af12ac1d8b6f89f03a82933339eda61778db58dd97ae4cd56a9e205dc14537. It is a self issued test registry entry, not a compliance provider check.
- Origin descriptor registered 8a6df2dc3fdeb6d138466b9d8d4d9e060dcda5bbb3316358a1b712dbb7117cf3, deactivated 081b3fab9376863b61d022f06a0fd68f51f112cf26fffb699efcafb73582ded7 with borrow refused Contract error 31, reactivated b1aa28a10dcd3fa571c05458fb33a2af855d559345b32b9993720d0815a92786. It binds descriptor hashes. It is not a bridge proof and verifies nothing on another chain.
- Terminal revocation: revoke credential 1046810e5926be25e7650ab6762a3b889bbea143556ab13050cd81193ff5c9e0, borrow and reinstate each refused Contract error 27, repay after revoke 100b8b901a41587cecb57c9e0ef1f9a9335372ed15d98d316a611637d4c76449. Revoked is terminal for that credential id and the guard ends closed by design. Checks 4 of 4. Evidence in evidence/attested-collateral-revocation-v2.json.
- Recorded hashes: 23 transactions in the main run plus 2 revocation transactions, 25 total, ledgers 6436469 to 6436497. The demo command re verifies the 23 main guard hashes.
  Read only verification against Horizon testnet, fail closed:

```bash
npm run verify-recorded
```

A hash counts as verified only when Horizon returns the same hash,
successful true, and the recorded ledger. Any timeout or network
failure stays UNKNOWN and the command exits nonzero. UNKNOWN is never
upgraded to verified.

In the recorded guard the oracle price is a value inside the attestation signed by
the attestor, compared against NAV. It is not a read from an
independent oracle network. An attestor lying about reserves, NAV,
and oracle price together is not caught by this check. An attestation
is only as good as its signer. The guard checks the signature, the
math, and the clock. It cannot prove reserves sit in a bank account.

## What is local only

The combined flow logic is local code with local tests
only. It is not deployed as one contract and has no single contract
id. The guard above is the deployed testnet contract, the payment
and PQ hashes below are recorded testnet runs, and the anchored
combined digest binds them. Do not claim the local logic as onchain
proof beyond those hashes.

- Guard v2 Soroban code, deployed on testnet as above: attestation v2 binding reserves, NAV, oracle,
  provenance, credential, and origin, credential registry with active,
  suspended, revoked, expiry, and version, origin registry, attestor
  add, remove, and rotate with expiry, version, and audit events,
  config validation, pause borrow, two step admin, anti replay
  sequence, thin health and liquidation guard ledger, errors 1 to 36.
  Cargo tests 18 of 18 at build time. Deployed wasm sha256
  7a3960f51622b4912e725273951f28ec19eac91bab76f66a5d278a2901da8db1,
  matching the local build file hash.
- Combination loop in src/combination-loop.mjs and two type loop in
  src/two-type-loop.mjs: one borrow decision with separate attestor
  and oracle signer, credential and revocation, cross chain
  provenance binding, attestation purchase, SLA and refund component,
  PQ receipt digest binding, hash chained record including failures.
  Local tests, agent payment inside the loop as the attestation
  purchase, never as a standalone marketplace claim.
- Website site/index.html: page to page product application,
  Home, Console, Bridge checkout, Record, Recorded proof, Limits.
  Console runs the borrow check with eight gates and one verdict.
  Clicks are a deterministic simulation labeled simulated. Live panels
  read central data when a backend serves the page and testnet
  providers now or stay UNKNOWN
  fail closed. Recorded proof is labeled recorded, 31 main loop hashes plus
  30 exit transaction contents verified separately in evidence, and
  verifies by Horizon plus two RPC provider quorum. Website clicks
  stay simulated.

Authority graph and exit, recorded testnet 25 Dec 2026: a fresh guard
CBKXM5PCMDCOD5NJC7B5JFJK3RFB7QYBBU54MZU7JQ6REZ5EQG3JKZU2 and test asset
CCFEGQSXKMBBIGQNJQ3ALW5YJ3WQKPUPLE2D6P3MEXKFQCY555UJDKVW ran the exit
end to end, evidence/exit-governance-run.json, 19 of 19 checks, 30 of
30 transaction contents verified by decoded envelope, not by success
flag alone. NAV halved, liquidation guard seized 4.2 ledger units to
the liquidator, hash
a57222f901a575f7bfdd2491b7ddb2b10d41f2dc4c2c31e8be3a06260a1b89ad
ledger 6438664, borrower repaid and withdrew, attestor rotated and
the old key was rejected, a short lived credential expired and closed
borrow while repay and withdraw stayed open, credential revoke stayed
terminal, and the asset layer ran redeem, freeze blocking redeem and
transfer, unfreeze, redeem, and admin clawback. The authority graph
names mint, freeze, and clawback PRESENT for this test asset, upgrade
ABSENT_IN_EVIDENCE within the complete source function lists, verdict
AUTHORITY_PRESENT_NAMED, never SAFE. Strict flags rejecting mint,
freeze, or clawback reject this asset. That is the honest result.

Known gaps, not claimed as solved: NAV deviation against issued
value, authority of any real issuer beyond the evidence supplied to
the graph, real custody and debt transfer, market liquidation or
auction, and a recognized production trust root. UNKNOWN must never
become SAFE. Admin is trusted, with no multisig and no timelock. No
audit is claimed.

## Agent payment and PQ receipt, recorded

Recorded on Stellar testnet, agent, merchant, seller, and PQ signer
all test accounts, zero external sellers or paying customers. API purchase
in official USDC
fa6a1d39bfe70c7074a79dee1c4c1e89b0b7fe04d81cd9a878b86e97bb21690e
ledger 6422550, seller payout split
9f97ace8db536e3057a4840e45825b46aa5622fb97f92c8b28ea20afe286d015
ledger 6422551, ML-DSA PQ receipt verify onchain
3a8bc6ff1d14dc4c9024d1a9555fe43dafbcf1ddd2712a8524d247e8bd66e389
ledger 6422552, slow purchase
8688c55330b9fa6070deaee8afd1818224f9343958f09c1586638467a0112f1b
ledger 6422554, SLA breach refund
3c084a3466446b8173d84a0df31261b8f453f80b0ce5fcfa8bec19362facec7e
ledger 6422555. Fake asset purchase blocked before signing at zero
merchant signatures, no transaction hash invented for it. PQ contract
CCTRTIWHTFQC2LH7DXKM4RTBP76RDMCLKKTGNIS3SPMF3SGDOIBT4AGS. The receipt
proves the registered ML-DSA signer signed the payment binding and
Soroban verified it. It does not prove API delivery quality or signer
recognition. Zero knowledge proof is not claimed.

Combined digest
0ace2f3ecfde89426289ed2d19fef75697a07dfd28398a3d977ed95b949d665f
anchored on testnet
ec572dc6cc1999e597d4bf749384702e696483b7e4b63dceb7c078df8ac444d4
ledger 6438548, verify true, tamper false. Anchor proves digest and
payment hash recorded together, not reserve truth, API quality,
paying customers. Attestation refresh price 0.01 USDC
testnet is an unvalidated hypothesis, same as the pilot price.

## Run it from a clean copy

Node 20 or newer. No wallet, no login, no secret for these commands.

```bash
npm ci --ignore-scripts
npm test
npm run demo
npm run example
```

npm run demo re verifies the 23 main guard hashes read only
against Horizon testnet and fails closed as UNKNOWN when Horizon
cannot be reached. The website proof page verifies all 31 recorded
hashes by Horizon plus two RPC provider quorum. npm run example runs
the local combination loop example offline with simulated parties and
four chained decisions. Open site/index.html as a local file to click
the simulated borrow check. Nothing on that page signs, pays,
borrows, or touches a wallet. Central data is read from the same origin at /healthz when a
backend serves the page,
schema validated, UNKNOWN fail closed when absent or disagreeing.

Guard contract tests, local only:

```bash
npm run test:guard
```

## Backend central data and bridge checkout, simulated where stated

Backend code is in backend, 11 modules, no new dependency, run
locally with npm run backend on 127.0.0.1:8787. It serves the
attestation refresh API, guard decision service, combined borrow flow
records, governance registry with rotate, revoke, expiry, and
audit, an indexer hash chain that keeps failures, testnet RPC
quorum with timeout fail closed, API key hash auth with roles and
rate limit, health, readiness, metrics, structured logs, SQLite
persistence through node:sqlite when available with atomic file
fallback, and OpenAPI 3.1 in backend/openapi.json. The backend
signs nothing, holds no private keys, sends no transactions, and
rejects mainnet RPC URLs. Purchase outcomes on the loop endpoint
are caller recorded, not settlement verified by the backend. The
backend beta testnet data plane is open same origin at
https://fonsara.pages.dev with a D1 store: GET /healthz and
GET /readyz answer 200, catalog, metrics, attestation refresh,
guard decisions, loop records, registry, bridge records, and the
indexer hash chain run behind API key hash auth with reader,
writer, and admin roles, persistent rate limit, and idempotency
keys. The guard trust root and attestor are self issued beta
parties for a separate backend beta FTEST test asset, contract CBSYOQZR3KDRN22OXT2KBNMY3IV4UCQTALEXFUYX2V4M7VWUZNNIWODO, which is not the guard v2 recorded FTEST CALVDZGVU2MCZC7Q433UESFSPLSEIX4RSM53GWW5UY7ZJQUEFE36SAU3 above. It is not a production attestor,
oracle, or RWA. Writer and admin keys are not public. A public
beta reader key, read only and rate limited, is
fonsara-beta-reader-KPxqiWbBn3VGvAJc470WV1c0, use it as a Bearer
token for GET /v1/catalog, GET /metrics, and
GET /v1/indexer/verify. Deployment source is in backend/deploy.
Details in backend/README.md.

Bridge checkout lives inside the website, Bridge checkout page,
four routes into Stellar testnet USDC: rupiah anchor onramp, and
Solana, BNB Chain, and Ethereum USDC with cross chain provenance
descriptors. It is a deterministic simulated testnet adapter, not
a real bridge. Quote shows fee, slippage, minimum received, and
120 second expiry, wallet connection is non custody, real wallet
detection per route with WALLET_NOT_FOUND stated plainly, plus a
separate deterministic mock signer labeled not cryptographic, no secret is
ever asked for, bridge signatures stay 0, and a completed
simulated checkout can pay the attestation refresh price as a
simulated record. Anchor partner, bridge operator, live rate, KYC,
source chain finality, and settlement are UNKNOWN. Mainnet is a
future matter and is not claimed.

## Market and maturity, without decoration

Who pays is UNKNOWN. The hypothesis, untested, is a lending, repo, or
vault protocol accepting tokenized collateral, a borrower agent
paying 0.01 USDC per attestation refresh, then a small RWA issuer
that wants its asset accepted. Pilot price hypothesis is 499 dollars
per month, not validated, and neither is the per refresh price. Beta comes before market claims. If beta produces no
external paying customer or integrator, the market claim is dropped, not
polished. Proof of reserves and oracle guards are known market
patterns. The candidate value here is the composition and the
fail closed asymmetric stop on Stellar, not the invention of
attestation, and composition alone is not a moat.

There is no SLA, no support commitment, no operating entity, and no
insurance. One maintainer, bus factor one, 0.x maturity. MIT license,
no warranty. Do not put mainnet funds behind this code on the strength
of testnet hashes. Mainnet is future work and is not claimed here.

## License

MIT. See LICENSE.
