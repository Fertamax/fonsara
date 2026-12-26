# Fonsara agent manual

Fonsara Attested Collateral Guard. Borrow only against fresh, proven
reserves.

Use this manual when an agent or integrator is about to open a new
borrow against a tokenized asset in a repo or lending protocol on
Stellar. Fonsara provides a collateral guard, an attestation refresh API,
agent payment checks, and a post quantum receipt. The agent buys a
fresh attestation refresh, the guard consumes exactly that
attestation to decide borrow,
and the ML-DSA PQ receipt digest binds payment, attestation, and
decision. Fake payment asset stops before signing at zero merchant
signatures. SLA breach refunds as a component and borrow is not
attempted.

## The one rule

Never trust a listing. A tokenized asset listed once is not proven
forever. Reserves move, NAV moves, credentials get revoked, origin
descriptors get deactivated. New borrows open only while every gate
passes at the moment of the borrow decision.

## The gates, same parameters on every surface

1. Payment asset provenance allowed before signing. Fake asset means
   zero merchant signatures, no attestation consumed, no borrow.
2. Attestation API delivered inside SLA, PQ receipt digest bound to
   payment, attestation, and decision. SLA breach means refund
   component and borrow not attempted.
3. Fresh signed reserve and NAV attestation, age at most 3600
   seconds, signature verified against a recognized attestor.
4. Reserve coverage, reserves cover supply times NAV.
5. Oracle deviation within 200 basis points against NAV.
6. Loan to value within the 50 percent cap.
7. Credential status active, not suspended, not revoked, not expired.
   Revoked is terminal for that credential id.
8. Cross chain origin provenance descriptor active and bound.

Any gate fails, is stale, is unreadable, or disagrees, and new
borrows stop fail closed with the reason named. Repay and add
collateral always stay open. Stopping new risk must not freeze users.
A valid renewal attestation opens the guard again.

## Never trust open by itself

Guard open is not a trust label. It means one decision, at one
moment, against one attestation, did not find a reason to stop.
Before borrowing, independently confirm the asset, the attestor,
the reserves, NAV, oracle price, credential, origin, amount, and
expiry against what the human intended. Recheck immediately before
signing. An attestation older than the decision it supports is
stale evidence, not permission.

The guard checks the signature, the math, and the clock. It cannot
prove reserves sit in a bank account. An attestor lying about
reserves, NAV, and oracle price together is not caught. In the
recorded testnet guard the oracle price is a value inside the
attestation signed by the attestor, not a read from an independent
oracle network.

## Prove it

```bash
npm test
npm run example
npm run verify-recorded
npm run test:guard
```

Guard contract on Stellar testnet:
CAWV7HPU4EBQ6Y3K7C5JFGZA2ZJKJSIJJ2HENWV74QS45SZ3SSHYONK7
Checks 16 of 16 plus terminal revocation 4 of 4, 25 recorded
hashes, ledgers 6436469 to 6436497. FTEST is a self issued test
asset, not a real world asset. The credential registry entry and
origin descriptor in the recorded run are self issued test entries,
not a compliance provider and not a bridge proof.
Agent payment recorded hashes: API purchase
fa6a1d39bfe70c7074a79dee1c4c1e89b0b7fe04d81cd9a878b86e97bb21690e,
payout 9f97ace8db536e3057a4840e45825b46aa5622fb97f92c8b28ea20afe286d015,
PQ receipt verify
3a8bc6ff1d14dc4c9024d1a9555fe43dafbcf1ddd2712a8524d247e8bd66e389,
SLA refund 3c084a3466446b8173d84a0df31261b8f453f80b0ce5fcfa8bec19362facec7e.
Combined digest anchored
ec572dc6cc1999e597d4bf749384702e696483b7e4b63dceb7c078df8ac444d4
ledger 6438548, verify true, tamper false. Anchor proves the digest
was recorded, not reserve truth, API quality, or paying customers.
The combined flow logic is local code with local tests.
Website clicks are a deterministic simulation labeled simulated,
recorded proof is labeled recorded, live panels read central
data when a backend serves the page and testnet providers or
stay UNKNOWN. The published website backend beta testnet data
plane is open same origin, health and readiness public, protected
endpoints behind API key hash auth. The beta reader key in README
is public read only, writer and admin keys are never public.


## Backend, bridge, authority, exit

Backend code in backend is central data for the loop, run locally
with npm run backend. It signs nothing, holds no private keys,
sends no transactions, rejects mainnet RPC, and purchase outcomes
are caller recorded. Public deployment is a beta testnet data
plane same origin with a self issued beta trust root and attestor,
persistent rate limit and metrics in the D1 store, and idempotency
keys on refresh, guard, loop, and bridge writes. Mainnet, custody,
production attestor, and real bridge settlement are not claimed.

Bridge checkout inside the website is a deterministic simulated
testnet adapter for rupiah and Solana and BNB Chain and Ethereum
routes into Stellar testnet USDC. It is not a real bridge.
Anchor partner, operator, live rate, KYC, finality, and
settlement are UNKNOWN, mock signer is not cryptographic, bridge
signatures stay 0, no secret is ever asked for.

Authority graph names mint, freeze, clawback, and upgrade from
explicit evidence as PRESENT, ABSENT_IN_EVIDENCE, or UNKNOWN.
UNKNOWN never becomes SAFE. A recorded testnet exit run seized
guard ledger units and ran redeem, freeze, unfreeze, and
clawback on a self issued test asset. That is not market
liquidation, redemption against real reserves, custody, or debt
transfer.

## Limits, plain

Testnet and local tests only, published 25 Dec 2026 night WIB.
Zero external customers,
zero external payers, zero external testers, zero external
integrators, zero revenue, no moat yet. Pilot price 499 dollars
per month per protocol or asset and 0.01 USDC per attestation refresh
are unvalidated hypotheses. Mainnet is a future matter and is not
claimed. No real world asset, real offchain reserves, production
attestor, independent oracle, real bridge, real credential provider,
market liquidation, redemption against real reserves, custody, or
debt asset transfer is claimed.
Zero knowledge proof is not claimed. The PQ receipt gives no privacy
and its signer was a staging account.

Legacy provenance code remains in the repo as recorded history and a
component of the payment gate. A standalone marketplace, refund, or
provenance claim is not the product. The product is the two type
loop above.
