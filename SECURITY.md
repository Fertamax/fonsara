# Security policy

Fonsara Attested Collateral Guard is a 0.x maturity, zero external
customer hackathon project as of 25 Dec 2026, maintained by one
person. There is no SLA, no support commitment, no operating entity,
and no insurance. Do not put mainnet funds behind this code on the
strength of testnet hashes. Mainnet is a future matter and is not
claimed.

## Reporting a vulnerability

Report through GitHub issues on the Fonsara repository. Do not
include secrets, private keys, or seed phrases in a report, ever.
A useful report names the exact input, the guard decision returned,
the decision expected, the attestation age, and the contract id.

Disclosure, honestly sized to one maintainer: acknowledgement
target is 7 days, not a guarantee. Fixes land in staging first,
then the changelog records what changed and which claims were
narrowed or dropped. There is no bug bounty and no payment promised.
If a report shows a borrow can open against a stale, tampered,
under reserved, deviating, suspended, revoked, or deactivated
proof, the claim that depends on it is withdrawn from README,
AGENT.md, and the website until the fix is proven.

## What is not a security guarantee

Cargo tests 18 of 18, npm tests, the guard v2 spike 16 of 16, and
terminal revocation 4 of 4 are cases we wrote ourselves. Passing
them is regression evidence, not proof of security and not an audit.

The guard checks signature, freshness within 3600 seconds, reserve
coverage, oracle deviation within 200 basis points, loan to value
within 50 percent, credential status, and origin descriptor status.
It cannot prove offchain reserves exist. An attestor lying about
reserves, NAV, and oracle price together is not caught. The recorded
oracle price sits inside the attestation, it is not an independent
oracle network read. The recorded credential registry and origin
descriptor are self issued test entries, not a compliance provider
and not a bridge proof.

Authority and exit evidence, testnet 25 Dec 2026,
evidence/exit-governance-run.json: mint, freeze, and clawback are
PRESENT for the self issued test asset and strict flags reject it,
upgrade is ABSENT_IN_EVIDENCE only within the complete source
function lists, and UNKNOWN is never SAFE. Liquidation, repay,
withdraw, redeem, freeze blocking exit, and clawback moved on
testnet as guard ledger and test asset actions. Known gaps not
claimed as solved: real custody and debt transfer, market
liquidation, authority of any real issuer beyond supplied evidence,
recognized production attestor and trust root, multisig and
timelock governance, signed registry.

## Registry and attestor governance

Attestor add, remove, and rotate, credential register, suspend,
reinstate, and terminal revoke, and origin descriptor register,
deactivate, and reactivate are guard ledger actions with version
and audit events in the testnet contract. Production governance,
who may attest, who reviews, how stale a registry may be before a
decision is dangerous, and second reviewer are not solved and not
claimed. One maintainer is the current trust root, stated plainly.

## Secrets

Testnet account secrets stay in a local git ignored file, never in
the repo, demo, form, or report. Secret pattern scans are pattern
scans, not an absolute guarantee.
