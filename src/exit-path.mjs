// Fonsara exit path planning, staging 25 Dec 2026.
//
// Liquidation and redemption exit math mirroring the Soroban guard,
// plus the action table for a closed guard. Stopping new risk must
// not freeze users: repay, adding collateral, withdrawing with no
// debt, and the liquidation guard stay open in states where borrow
// is closed. These are pure plans; the recorded testnet hashes in
// evidence are what prove the exit actually moves, and they prove a
// guard ledger exit plus test asset redemption, not custody, not a
// debt asset transfer, and not a market liquidation.
// Zero external payer, zero moat.

import { positionHealth, SCALE } from "./guard-client.mjs";

export const EXIT_PATH_VERSION = "2026-12-25.1";

// Mirror of contract liquidate(). Valuation at min(NAV, oracle).
// Repay is capped by the close factor, seized collateral carries the
// bonus and is capped by the position. Bad debt left after seizing
// everything is named, never hidden.
export function planLiquidation({
  collateralBaseUnits,
  debtScaled,
  navScaled,
  oracleScaled,
  repayAmountScaled,
  liquidationThresholdBps = 7_500,
  closeFactorBps = 5_000,
  liquidationBonusBps = 500,
}) {
  const health = positionHealth({
    collateralBaseUnits, debtScaled, navScaled, oracleScaled,
    liquidationThresholdBps,
  });
  if (!health.liquidatable) {
    return { liquidatable: false, reason: "NotLiquidatable", health };
  }
  if (!(repayAmountScaled > 0n)) {
    return { liquidatable: true, reason: "InvalidAmount", health };
  }
  const maxRepay = (debtScaled * BigInt(closeFactorBps)) / 10_000n;
  const repaid = [repayAmountScaled, maxRepay > 0n ? maxRepay : 1n, debtScaled]
    .reduce((a, b) => (a < b ? a : b));
  const seizeValue = (repaid * BigInt(10_000 + liquidationBonusBps)) / 10_000n;
  const seizedRaw = (seizeValue * SCALE) / health.valuationPriceScaled;
  const seized = seizedRaw < collateralBaseUnits ? seizedRaw : collateralBaseUnits;
  const debtAfter = debtScaled - repaid;
  const collateralAfter = collateralBaseUnits - seized;
  const collateralValueAfter = (collateralAfter * health.valuationPriceScaled) / SCALE;
  return {
    liquidatable: true,
    reason: "liquidation_guard_applies",
    health,
    repaidScaled: repaid,
    seizedBaseUnits: seized,
    debtAfterScaled: debtAfter,
    collateralAfterBaseUnits: collateralAfter,
    // Debt still uncovered by remaining collateral value after this
    // liquidation step. A positive number is bad debt exposure, not
    // a rounding detail.
    uncoveredDebtAfterScaled: debtAfter > collateralValueAfter
      ? debtAfter - collateralValueAfter
      : 0n,
    fullySeized: seized === collateralBaseUnits && debtAfter > 0n,
  };
}

// Full exit plan for a borrower: repay everything, then withdraw all
// collateral, then optionally redeem the asset itself. With debt the
// withdraw step needs a fresh attestation in the contract; with no
// debt it is always allowed. Redemption is an asset layer action and
// can be blocked by issuer freeze or clawback authority, which the
// authority graph names separately.
export function planFullExit({ collateralBaseUnits, debtScaled }) {
  const steps = [];
  if (debtScaled > 0n) {
    steps.push({ action: "repay", amountScaled: debtScaled, guardMustBeOpen: false });
  }
  if (collateralBaseUnits > 0n) {
    steps.push({
      action: "withdraw_collateral",
      amountBaseUnits: collateralBaseUnits,
      guardMustBeOpen: false,
      note: "allowed with no debt even when the guard is closed",
    });
  }
  steps.push({
    action: "redeem_asset",
    guardMustBeOpen: false,
    note: "asset layer; issuer freeze or clawback authority can block this step",
  });
  return { steps, debtFreeAfter: true, collateralFreeAfter: true };
}

// Which actions stay open per guard reason code. Borrow needs reason
// 0. Liquidation needs a fresh attestation for valuation, so stale
// (2) and unrecognized attestor (9) block it, while under-reserved
// (3) and oracle deviation (4) do not, because those are exactly
// when de-risking matters. This mirrors the contract.
export function exitActionsForReason(reasonCode) {
  const noAttestation = reasonCode === 1;
  const staleOrUnrecognized = reasonCode === 2 || reasonCode === 9;
  return {
    borrow: reasonCode === 0,
    repay: true,
    addCollateral: true,
    withdrawWithNoDebt: true,
    withdrawWithDebt: !noAttestation && !staleOrUnrecognized,
    liquidate: !noAttestation && !staleOrUnrecognized,
  };
}
