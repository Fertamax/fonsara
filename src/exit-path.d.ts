import type { PositionHealth } from "./guard-client.js";
export const EXIT_PATH_VERSION: string;
export interface LiquidationPlan {
  liquidatable: boolean;
  reason: string;
  health: PositionHealth;
  repaidScaled?: bigint;
  seizedBaseUnits?: bigint;
  debtAfterScaled?: bigint;
  collateralAfterBaseUnits?: bigint;
  uncoveredDebtAfterScaled?: bigint;
  fullySeized?: boolean;
}
export function planLiquidation(input: {
  collateralBaseUnits: bigint;
  debtScaled: bigint;
  navScaled: bigint;
  oracleScaled: bigint;
  repayAmountScaled: bigint;
  liquidationThresholdBps?: number;
  closeFactorBps?: number;
  liquidationBonusBps?: number;
}): LiquidationPlan;
export function planFullExit(input: {
  collateralBaseUnits: bigint;
  debtScaled: bigint;
}): {
  steps: { action: string; amountScaled?: bigint; amountBaseUnits?: bigint; guardMustBeOpen: boolean; note?: string }[];
  debtFreeAfter: boolean;
  collateralFreeAfter: boolean;
};
export function exitActionsForReason(reasonCode: number): {
  borrow: boolean;
  repay: boolean;
  addCollateral: boolean;
  withdrawWithNoDebt: boolean;
  withdrawWithDebt: boolean;
  liquidate: boolean;
};
