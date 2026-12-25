export const ATTESTATION_DOMAIN_V2: string;
export const SCALE: bigint;
export const HEALTH_CAP_BPS: number;
export const GUARD_REASONS: Record<number, string>;
export const GUARD_ERRORS: Record<number, string>;
export const ZERO_HASH: Buffer;
export function guardReasonLabel(reasonCode: number): string;
export interface AttestationMessageV2Input {
  assetId: string;
  attestorPublicKey: Uint8Array;
  reservesScaled: bigint;
  navScaled: bigint;
  oracleScaled: bigint;
  issuedAt: bigint | number;
  expiresAt: bigint | number;
  sequence: bigint | number;
  attestorVersion: number;
  provenanceHash?: Uint8Array;
  credentialId?: Uint8Array;
  credentialVersion?: number;
  originId?: Uint8Array;
  originProofHash?: Uint8Array;
}
export function buildAttestationMessageV2(input: AttestationMessageV2Input): Buffer;
export interface GuardConfigInput {
  maxAgeSecs: number;
  maxDeviationBps: number;
  ltvBps: number;
  liquidationThresholdBps: number;
  closeFactorBps: number;
  liquidationBonusBps: number;
}
export function validateGuardConfig(input: GuardConfigInput): string[];
export interface PositionHealthInput {
  collateralBaseUnits: bigint;
  debtScaled: bigint;
  navScaled: bigint;
  oracleScaled: bigint;
  ltvBps?: number;
  liquidationThresholdBps?: number;
}
export interface PositionHealth {
  collateralValueScaled: bigint;
  maxDebtScaled: bigint;
  liquidationValueScaled: bigint;
  healthBps: number;
  liquidatable: boolean;
  valuationPriceScaled: bigint;
}
export function positionHealth(input: PositionHealthInput): PositionHealth;
export function oracleDeviationBps(navScaled: bigint, oracleScaled: bigint): number;
