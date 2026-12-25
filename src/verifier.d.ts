// Type definitions for the Fonsara verifier API (src/verifier.mjs).
// Fonsara is a pre-signature provenance and policy check for Stellar
// x402 payment requirements. Payment authorization is testnet only,
// for registry assets with proven settlement (official USDC and EURC).

export interface Reason {
  code: string;
  message: string;
}

export declare const REASON_CODES: Readonly<Record<string, string>>;
export declare function reason(code: string, message: string): Reason;
export declare function normalizeReason(
  value: string | Partial<Reason>,
  fallbackCode?: string,
): Reason;
export declare function formatReasons(reasons: Array<string | Reason>): string;
export declare class FonsaraError extends Error {
  code: string;
  details?: unknown;
  constructor(code: string, message: string, details?: unknown);
}

export declare function decodeStrKey(
  value: unknown,
): { version: number; key: Uint8Array } | null;
export declare function isValidAccountAddress(value: unknown): boolean;
export declare function isValidContractAddress(value: unknown): boolean;
export declare function canonicalJson(value: unknown): string;

export declare const DEFAULT_TIMEOUT_MS: number;
export declare const DEFAULT_RPC_URLS: Record<string, string[]>;
export declare const DEFAULT_HORIZON_URLS: Record<string, string[]>;
export declare const NETWORK_PASSPHRASES: Record<string, string>;
export declare function fetchWithTimeout(
  url: string,
  options?: RequestInit,
  timeoutMs?: number,
  fetchImpl?: typeof fetch,
): Promise<Response>;

export interface IssuerFlags {
  auth_required: boolean;
  auth_revocable: boolean;
  auth_immutable: boolean;
  auth_clawback_enabled: boolean;
  freeze_capable?: boolean;
}

export interface RegistryAsset {
  network: string;
  assetCode: string;
  issuer: string | null;
  issuerName?: string;
  assetContract: string;
  decimals: number;
  homeDomain?: string | null;
  expectedIssuerFlags?: IssuerFlags;
  settlementProven: boolean;
  paymentAllowed: boolean;
  assetClass: string;
  riskClass: string;
  riskLabel: string;
  officialContract?: boolean;
  oftContract?: string;
  source?: string;
}

export declare const REGISTRY_VERSION: string;
export declare const REGISTRY_VERIFIED_AT: string;
export declare const REGISTRY_REVIEW_BY: string;
export declare const REGISTRY_EXPIRES_AT: string;
export declare const REGISTRY_REVIEW_CADENCE_DAYS: number;
export declare const REGISTRY_GOVERNANCE: Readonly<{
  signed: boolean;
  reviewCadenceDays: number;
  reviewBy: string;
  expiresAt: string;
  reviewProcess: readonly string[];
  changePolicy: string;
}>;
export declare const REGISTRY_CHANGELOG: ReadonlyArray<Readonly<{
  version: string;
  date: string;
  changes: readonly string[];
}>>;
export declare const OFFICIAL_TESTNET_USDC: RegistryAsset;
export declare const OFFICIAL_TESTNET_ASSETS: readonly RegistryAsset[];
export declare const OFFICIAL_MAINNET_ASSETS: readonly RegistryAsset[];
export declare const ALL_REGISTRY_ASSETS: readonly RegistryAsset[];
export declare const NATIVE_XLM_SAC: string;
export declare const NATIVE_XLM_MAINNET_SAC: string;
export declare function findRegistryAsset(
  assetContract: string,
  network?: string,
): RegistryAsset | null;
export declare function registryStatus(now?: Date | number | string): {
  version: string;
  verifiedAt: string;
  reviewBy: string;
  expiresAt: string;
  expired: boolean;
  msRemaining: number;
};
export declare function validateRegistry(): Reason[];
export declare function registryDigest(): string;
export declare function registryInfo(now?: Date | number | string): {
  version: string;
  verifiedAt: string;
  reviewBy: string;
  expiresAt: string;
  expired: boolean;
  digest: string;
  signed: boolean;
  note: string;
};

export interface ExpectedContext {
  network?: string;
  scheme?: string;
  asset?: string;
  amount?: string | bigint | number;
  payTo?: string;
  endpoint?: string;
  resource?: string | object;
  expiresAt?: string;
  nonce?: string;
}

export interface Policy {
  perTxLimit: bigint;
  dailyLimit: bigint;
  spentToday: bigint;
  requireProviderQuorum: boolean;
  requireNonce: boolean;
  strictChallenge: boolean;
  requireRecipientTrustline: boolean;
  rejectClawback: boolean;
  rejectFreeze: boolean;
  allowedPayTo: string | null;
  allowedEndpoints: string[] | null;
  expectedContext: ExpectedContext | null;
  verdictTtlMs: number;
}

export type PolicyInput = Partial<{
  perTxLimit: bigint | string | number;
  dailyLimit: bigint | string | number;
  spentToday: bigint | string | number;
  requireProviderQuorum: boolean;
  requireNonce: boolean;
  strictChallenge: boolean;
  requireRecipientTrustline: boolean;
  rejectClawback: boolean;
  rejectFreeze: boolean;
  allowedPayTo: string | null;
  allowedEndpoints: string[] | null;
  expectedContext: ExpectedContext | null;
  verdictTtlMs: number;
}>;

export declare const DEFAULT_PER_TX_LIMIT_BASE_UNITS: bigint;
export declare const DEFAULT_DAILY_LIMIT_BASE_UNITS: bigint;
export declare const DEFAULT_VERDICT_TTL_MS: number;
export declare const MAX_VERDICT_TTL_MS: number;
export declare const DEFAULT_REPLAY_TTL_MS: number;
export declare const DEFAULT_POLICY: Readonly<Policy>;
export declare function validatePolicy(input?: PolicyInput): {
  ok: boolean;
  policy: Readonly<Policy> | null;
  reasons: Reason[];
};
export declare function parseStrictAmount(value: unknown): bigint | null;
export declare function parseDecimalToBaseUnits(
  value: string,
  decimals: number,
): bigint | null;
export declare function normalizeResource(value: unknown): string | object | null;
export declare function normalizeEndpoint(value: unknown): string | null;
export declare function challengeExpiry(req: object): {
  expiresAt: string | null;
  expiryMs: number | null;
  expiryWindowSeconds?: number | null;
  raw: unknown;
};

export interface PaymentContext {
  network: string | null;
  scheme: string | null;
  asset: string | null;
  amount: string | null;
  payTo: string | null;
  endpoint: string | null;
  resource: string | object | null;
  expiresAt: string | null;
  expiryWindowSeconds: number | null;
  nonce: string | null;
  digest: string;
}
export declare function paymentContext(
  req: object,
  options?: { endpoint?: string; resource?: string | object },
): PaymentContext;
export declare function contextMismatchReasons(
  context: PaymentContext,
  policy: Policy,
): Reason[];

export interface ReplayGuard {
  check(context: PaymentContext, now?: number): Reason | null;
  record(context: PaymentContext, now?: number): void;
  readonly size: number;
}
export declare function createReplayGuard(options?: { ttlMs?: number }): ReplayGuard;

export interface DailyLimitGuard {
  readonly dailyLimit: bigint;
  readonly spentToday: bigint;
  readonly remainingToday: bigint;
  check(amount: bigint): Reason | null;
  record(amount: bigint): bigint;
}
export declare function createDailyLimitGuard(options?: {
  dailyLimit?: bigint | string | number;
  spentToday?: bigint | string | number;
  now?: () => number;
}): DailyLimitGuard;
export declare const createSpendGuard: typeof createDailyLimitGuard;

export interface ProviderStatus {
  kind?: string;
  queried?: number;
  answering?: number;
  agreement?: boolean;
  quorumMet: boolean;
  degraded?: boolean;
  disagreement?: boolean;
  providers?: object[];
}

export interface SacOrigin {
  isSac: boolean | null;
  invalid?: boolean;
  isNative?: boolean;
  notFound?: boolean;
  code: string | null;
  issuer: string | null;
  symbol?: string | null;
  decimals?: number | null;
  derivedSac?: string;
  derivedMatches?: boolean | null;
  providerStatus?: ProviderStatus;
}
export declare function parseSacOriginEntry(
  plain: object,
  contractId: string,
  options: { sdk: object; networkPassphrase?: string },
): SacOrigin;
export declare function identifySacOrigin(
  contractId: string,
  options: {
    sdk: object;
    network?: string;
    rpcUrls?: string[];
    rpcUrl?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    networkPassphrase?: string;
  },
): Promise<SacOrigin>;
export declare function normalizeIssuerFlags(raw: object): IssuerFlags;
export declare function fetchIssuerAccount(
  issuer: string,
  options?: {
    sdk?: object;
    network?: string;
    horizonUrls?: string[];
    rpcUrls?: string[];
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  },
): Promise<object>;
export declare function issuerMismatchReasons(
  registryEntry: RegistryAsset,
  issuerAccount: object,
): Reason[];
export declare function fetchRecipientTrustline(
  payTo: string,
  registryEntry: RegistryAsset,
  amount?: bigint | null,
  options?: {
    network?: string;
    horizonUrls?: string[];
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  },
): Promise<{
  ok: boolean;
  payTo: string;
  assetCode: string;
  issuer: string | null;
  trustline: object | null;
  reasons: Reason[];
}>;

export interface PaymentRequirement {
  network: string;
  scheme?: string;
  asset: string;
  amount: string;
  payTo?: string;
  expiresAt?: string;
  validBefore?: string | number;
  maxTimeoutSeconds?: number;
  issuedAt?: string;
  nonce?: string;
  resource?: string | object;
  endpoint?: string;
  decimals?: number;
  extra?: { decimals?: number; nonce?: string; expiresAt?: string };
  id?: string;
}

export interface VerifyOptions {
  identifyOrigin?: (contractId: string) => Promise<SacOrigin>;
  sdk?: object;
  policy?: PolicyInput;
  strictChallenge?: boolean;
  endpoint?: string;
  resource?: string | object;
  replayGuard?: ReplayGuard;
  spendGuard?: DailyLimitGuard;
  horizonUrls?: string[];
  rpcUrls?: string[];
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  now?: Date | number | string;
}

export interface Verdict {
  verdict: "ALLOWED" | "BLOCKED";
  reasons: Reason[];
  evidence: Record<string, any>;
  checkedAt: string;
  verdictExpiresAt: string;
  recheckedAt?: string;
  previousVerdictExpiresAt?: string | null;
}

export declare function verifyPaymentRequirement(
  req: PaymentRequirement,
  options?: VerifyOptions,
): Promise<Verdict>;
export declare function assertVerdictFresh(
  decision: Verdict,
  req: PaymentRequirement,
  options?: { endpoint?: string; resource?: string | object; now?: Date | number | string },
): { ok: boolean; reasons: Reason[] };
export declare function recheckBeforeSign(
  decision: Verdict,
  req: PaymentRequirement,
  options?: VerifyOptions,
): Promise<Verdict>;
export declare function verifyMppChallenge(
  challenge: object | null,
  options?: VerifyOptions,
): Promise<Verdict>;

export declare const RECEIPT_PROOF_STATUS: Readonly<{
  signed: boolean;
  anchoredOnchain: boolean;
  label: string;
}>;
export declare function makeReceipt(input: {
  challenge: object;
  decision: Verdict;
  settlementHash?: string | null;
}): object;

export declare const MAX_LOOKUP_BATCH: number;
export declare const DEFAULT_LOOKUP_CONCURRENCY: number;
export interface LookupOptions {
  identifyOrigin?: (contractId: string) => Promise<SacOrigin>;
  sdk?: object;
  network?: string;
  registry?: RegistryAsset[];
  requireLive?: boolean;
  checkIssuer?: boolean;
  horizonUrls?: string[];
  rpcUrls?: string[];
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  now?: Date | number | string;
  concurrency?: number;
}
export declare function lookupProvenance(
  assetContract: string,
  options?: LookupOptions,
): Promise<Record<string, any>>;
export declare function lookupBatch(
  assetContracts: string[],
  options?: LookupOptions,
): Promise<Record<string, any>>;
export declare function makeLookupReceipt(batch: object): object;
export declare function verifyLookupReceipt(receipt: object): boolean;
export declare function classifyAccepts(
  accepts: object | object[],
  classifyOne: (req: object, index: number) => Promise<Verdict>,
  options?: { endpoint?: string },
): Promise<Record<string, any>>;

export declare const CCTP_STELLAR: Record<string, {
  domain: number;
  tokenMessengerMinter: string;
  messageTransmitter: string;
  cctpForwarder: string;
  usdcSac: string;
}>;
export declare function cctpPreflight(input: {
  network: string;
  spender: string;
  burnToken: string;
  destinationDomain: number;
  amount: string | bigint;
  decimals?: number;
}): { verdict: string; reasons: Reason[]; [key: string]: any };
export declare function parseMppChallenge(headerValue: string): object | null;

export declare function verifySettlementEvidence(input: {
  hash: string;
  expected?: {
    assetContract?: string;
    amount?: string | bigint;
    payTo?: string;
    payer?: string;
  };
  network?: string;
  sdk: object;
  horizonUrls?: string[];
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<Record<string, any>>;
