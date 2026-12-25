export const AUTHORITY_GRAPH_VERSION: string;
export const CAPABILITIES: readonly string[];
export type CapabilityStatus = "PRESENT" | "ABSENT_IN_EVIDENCE" | "UNKNOWN";
export interface CapabilityEntry {
  status: CapabilityStatus;
  holder: string | null;
  evidence: string;
}
export interface IssuerFlags {
  auth_required: boolean;
  auth_revocable: boolean;
  auth_immutable: boolean;
  auth_clawback_enabled: boolean;
}
export interface AuthorityGraphInput {
  asset?: {
    id?: string;
    kind?: "soroban" | "classic" | "unknown";
    admin?: string;
    functions?: string[];
    functionsComplete?: boolean;
    issuer?: string;
    issuerFlags?: IssuerFlags;
    issuerFlagsSource?: string;
  };
  guard?: {
    id?: string;
    admin?: string;
    functions?: string[];
    functionsComplete?: boolean;
  };
  recordedAt?: string | null;
}
export interface AuthorityGraph {
  product: string;
  version: string;
  recordedAt: string | null;
  asset: { id: string | null; kind: string; admin: string | null; issuer: string | null };
  guard: { id: string | null; admin: string | null };
  capabilities: Record<string, CapabilityEntry>;
  edges: { from: string; capability: string; to: string; evidence: string }[];
  unknownCapabilities: string[];
  presentCapabilities: string[];
  verdict: "UNKNOWN" | "AUTHORITY_PRESENT_NAMED" | "NO_AUTHORITY_IN_EVIDENCE";
  safeClaim: false;
  note: string;
  digest: string;
}
export function buildAuthorityGraph(input?: AuthorityGraphInput): AuthorityGraph;
export interface StrictAuthorityDecision {
  ok: boolean;
  mode: "strict";
  verdict: string;
  reasons: string[];
  actions: { borrow: boolean; repay: boolean; addCollateral: boolean };
}
export function evaluateStrictAuthority(
  graph: AuthorityGraph,
  strictFlags?: { reject?: string[]; requireKnown?: string[] },
): StrictAuthorityDecision;
export function issuerFlagsDrift(
  baseline: IssuerFlags | null,
  current: IssuerFlags | null,
): { drift: boolean; changed: string[]; verdict: string };
