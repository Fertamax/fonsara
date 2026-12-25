export const REGISTRY_GOVERNANCE_VERSION: string;
export interface AttestorRecord {
  key: string; active: boolean; version: number;
  addedAt: number; updatedAt: number; expiresAt: number;
}
export interface CredentialRecord {
  id: string; subject: string; issuerHash: string; scopeHash: string;
  status: number; version: number; issuedAt: number; expiresAt: number; updatedAt: number;
}
export interface OriginRecord {
  id: string; chainId: number; bridgeHash: string; originAssetHash: string;
  active: boolean; version: number; expiresAt: number; updatedAt: number;
}
export interface AuditEntry {
  index: number; action: string; detail: Record<string, unknown>;
  at: number; prevHash: string; hash: string;
}
export class RegistryGovernance {
  attestors: Map<string, AttestorRecord>;
  credentials: Map<string, CredentialRecord>;
  origins: Map<string, OriginRecord>;
  audit: AuditEntry[];
  addAttestor(key: string, options: { expiresAt?: number; now: number }): AttestorRecord;
  removeAttestor(key: string, options: { now: number }): AttestorRecord;
  rotateAttestor(oldKey: string, newKey: string, options: { expiresAt?: number; now: number }): AttestorRecord;
  attestorStatusAt(key: string, now: number, expectedVersion?: number | null): { recognized: boolean; reason: string; version?: number };
  registerCredential(id: string, options: { subject: string; issuerHash: string; scopeHash: string; expiresAt: number; now: number }): CredentialRecord;
  setCredentialStatus(id: string, status: number, options: { now: number }): CredentialRecord;
  credentialStatusAt(id: string, now: number, options?: { subject?: string | null; expectedVersion?: number | null }): { valid: boolean; reason: string; version?: number };
  registerOrigin(id: string, options: { chainId: number; bridgeHash: string; originAssetHash: string; expiresAt?: number; now: number }): OriginRecord;
  setOriginActive(id: string, active: boolean, options: { now: number }): OriginRecord;
  originStatusAt(id: string, now: number): { valid: boolean; reason: string; version?: number };
  expiryReport(now: number, withinSecs?: number): { kind: string; id: string; expiresAt: number; expired: boolean }[];
  verifyAuditChain(): { valid: boolean; entries?: number; headHash?: string; atIndex?: number; reason?: string };
  snapshot(): Record<string, unknown>;
}
