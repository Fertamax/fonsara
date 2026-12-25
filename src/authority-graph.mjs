// Fonsara authority graph, staging 25 Dec 2026.
//
// Who can mint, freeze, clawback, upgrade, pause, or reconfigure the
// asset and the guard, and what evidence proves it. The rule that
// matters: missing evidence is UNKNOWN, and UNKNOWN is never SAFE.
// A capability is only "absent" when explicit evidence covers it, a
// complete contract function list with no such function, or classic
// issuer flags read from the issuer account. Anything else, no
// function list, unread flags, an unexamined admin, stays UNKNOWN and
// strict mode fails closed on it.
//
// This module is pure logic. It does not fetch chain state and it does
// not claim the evidence handed to it is genuine; callers record where
// each piece of evidence came from. Zero external payer, zero moat.

import { createHash } from "node:crypto";
import { canonicalJson } from "./util.mjs";

export const AUTHORITY_GRAPH_VERSION = "2026-12-25.1";

export const CAPABILITIES = Object.freeze([
  "mint",
  "freeze",
  "clawback",
  "upgrade",
  "pause_borrow",
  "config_change",
  "attestor_governance",
  "credential_governance",
  "origin_governance",
  "admin_transfer",
]);

// Function names that prove a capability exists when present in a
// contract function list. Absence proves absence only when the caller
// marks the list complete for that contract.
const FUNCTION_CAPABILITY = Object.freeze({
  mint: "mint",
  freeze_account: "freeze",
  freeze: "freeze",
  set_authorized: "freeze",
  clawback: "clawback",
  upgrade: "upgrade",
  update_current_contract_wasm: "upgrade",
  set_paused: "pause_borrow",
  pause: "pause_borrow",
  update_config: "config_change",
  add_attestor: "attestor_governance",
  remove_attestor: "attestor_governance",
  rotate_attestor: "attestor_governance",
  register_credential: "credential_governance",
  set_credential_status: "credential_governance",
  register_origin: "origin_governance",
  set_origin_active: "origin_governance",
  propose_admin: "admin_transfer",
  accept_admin: "admin_transfer",
  set_admin: "admin_transfer",
});

function capabilityEntry(status, holder, evidence) {
  return { status, holder: holder ?? null, evidence };
}

// Build the graph from explicit evidence pieces. Every piece is
// optional; omitted pieces produce UNKNOWN, never absent.
//
// input.asset: { id, kind: "soroban" | "classic" | "unknown",
//   admin, functions, functionsComplete, issuer, issuerFlags,
//   issuerFlagsSource }
// input.guard: { id, admin, functions, functionsComplete }
// issuerFlags: { auth_required, auth_revocable, auth_immutable,
//   auth_clawback_enabled } as read from the issuer account.
export function buildAuthorityGraph({ asset = {}, guard = {}, recordedAt = null } = {}) {
  const capabilities = {};
  for (const name of CAPABILITIES) {
    capabilities[name] = capabilityEntry("UNKNOWN", null, "no evidence supplied");
  }
  const edges = [];
  const addEdge = (from, capability, to, evidence) => {
    if (from && to) edges.push({ from, capability, to, evidence });
  };

  // Asset layer, Soroban function list.
  if (Array.isArray(asset.functions)) {
    const found = new Set();
    for (const fn of asset.functions) {
      const capability = FUNCTION_CAPABILITY[fn];
      if (capability && ["mint", "freeze", "clawback", "upgrade"].includes(capability)) {
        found.add(capability);
        capabilities[capability] = capabilityEntry(
          "PRESENT",
          asset.admin ?? null,
          `asset contract exposes ${fn}()`,
        );
        addEdge(asset.admin, capability, asset.id, `asset contract exposes ${fn}()`);
      }
    }
    if (asset.functionsComplete === true) {
      for (const capability of ["mint", "freeze", "clawback", "upgrade"]) {
        if (!found.has(capability) && capabilities[capability].status === "UNKNOWN") {
          capabilities[capability] = capabilityEntry(
            "ABSENT_IN_EVIDENCE",
            null,
            "complete asset function list contains no such function; scope is this contract code only",
          );
        }
      }
    }
  }

  // Asset layer, classic issuer flags. AUTH_REVOCABLE is the freeze
  // capability, AUTH_CLAWBACK_ENABLED is clawback, AUTH_IMMUTABLE
  // locks the flags themselves. Classic mint is issuer issuance and
  // cannot be proven absent from flags, so it stays PRESENT for a
  // classic asset unless the issuer is proven unable to sign, which
  // flags alone never prove.
  if (asset.kind === "classic") {
    const flags = asset.issuerFlags;
    if (flags && typeof flags === "object") {
      const source = asset.issuerFlagsSource ?? "issuer flags supplied by caller";
      capabilities.mint = capabilityEntry(
        "PRESENT",
        asset.issuer ?? null,
        `classic issuer can issue more supply; flags do not prove otherwise (${source})`,
      );
      addEdge(asset.issuer, "mint", asset.id, source);
      capabilities.freeze = capabilityEntry(
        flags.auth_revocable === true ? "PRESENT" : "ABSENT_IN_EVIDENCE",
        flags.auth_revocable === true ? (asset.issuer ?? null) : null,
        `auth_revocable=${flags.auth_revocable === true} (${source})`,
      );
      if (flags.auth_revocable === true) addEdge(asset.issuer, "freeze", asset.id, source);
      capabilities.clawback = capabilityEntry(
        flags.auth_clawback_enabled === true ? "PRESENT" : "ABSENT_IN_EVIDENCE",
        flags.auth_clawback_enabled === true ? (asset.issuer ?? null) : null,
        `auth_clawback_enabled=${flags.auth_clawback_enabled === true} (${source})`,
      );
      if (flags.auth_clawback_enabled === true) addEdge(asset.issuer, "clawback", asset.id, source);
      if (capabilities.upgrade.status === "UNKNOWN") {
        capabilities.upgrade = capabilityEntry(
          flags.auth_immutable === true ? "ABSENT_IN_EVIDENCE" : "PRESENT",
          flags.auth_immutable === true ? null : (asset.issuer ?? null),
          flags.auth_immutable === true
            ? `auth_immutable=true locks issuer flags (${source})`
            : `auth_immutable=false, issuer can still change flags (${source})`,
        );
        if (flags.auth_immutable !== true) addEdge(asset.issuer, "upgrade", asset.id, source);
      }
    }
  }

  // Guard layer, governance functions.
  if (Array.isArray(guard.functions)) {
    const found = new Set();
    for (const fn of guard.functions) {
      const capability = FUNCTION_CAPABILITY[fn];
      if (capability && !["mint", "freeze", "clawback"].includes(capability)) {
        if (capability === "upgrade" && capabilities.upgrade.status === "PRESENT") continue;
        found.add(capability);
        if (capability === "upgrade") {
          capabilities.upgrade = capabilityEntry(
            "PRESENT",
            guard.admin ?? null,
            `guard contract exposes ${fn}()`,
          );
        } else {
          capabilities[capability] = capabilityEntry(
            "PRESENT",
            guard.admin ?? null,
            `guard contract exposes ${fn}(), admin only`,
          );
        }
        addEdge(guard.admin, capability, guard.id, `guard contract exposes ${fn}()`);
      }
    }
    if (guard.functionsComplete === true && !found.has("upgrade")
      && capabilities.upgrade.status === "UNKNOWN") {
      capabilities.upgrade = capabilityEntry(
        "ABSENT_IN_EVIDENCE",
        null,
        "complete guard function list contains no upgrade function; scope is this contract code only",
      );
    }
  }

  const unknown = CAPABILITIES.filter((name) => capabilities[name].status === "UNKNOWN");
  const present = CAPABILITIES.filter((name) => capabilities[name].status === "PRESENT");
  // The verdict vocabulary deliberately has no SAFE. The best outcome
  // is that every capability was examined and the present ones are
  // named, which is a risk statement, not a safety claim.
  const verdict = unknown.length > 0
    ? "UNKNOWN"
    : present.length > 0
      ? "AUTHORITY_PRESENT_NAMED"
      : "NO_AUTHORITY_IN_EVIDENCE";

  const graph = {
    product: "Fonsara authority graph",
    version: AUTHORITY_GRAPH_VERSION,
    recordedAt,
    asset: { id: asset.id ?? null, kind: asset.kind ?? "unknown", admin: asset.admin ?? null, issuer: asset.issuer ?? null },
    guard: { id: guard.id ?? null, admin: guard.admin ?? null },
    capabilities,
    edges,
    unknownCapabilities: unknown,
    presentCapabilities: present,
    verdict,
    safeClaim: false,
    note: "UNKNOWN is never SAFE. ABSENT_IN_EVIDENCE covers only the evidence scope named per capability.",
  };
  graph.digest = createHash("sha256").update(canonicalJson({ ...graph, digest: undefined })).digest("hex");
  return graph;
}

// Strict flags gate. strictFlags names capabilities the caller refuses
// to accept, for example { reject: ["clawback", "freeze"] }. Strict
// mode also refuses UNKNOWN for every capability in requireKnown,
// defaulting to mint, freeze, clawback, and upgrade. Returns the
// decision with reasons; borrow may open only when ok is true, while
// repay and adding collateral are never gated by this check.
export function evaluateStrictAuthority(graph, strictFlags = {}) {
  const reject = strictFlags.reject ?? [];
  const requireKnown = strictFlags.requireKnown ?? ["mint", "freeze", "clawback", "upgrade"];
  const reasons = [];
  for (const name of requireKnown) {
    if (!graph?.capabilities?.[name] || graph.capabilities[name].status === "UNKNOWN") {
      reasons.push(`authority_unknown:${name}`);
    }
  }
  for (const name of reject) {
    if (graph?.capabilities?.[name]?.status === "PRESENT") {
      reasons.push(`authority_rejected_present:${name}`);
    }
    if (!graph?.capabilities?.[name] || graph.capabilities[name].status === "UNKNOWN") {
      if (!reasons.includes(`authority_unknown:${name}`)) {
        reasons.push(`authority_unknown:${name}`);
      }
    }
  }
  return {
    ok: reasons.length === 0,
    mode: "strict",
    verdict: graph?.verdict ?? "UNKNOWN",
    reasons,
    actions: { borrow: reasons.length === 0, repay: true, addCollateral: true },
  };
}

// Flags drift against a recorded baseline. Any difference, or a
// missing current read, is drift and fails closed; it never upgrades
// a verdict.
export function issuerFlagsDrift(baseline, current) {
  if (!baseline || !current) {
    return { drift: true, changed: ["flags_unread"], verdict: "UNKNOWN" };
  }
  const changed = ["auth_required", "auth_revocable", "auth_immutable", "auth_clawback_enabled"]
    .filter((field) => (baseline[field] === true) !== (current[field] === true));
  return {
    drift: changed.length > 0,
    changed,
    verdict: changed.length > 0 ? "UNKNOWN" : "FLAGS_MATCH_BASELINE",
  };
}
