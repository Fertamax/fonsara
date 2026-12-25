// Serialisasi bundle dan keputusan antara JSON API dan modul guard.
// Uang dan jumlah selalu string desimal di JSON, tidak pernah float
// dan tidak pernah number, supaya nilai besar tidak kehilangan presisi.

export class HttpError extends Error {
  constructor(status, code, message, detail = undefined) {
    super(message);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export function badRequest(code, message, detail) {
  return new HttpError(400, code, message, detail);
}

const DECIMAL = /^-?(0|[1-9][0-9]*)$/;

export function parseDecimalBigInt(value, field) {
  if (typeof value !== "string" || !DECIMAL.test(value)) {
    throw badRequest("invalid_amount", `${field} must be a decimal integer string`);
  }
  return BigInt(value);
}

export function requireObject(value, field) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw badRequest("invalid_body", `${field} must be an object`);
  }
  return value;
}

export function requireString(value, field, { maxLength = 512 } = {}) {
  if (typeof value !== "string" || !value || value.length > maxLength) {
    throw badRequest("invalid_field", `${field} must be a non-empty string up to ${maxLength} chars`);
  }
  return value;
}

export function requireInt(value, field) {
  if (!Number.isSafeInteger(value)) {
    throw badRequest("invalid_field", `${field} must be an integer`);
  }
  return value;
}

// Bundle JSON ke bentuk internal combination-loop (bigint).
export function bundleFromJson(json) {
  requireObject(json, "bundle");
  for (const part of ["credentials", "revocation", "provenance", "attestation", "oracle"]) {
    requireObject(json[part], `bundle.${part}`);
  }
  const bundle = structuredClone(json);
  bundle.provenance.bridgedAmountBaseUnits = parseDecimalBigInt(
    json.provenance.bridgedAmountBaseUnits, "bundle.provenance.bridgedAmountBaseUnits");
  bundle.attestation.reservesScaled = parseDecimalBigInt(
    json.attestation.reservesScaled, "bundle.attestation.reservesScaled");
  bundle.attestation.navScaled = parseDecimalBigInt(
    json.attestation.navScaled, "bundle.attestation.navScaled");
  bundle.attestation.supplyBaseUnits = parseDecimalBigInt(
    json.attestation.supplyBaseUnits, "bundle.attestation.supplyBaseUnits");
  bundle.oracle.priceScaled = parseDecimalBigInt(
    json.oracle.priceScaled, "bundle.oracle.priceScaled");
  return bundle;
}

export function bundleToJson(bundle) {
  const json = structuredClone(bundle);
  json.provenance.bridgedAmountBaseUnits = bundle.provenance.bridgedAmountBaseUnits.toString();
  json.attestation.reservesScaled = bundle.attestation.reservesScaled.toString();
  json.attestation.navScaled = bundle.attestation.navScaled.toString();
  json.attestation.supplyBaseUnits = bundle.attestation.supplyBaseUnits.toString();
  json.oracle.priceScaled = bundle.oracle.priceScaled.toString();
  return json;
}

// Keputusan guard berisi bigint di metrics, ubah semua bigint jadi
// string secara rekursif supaya JSON aman.
export function jsonSafe(value) {
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return value.map(jsonSafe);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, jsonSafe(v)]));
  }
  return value;
}
