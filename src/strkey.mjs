// Stellar StrKey checksum validation, pure and dependency-free.
// A lookalike address with a bad checksum is rejected before any network read.

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STRKEY_VERSION = { account: 48, contract: 16 }; // G..., C...

function crc16Xmodem(bytes) {
  let crc = 0;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

/**
 * Decode and checksum-validate a 56-character StrKey.
 * @param {unknown} value
 * @returns {{version: number, key: Uint8Array}|null} Null when invalid.
 */
export function decodeStrKey(value) {
  if (typeof value !== "string" || value.length !== 56) return null;
  let bits = 0;
  let bitCount = 0;
  const bytes = [];
  for (const ch of value) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) return null;
    bits = (bits << 5) | idx;
    bitCount += 5;
    if (bitCount >= 8) {
      bitCount -= 8;
      bytes.push((bits >> bitCount) & 0xff);
    }
  }
  if (bytes.length !== 35) return null;
  const payload = Uint8Array.from(bytes.slice(0, 33));
  const checksum = bytes[33] | (bytes[34] << 8); // little endian
  if (crc16Xmodem(payload) !== checksum) return null;
  return { version: payload[0], key: payload.slice(1) };
}

/** @param {unknown} value @returns {boolean} True for a checksum-valid G... account. */
export function isValidAccountAddress(value) {
  return decodeStrKey(value)?.version === STRKEY_VERSION.account;
}
/** @param {unknown} value @returns {boolean} True for a checksum-valid C... contract. */
export function isValidContractAddress(value) {
  return decodeStrKey(value)?.version === STRKEY_VERSION.contract;
}

