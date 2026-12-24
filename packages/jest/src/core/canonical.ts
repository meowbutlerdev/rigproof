/** Canonical JSON serialization and SHA-256 / HMAC-SHA256 helpers (Spec Core v1). */

import crypto from "node:crypto";
import fs from "node:fs";

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeysDeep);
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      sorted[key] = sortKeysDeep(obj[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Serialize a value as compact UTF-8 JSON with lexicographically sorted keys,
 * matching Python's `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
 */
export function canonicalJsonString(value: unknown): string {
  return JSON.stringify(sortKeysDeep(value));
}

export function canonicalJsonBytes(value: unknown): Buffer {
  return Buffer.from(canonicalJsonString(value), "utf-8");
}

export function sha256Bytes(data: Uint8Array): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function sha256File(filePath: string): { size: number; sha256: string } {
  const data = fs.readFileSync(filePath);
  return {
    size: data.byteLength,
    sha256: sha256Bytes(data),
  };
}

export function hmacSha256Hex(key: Uint8Array, payload: Uint8Array): string {
  return crypto.createHmac("sha256", key).update(payload).digest("hex");
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) {
    return false;
  }
  try {
    const bufA = Buffer.from(a, "hex");
    const bufB = Buffer.from(b, "hex");
    if (bufA.length !== bufB.length || bufA.length === 0) {
      return false;
    }
    return crypto.timingSafeEqual(bufA, bufB);
  } catch {
    return false;
  }
}
