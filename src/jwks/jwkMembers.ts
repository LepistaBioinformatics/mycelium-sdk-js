import { isCanonicalKeyVersion } from "../profileSignatureVerifier.js"

export type JsonObject = Record<string, unknown>

export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

/** Whether a member holds the expected string (or is absent, when optional). */
export function memberIs(
  jwk: JsonObject,
  name: string,
  expected: string,
  required: boolean
): boolean {
  if (!(name in jwk)) return !required
  return jwk[name] === expected
}

/** The `kid` of an entry, when it is a canonical key version. */
export function readKid(jwk: JsonObject): string | undefined {
  const kid = jwk.kid
  return typeof kid === "string" && isCanonicalKeyVersion(kid) ? kid : undefined
}
