import { createPublicKey, type KeyObject } from "node:crypto"
import { decodeUnpaddedBase64Url } from "../functions/decodeUnpaddedBase64Url.js"
import { isJsonObject, memberIs, readKid } from "./jwkMembers.js"

const ED25519_PUBLIC_KEY_BYTES = 32

/**
 * Read one Ed25519 public JWK (`kty: OKP`, `crv: Ed25519`) as `[kid, key]`.
 *
 * Strict: `undefined` for a private member `d`, another key type or curve,
 * an `x` that is not the 32-byte key in unpadded Base64URL, a non-canonical
 * `kid`, a `use` other than `sig` or an `alg` other than `EdDSA`. Unknown
 * members are ignored (RFC 7517).
 */
export function readEd25519PublicJwk(
  entry: unknown
): [string, KeyObject] | undefined {
  if (!isJsonObject(entry) || "d" in entry) return undefined

  const isEd25519 =
    memberIs(entry, "kty", "OKP", true) &&
    memberIs(entry, "crv", "Ed25519", true) &&
    memberIs(entry, "use", "sig", false) &&
    memberIs(entry, "alg", "EdDSA", false)
  const kid = readKid(entry)
  const x = entry.x
  if (!isEd25519 || kid === undefined || typeof x !== "string") return undefined
  if (decodeUnpaddedBase64Url(x)?.length !== ED25519_PUBLIC_KEY_BYTES) {
    return undefined
  }

  try {
    const key = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x },
      format: "jwk",
    })
    return [kid, key]
  } catch {
    return undefined
  }
}
