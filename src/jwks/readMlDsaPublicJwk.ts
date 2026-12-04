import { decodeUnpaddedBase64Url } from "../functions/decodeUnpaddedBase64Url.js"
import { isJsonObject, memberIs, readKid } from "./jwkMembers.js"
import {
  ML_DSA_65,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  MlDsaPublicKey,
} from "./mlDsaPublicKey.js"

/** Members that would carry private key material (RFC 9964 `priv`). */
const PRIVATE_MEMBERS = ["priv", "d"]

/**
 * Read one ML-DSA-65 public JWK (RFC 9964, `kty: AKP`) as `[kid, key]`.
 *
 * Strict: `undefined` for a private member, another key type or parameter
 * set, a missing `alg`, a `pub` that is not the raw 1952-byte key in
 * unpadded Base64URL, a non-canonical `kid` or a `use` other than `sig`.
 * Needs no ML-DSA support from the runtime.
 */
export function readMlDsaPublicJwk(
  entry: unknown
): [string, MlDsaPublicKey] | undefined {
  if (!isJsonObject(entry)) return undefined
  if (PRIVATE_MEMBERS.some((member) => member in entry)) return undefined

  const isMlDsa65 =
    memberIs(entry, "kty", "AKP", true) &&
    memberIs(entry, "alg", ML_DSA_65, true) &&
    memberIs(entry, "use", "sig", false)
  const kid = readKid(entry)
  const encoded = entry.pub
  if (!isMlDsa65 || kid === undefined || typeof encoded !== "string") {
    return undefined
  }

  const publicKey = decodeUnpaddedBase64Url(encoded)
  if (publicKey?.length !== ML_DSA_65_PUBLIC_KEY_BYTES) return undefined

  return [kid, new MlDsaPublicKey(publicKey)]
}
