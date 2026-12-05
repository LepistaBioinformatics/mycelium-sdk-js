import { ProfileSignatureError } from "../errors.js"
import type { MlDsaPublicKey } from "../jwks/mlDsaPublicKey.js"
import { decodeUnpaddedBase64Url } from "./decodeUnpaddedBase64Url.js"

/**
 * The payload of a compact JWS signed with ML-DSA-65, once authentic.
 *
 * The signature is pure ML-DSA-65 (FIPS 204, empty context string) over
 * `ASCII(header.payload)`, verified with `node:crypto`. A segment that is
 * not unpadded Base64URL is `malformed_signature`; a signature the key does
 * not verify is `invalid_signature`. The caller has already checked the
 * protected header (`alg`, forbidden members, `kid`).
 */
export function verifyMlDsaJws(token: string, key: MlDsaPublicKey): Uint8Array {
  const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] =
    token.split(".")
  const header = decodeUnpaddedBase64Url(encodedHeader)
  const payload = decodeUnpaddedBase64Url(encodedPayload)
  const signature = decodeUnpaddedBase64Url(encodedSignature)
  if (header === undefined || payload === undefined || signature === undefined) {
    throw new ProfileSignatureError("malformed_signature")
  }

  const message = Buffer.from(`${encodedHeader}.${encodedPayload}`, "ascii")
  if (!key.verifies(message, signature)) {
    throw new ProfileSignatureError("invalid_signature")
  }

  return payload
}
