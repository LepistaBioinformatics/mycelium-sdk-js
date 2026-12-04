import { createHash, timingSafeEqual, type KeyObject } from "node:crypto"
import { compactVerify, errors as joseErrors } from "jose"
import { z } from "zod"
import {
  ProfileSignatureError,
  type ProfileSignatureRejectionReason,
} from "../errors.js"
import type { Profile } from "../models/profile.js"
import {
  CLASSICAL_SIGNATURE_SCHEME,
  POST_QUANTUM_SIGNATURE_SCHEME,
  type ProfileSignatureScheme,
} from "../profileSignatureScheme.js"
import {
  isCanonicalKeyVersion,
  type ProfileSignatureVerifier,
} from "../profileSignatureVerifier.js"
import type { SignedProfileHeaders } from "../signedProfileHeaders.js"
import { decodeAndDecompressProfileFromBase64 } from "./decodeAndDecompressProfileFromBase64.js"
import { verifyMlDsaJws } from "./verifyMlDsaJws.js"

/**
 * Strict, local verification of the downstream profile signatures.
 *
 * Contract shared with the gateway and the other SDKs: each signature header
 * is a compact JWS with the key version as `kid` and one fixed algorithm
 * (`EdDSA` in `x-mycelium-profile-signature`, `ML-DSA-65` in
 * `x-mycelium-profile-signature-pq`); claims `{iat, ph, aud}` where `ph` is
 * the unpadded Base64URL SHA-256 of the exact `x-mycelium-profile` value.
 * Checks run in a fixed precedence so every SDK reports the same `reason`.
 * No network, file or environment access.
 *
 * Always `await` it: an un-awaited call would let the request through.
 */

const FORBIDDEN_HEADER_MEMBERS = ["crit", "b64", "jku", "jwk", "x5u", "x5c"]
const ENCODED_DIGEST_LENGTH = 43

function reject(reason: ProfileSignatureRejectionReason): ProfileSignatureError {
  return new ProfileSignatureError(reason)
}

function isCanonicalHash(value: string): boolean {
  if (value.length !== ENCODED_DIGEST_LENGTH) return false

  const raw = Buffer.from(value, "base64url")
  return raw.length === 32 && raw.toString("base64url") === value
}

const claimsSchema = z.object({
  iat: z.number().refine((value) => Number.isSafeInteger(value) && value >= 0),
  ph: z.string().refine(isCanonicalHash),
  aud: z.string().refine((value) => value.trim() !== ""),
})

type ProfileSignatureClaims = z.infer<typeof claimsSchema>

function decodeSegment(segment: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(
      Buffer.from(segment, "base64url").toString("utf8")
    )
    const isObject =
      typeof value === "object" && value !== null && !Array.isArray(value)
    return isObject ? (value as Record<string, unknown>) : undefined
  } catch {
    return undefined
  }
}

function splitToken(
  signatureHeader: string,
  scheme: ProfileSignatureScheme
): string[] {
  if (signatureHeader === "") throw reject(scheme.missing)

  const parts = signatureHeader.split(".")
  const oversized =
    Buffer.byteLength(signatureHeader, "utf8") > scheme.maxBytes
  if (oversized || parts.length !== 3) throw reject("malformed_signature")

  return parts
}

/** The `kid` of a header that names the scheme's algorithm and nothing unsafe. */
function selectKid(
  header: Record<string, unknown>,
  scheme: ProfileSignatureScheme
): string {
  if (header.alg !== scheme.algorithm) throw reject("unsupported_algorithm")

  const hasForbidden = FORBIDDEN_HEADER_MEMBERS.some((member) => member in header)
  if (hasForbidden) throw reject("malformed_signature")

  const kid = header.kid
  if (typeof kid !== "string" || !isCanonicalKeyVersion(kid)) {
    throw reject("unknown_key")
  }

  return kid
}

function trusted<Key>(key: Key | undefined): Key {
  if (key === undefined) throw reject("unknown_key")
  return key
}

async function verifyEdDsaJws(token: string, key: KeyObject): Promise<Uint8Array> {
  try {
    const { payload } = await compactVerify(token, key, {
      algorithms: ["EdDSA"],
    })
    return payload
  } catch (error) {
    if (error instanceof joseErrors.JWSSignatureVerificationFailed) {
      throw reject("invalid_signature")
    }
    throw reject("malformed_signature")
  }
}

function parseClaims(payload: Uint8Array): ProfileSignatureClaims {
  let decoded: unknown
  try {
    decoded = JSON.parse(Buffer.from(payload).toString("utf8"))
  } catch {
    throw reject("invalid_claims")
  }

  const parsed = claimsSchema.safeParse(decoded)
  if (!parsed.success) throw reject("invalid_claims")

  return parsed.data
}

function resolveNow(nowSeconds?: number): number {
  const now = nowSeconds ?? Math.floor(Date.now() / 1000)
  if (!Number.isSafeInteger(now) || now < 0) {
    throw new RangeError("Verifier clock is outside the safe integer range")
  }

  return now
}

/** Unpadded Base64URL SHA-256 of the exact profile header value. */
export function profileHeaderHash(profileHeader: string): string {
  return createHash("sha256").update(profileHeader, "utf8").digest("base64url")
}

function sameHash(received: string, expected: string): boolean {
  const left = Buffer.from(received, "utf8")
  const right = Buffer.from(expected, "utf8")
  return left.length === right.length && timingSafeEqual(left, right)
}

function checkClaims(
  claims: ProfileSignatureClaims,
  profileHeader: string,
  verifier: ProfileSignatureVerifier,
  now: number
): void {
  if (Math.abs(now - claims.iat) > verifier.toleranceSeconds) {
    throw reject("timestamp_out_of_tolerance")
  }

  if (!sameHash(claims.ph, profileHeaderHash(profileHeader))) {
    throw reject("profile_hash_mismatch")
  }

  const expected = verifier.expectedAudience
  if (expected !== undefined && claims.aud !== expected) {
    throw reject("audience_mismatch")
  }
}

/** The payload of a token, once its signature is authentic under a trusted key. */
function authenticPayload(
  signatureHeader: string,
  kid: string,
  scheme: ProfileSignatureScheme,
  verifier: ProfileSignatureVerifier
): Promise<Uint8Array> | Uint8Array {
  if (scheme === POST_QUANTUM_SIGNATURE_SCHEME) {
    return verifyMlDsaJws(signatureHeader, trusted(verifier.postQuantumKeyFor(kid)))
  }

  return verifyEdDsaJws(signatureHeader, trusted(verifier.keyFor(kid)))
}

/** Verify that one signature header authenticates `profileHeader`. */
async function verifySignatureHeader(
  profileHeader: string,
  signatureHeader: string,
  scheme: ProfileSignatureScheme,
  verifier: ProfileSignatureVerifier,
  nowSeconds?: number
): Promise<void> {
  const parts = splitToken(signatureHeader, scheme)
  const header = decodeSegment(parts[0] ?? "")
  if (header === undefined) throw reject("malformed_signature")

  const kid = selectKid(header, scheme)
  const payload = await authenticPayload(signatureHeader, kid, scheme, verifier)
  const claims = parseClaims(payload)
  checkClaims(claims, profileHeader, verifier, resolveNow(nowSeconds))
}

/**
 * Verify that the signature headers authenticate the profile header.
 *
 * The Ed25519 signature is always required and checked first; its reason
 * wins. Under the `dual` policy the ML-DSA-65 signature is required as well
 * and checked by the same rules against the same profile, audience and time
 * window: a missing, malformed or invalid one refuses the profile even when
 * the Ed25519 signature is valid. Under `classical` the post-quantum header
 * is never read.
 *
 * Rejects with `ProfileSignatureError` (stable `reason`) on any failure, and
 * with `RangeError` for an invalid verifier clock (internal error). Does not
 * decode the profile; see `verifyAndDecodeProfile`.
 */
export async function verifyProfileSignature(
  headers: SignedProfileHeaders,
  verifier: ProfileSignatureVerifier,
  nowSeconds?: number
): Promise<void> {
  if (headers.profile === "") throw reject("missing_profile")

  await verifySignatureHeader(
    headers.profile,
    headers.signature,
    CLASSICAL_SIGNATURE_SCHEME,
    verifier,
    nowSeconds
  )
  if (verifier.policy !== "dual") return

  await verifySignatureHeader(
    headers.profile,
    headers.postQuantumSignature ?? "",
    POST_QUANTUM_SIGNATURE_SCHEME,
    verifier,
    nowSeconds
  )
}

/** Verify the signatures, then decode the profile (`invalid_profile`). */
export async function verifyAndDecodeProfile(
  headers: SignedProfileHeaders,
  verifier: ProfileSignatureVerifier,
  nowSeconds?: number
): Promise<Profile> {
  await verifyProfileSignature(headers, verifier, nowSeconds)

  try {
    return decodeAndDecompressProfileFromBase64(headers.profile)
  } catch {
    throw reject("invalid_profile")
  }
}
