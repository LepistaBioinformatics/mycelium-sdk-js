import type { ProfileSignatureRejectionReason } from "./errors.js"
import { ML_DSA_65 } from "./jwks/mlDsaPublicKey.js"
import {
  MAX_PROFILE_SIGNATURE_BYTES,
  MAX_PROFILE_SIGNATURE_PQ_BYTES,
} from "./settings.js"

/**
 * One of the two signatures a profile can carry, and its fixed rules.
 *
 * Each header accepts exactly one algorithm: an Ed25519 token in the
 * post-quantum header (or the reverse) is an unsupported algorithm, so a
 * signature can never stand in for the other.
 */
export interface ProfileSignatureScheme {
  /** The only `alg` this header accepts. */
  readonly algorithm: "EdDSA" | typeof ML_DSA_65
  /** Largest accepted header value, in bytes. */
  readonly maxBytes: number
  /** The reason reported when the header is absent or empty. */
  readonly missing: ProfileSignatureRejectionReason
}

export const CLASSICAL_SIGNATURE_SCHEME: ProfileSignatureScheme = Object.freeze({
  algorithm: "EdDSA",
  maxBytes: MAX_PROFILE_SIGNATURE_BYTES,
  missing: "missing_signature",
})

export const POST_QUANTUM_SIGNATURE_SCHEME: ProfileSignatureScheme =
  Object.freeze({
    algorithm: ML_DSA_65,
    maxBytes: MAX_PROFILE_SIGNATURE_PQ_BYTES,
    missing: "missing_post_quantum_signature",
  })
