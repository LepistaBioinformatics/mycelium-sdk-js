import type { KeyObject } from "node:crypto"
import type { MlDsaPublicKey } from "./jwks/mlDsaPublicKey.js"
import type { TrustedProfileKeys } from "./jwks/trustedProfileKeys.js"
import {
  DEFAULT_PROFILE_SIGNATURE_POLICY,
  requireRuntimeSupportFor,
  type ProfileSignaturePolicy,
} from "./profileSignaturePolicy.js"

const CANONICAL_POSITIVE_INTEGER = /^[1-9][0-9]*$/
const MAX_KEY_VERSION = 4_294_967_295

/**
 * One verification pass: the trusted keys at an instant and the rules.
 * Immutable.
 *
 * The JWKS-backed verifier builds one per request from its cached keys; the
 * contract tests build one directly. The audience is optional here so the
 * shared vectors can exercise both cases; a configured service always has
 * one (see `JwksProfileSignatureVerifier`). Policy `dual` on a runtime
 * without ML-DSA-65 throws `ProfileSignatureConfigurationError`.
 */
export class ProfileSignatureVerifier {
  readonly #keys: TrustedProfileKeys
  readonly toleranceSeconds: number
  readonly expectedAudience: string | undefined
  readonly policy: ProfileSignaturePolicy

  constructor(
    keys: TrustedProfileKeys,
    toleranceSeconds: number,
    expectedAudience?: string,
    policy: ProfileSignaturePolicy = DEFAULT_PROFILE_SIGNATURE_POLICY
  ) {
    requireRuntimeSupportFor(policy)
    this.#keys = keys
    this.toleranceSeconds = toleranceSeconds
    this.expectedAudience = expectedAudience
    this.policy = policy
    Object.freeze(this)
  }

  /** The Ed25519 key of a `kid`. */
  keyFor(kid: string): KeyObject | undefined {
    return this.#keys.keyFor(kid)
  }

  /** The ML-DSA-65 key of a `kid`. */
  postQuantumKeyFor(kid: string): MlDsaPublicKey | undefined {
    return this.#keys.postQuantumKeyFor(kid)
  }

  get keyVersions(): string[] {
    return this.#keys.keyVersions
  }
}

/** Canonical decimal key version (`kid`): 1..4294967295, no leading zeros. */
export function isCanonicalKeyVersion(raw: string): boolean {
  return CANONICAL_POSITIVE_INTEGER.test(raw) && Number(raw) <= MAX_KEY_VERSION
}
