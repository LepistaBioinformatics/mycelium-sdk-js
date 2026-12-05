import { ProfileSignatureError } from "../errors.js"
import { verifyAndDecodeProfile } from "../functions/verifyProfileSignature.js"
import type { Profile } from "../models/profile.js"
import {
  DEFAULT_PROFILE_SIGNATURE_POLICY,
  requireRuntimeSupportFor,
  type ProfileSignaturePolicy,
} from "../profileSignaturePolicy.js"
import { ProfileSignatureVerifier } from "../profileSignatureVerifier.js"
import type { SignedProfileHeaders } from "../signedProfileHeaders.js"
import type { ProfileKeyStore } from "./profileKeyStore.js"
import { readSignatureKeyVersion } from "./readSignatureKeyVersion.js"

/**
 * Downstream verifier whose trusted keys come from the gateway JWKS.
 *
 * Enabled by `MYCELIUM_JWKS_URL`; the expected audience is mandatory, so a
 * signed pair issued for another service is always refused. Verification is
 * the shared, local contract; only the keys are remote, refreshed as
 * described in `ProfileKeyStore`. Policy `dual`
 * (`MYC_PROFILE_SIGNATURE_POLICY`) additionally requires the gateway's
 * ML-DSA-65 signature on every profile; on a runtime without ML-DSA-65 it
 * throws `ProfileSignatureConfigurationError`. Build it with
 * `prepareProfileSignatureVerifier()` (downloads the keys before serving) or
 * `loadProfileSignatureVerifierFromEnv()` (keys fetched on first use).
 */
export class JwksProfileSignatureVerifier {
  readonly store: ProfileKeyStore
  readonly toleranceSeconds: number
  readonly expectedAudience: string
  readonly policy: ProfileSignaturePolicy

  constructor(
    store: ProfileKeyStore,
    toleranceSeconds: number,
    expectedAudience: string,
    policy: ProfileSignaturePolicy = DEFAULT_PROFILE_SIGNATURE_POLICY
  ) {
    requireRuntimeSupportFor(policy)
    this.store = store
    this.toleranceSeconds = toleranceSeconds
    this.expectedAudience = expectedAudience
    this.policy = policy
    Object.freeze(this)
  }

  /** Whether a request must also carry the post-quantum signature. */
  get requiresPostQuantumSignature(): boolean {
    return this.policy === "dual"
  }

  /** Download the key set before serving; rejects when it cannot. */
  prefetch(): Promise<void> {
    return this.store.prefetch()
  }

  /**
   * Verify the signed profile, refetching the JWKS once on an unknown,
   * canonical `kid`. Rejects with `ProfileSignatureError` like
   * `verifyAndDecodeProfile`.
   */
  async verifyAndDecode(
    headers: SignedProfileHeaders,
    nowSeconds?: number
  ): Promise<Profile> {
    await this.store.refreshIfStale()
    const { generation } = this.store.current()

    try {
      return await this.#verifyWithCurrentKeys(headers, nowSeconds)
    } catch (error) {
      if (!this.#deservesRefetch(error, headers)) throw error
      if (!(await this.store.refreshAfterUnknownKey(generation))) throw error
    }

    return this.#verifyWithCurrentKeys(headers, nowSeconds)
  }

  /**
   * Only an unknown but canonical `kid` justifies network work. The
   * post-quantum header counts only under the policy that reads it.
   */
  #deservesRefetch(error: unknown, headers: SignedProfileHeaders): boolean {
    if (!(error instanceof ProfileSignatureError)) return false
    if (error.reason !== "unknown_key") return false

    const signatures = [headers.signature]
    if (this.requiresPostQuantumSignature) {
      signatures.push(headers.postQuantumSignature ?? "")
    }
    return signatures.some(
      (signature) => readSignatureKeyVersion(signature) !== undefined
    )
  }

  #verifyWithCurrentKeys(
    headers: SignedProfileHeaders,
    nowSeconds?: number
  ): Promise<Profile> {
    const verifier = new ProfileSignatureVerifier(
      this.store.current().keys,
      this.toleranceSeconds,
      this.expectedAudience,
      this.policy
    )
    return verifyAndDecodeProfile(headers, verifier, nowSeconds)
  }
}
