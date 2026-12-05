import { ProfileSignatureConfigurationError } from "./errors.js"
import { runtimeVerifiesMlDsa65 } from "./mlDsaRuntimeSupport.js"
import { PROFILE_SIGNATURE_POLICY_ENV } from "./settings.js"

/**
 * Which signatures a downstream requires on a profile.
 *
 * `classical` requires the Ed25519 signature and never reads a post-quantum
 * one. `dual` requires both, each valid on its own: the profile stays
 * authentic as long as either scheme holds.
 */
export type ProfileSignaturePolicy = "classical" | "dual"

export const DEFAULT_PROFILE_SIGNATURE_POLICY: ProfileSignaturePolicy =
  "classical"

/**
 * Refuse a policy this runtime cannot enforce.
 *
 * `dual` needs ML-DSA-65 verification in `node:crypto` (Node.js >= 24.6.0
 * with OpenSSL >= 3.5). Without it the policy is a configuration error,
 * never a fallback to `classical`.
 */
export function requireRuntimeSupportFor(policy: ProfileSignaturePolicy): void {
  if (policy === "dual" && !runtimeVerifiesMlDsa65()) {
    throw new ProfileSignatureConfigurationError(
      `${PROFILE_SIGNATURE_POLICY_ENV} dual needs ML-DSA-65 verification, which this Node.js runtime lacks (requires Node.js >= 24.6.0 with OpenSSL >= 3.5)`
    )
  }
}

/**
 * Parse `MYC_PROFILE_SIGNATURE_POLICY`: `classical` when absent. Any other
 * value, or `dual` on a runtime without ML-DSA-65, throws
 * `ProfileSignatureConfigurationError`; it is never the default.
 */
export function parseProfileSignaturePolicy(
  raw: string | undefined
): ProfileSignaturePolicy {
  const policy = raw === undefined ? DEFAULT_PROFILE_SIGNATURE_POLICY : raw.trim()
  if (policy !== "classical" && policy !== "dual") {
    throw new ProfileSignatureConfigurationError(
      `${PROFILE_SIGNATURE_POLICY_ENV} must be classical or dual`
    )
  }

  requireRuntimeSupportFor(policy)
  return policy
}
