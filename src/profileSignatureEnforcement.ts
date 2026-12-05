import type { IncomingMessage } from "node:http"
import { ProfileSignatureError } from "./errors.js"
import type { JwksProfileSignatureVerifier } from "./jwks/jwksProfileSignatureVerifier.js"
import type { Profile } from "./models/profile.js"
import { loadProfileSignatureVerifierFromEnv } from "./profileSignatureConfig.js"
import {
  DEFAULT_PROFILE_KEY,
  DEFAULT_PROFILE_SIGNATURE_KEY,
  DEFAULT_PROFILE_SIGNATURE_PQ_KEY,
} from "./settings.js"

export const SIGNATURE_REJECTION_DETAIL = "Unable to verify Mycelium profile"
export const SIGNATURE_INTERNAL_DETAIL =
  "Unable to check user identity. Please contact administrators"

/** Log-safe reason only. Result ignored; returned promises are awaited safely. */
export type SignatureRejectionListener = (reason: string) => unknown

async function reportRejection(
  listener: SignatureRejectionListener | undefined,
  reason: string
): Promise<boolean> {
  try {
    await listener?.(reason)
    return true
  } catch {
    return false
  }
}

export type SignatureVerificationOutcome =
  | { ok: true; profile: Profile }
  | { ok: false; status: 403 | 500; detail: string }

function singleValue(
  values: string[] | undefined,
  missingReason:
    | "missing_profile"
    | "missing_signature"
    | "missing_post_quantum_signature"
): string {
  if (values !== undefined && values.length > 1) {
    throw new ProfileSignatureError("duplicate_header")
  }

  const value = values?.[0]
  if (value === undefined || value === "") {
    throw new ProfileSignatureError(missingReason)
  }

  return value
}

/**
 * Every value of a header, as received.
 *
 * `IncomingMessage.headers` joins repeated custom headers with ", ", which
 * would hide a duplicate; `headersDistinct` keeps each occurrence. Request
 * shims that lack it (for example Fastify's `inject`) fall back to
 * `rawHeaders`, then to `headers`.
 */
function receivedValues(
  message: IncomingMessage,
  name: string
): string[] | undefined {
  const distinct = (message.headersDistinct as
    | NodeJS.Dict<string[]>
    | undefined)?.[name]
  if (distinct !== undefined) return distinct

  const raw: unknown = message.rawHeaders
  if (Array.isArray(raw) && raw.length > 0) {
    const values = raw.filter(
      (_value, index) =>
        index % 2 === 1 && String(raw[index - 1]).toLowerCase() === name
    ) as string[]
    return values.length === 0 ? undefined : values
  }

  const value = message.headers[name]
  if (value === undefined) return undefined
  return Array.isArray(value) ? value : [value]
}

function distinctValues(
  message: IncomingMessage,
  name: string
): string[] | undefined {
  // Neither Base64 nor a compact JWS contains ",": a comma can only come
  // from repeated headers joined by the runtime or a proxy.
  return receivedValues(message, name)?.flatMap((value) =>
    value.split(",").map((part) => part.trim())
  )
}

/**
 * The post-quantum signature header, read only when the policy needs it.
 *
 * Under the `classical` policy the header is not read at all, so nothing it
 * carries can refuse a request the policy accepts.
 */
function postQuantumSignature(
  message: IncomingMessage,
  verifier: JwksProfileSignatureVerifier
): string | undefined {
  if (!verifier.requiresPostQuantumSignature) return undefined

  return singleValue(
    distinctValues(message, DEFAULT_PROFILE_SIGNATURE_PQ_KEY),
    "missing_post_quantum_signature"
  )
}

/**
 * Authenticate and decode the profile carried by a request.
 *
 * Never throws: rejections map to 403, anything unexpected to 500, both with
 * generic details. The caller must not run the handler unless `ok`.
 */
export async function verifyRequestProfile(
  message: IncomingMessage,
  verifier: JwksProfileSignatureVerifier,
  onRejected?: SignatureRejectionListener
): Promise<SignatureVerificationOutcome> {
  try {
    const profileHeader = singleValue(
      distinctValues(message, DEFAULT_PROFILE_KEY),
      "missing_profile"
    )
    const signatureHeader = singleValue(
      distinctValues(message, DEFAULT_PROFILE_SIGNATURE_KEY),
      "missing_signature"
    )
    const profile = await verifier.verifyAndDecode({
      profile: profileHeader,
      signature: signatureHeader,
      postQuantumSignature: postQuantumSignature(message, verifier),
    })
    return { ok: true, profile }
  } catch (error) {
    if (error instanceof ProfileSignatureError) {
      if (!(await reportRejection(onRejected, error.reason))) {
        return { ok: false, status: 500, detail: SIGNATURE_INTERNAL_DETAIL }
      }
      return { ok: false, status: 403, detail: SIGNATURE_REJECTION_DETAIL }
    }
    await reportRejection(onRejected, "internal_error")
    return { ok: false, status: 500, detail: SIGNATURE_INTERNAL_DETAIL }
  }
}

let unverifiedSignatureWarned = false

/**
 * Log once per process that a signed profile arrived while verification is
 * off. The usual cause is a service that forgot `MYCELIUM_JWKS_URL`: the
 * profile is still trusted as received, exactly as before.
 */
export function warnWhenSignatureIsIgnored(message: IncomingMessage): void {
  if (unverifiedSignatureWarned) return
  if (message.headers[DEFAULT_PROFILE_SIGNATURE_KEY] === undefined) return

  unverifiedSignatureWarned = true
  console.warn(
    "[mycelium-sdk] profile_signature.verify outcome=skipped: received a signed profile but MYCELIUM_JWKS_URL is not set; the signature is not verified"
  )
}

/** Test-only: allow the one-time warning to be observed again. */
export function resetSignatureIgnoredWarning(): void {
  unverifiedSignatureWarned = false
}

let sharedVerifier: JwksProfileSignatureVerifier | undefined

/**
 * The verifier configured by `process.env`, one per process: every Express
 * factory call and the Fastify plugin share its key cache, fetches and
 * cooldowns. The environment is read on each call until verification is
 * enabled (invalid settings throw, "disabled" is never remembered); from then
 * on the same verifier is returned.
 */
export function sharedProfileSignatureVerifier():
  | JwksProfileSignatureVerifier
  | undefined {
  sharedVerifier ??= loadProfileSignatureVerifierFromEnv()
  return sharedVerifier
}

/** Test-only: forget the shared verifier so the environment is read again. */
export function resetSharedProfileSignatureVerifier(): void {
  sharedVerifier = undefined
}
