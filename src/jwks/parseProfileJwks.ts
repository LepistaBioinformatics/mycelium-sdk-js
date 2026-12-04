import type { KeyObject } from "node:crypto"
import { ProfileSignatureConfigurationError } from "../errors.js"
import { isJsonObject } from "./jwkMembers.js"
import type { MlDsaPublicKey } from "./mlDsaPublicKey.js"
import { readEd25519PublicJwk } from "./readEd25519PublicJwk.js"
import { readMlDsaPublicJwk } from "./readMlDsaPublicJwk.js"
import { TrustedProfileKeys } from "./trustedProfileKeys.js"

const JWKS = "profile JWKS"

function invalid(problem: string): ProfileSignatureConfigurationError {
  return new ProfileSignatureConfigurationError(`${JWKS} ${problem}`)
}

/** The keys of one algorithm being read, and the versions listed twice. */
class KeysOfOneAlgorithm<Key> {
  readonly #keys = new Map<string, Key>()
  readonly #ambiguous = new Set<string>()

  add(kid: string, key: Key): void {
    if (this.#keys.has(kid)) this.#ambiguous.add(kid)
    this.#keys.set(kid, key)
  }

  /** Every key whose version was listed once. */
  unambiguous(): Map<string, Key> {
    for (const kid of this.#ambiguous) this.#keys.delete(kid)
    return this.#keys
  }
}

function readEntries(document: string): unknown[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(document)
  } catch {
    throw invalid("is not JSON")
  }

  const entries = isJsonObject(parsed) ? parsed.keys : undefined
  if (!Array.isArray(entries) || entries.length === 0) {
    throw invalid("has no keys array")
  }
  return entries
}

/**
 * Parse the gateway profile JWKS (`{"keys": [...]}`) into the trusted keys.
 *
 * Tolerant of the document and strict with each entry. One `kid` names up to
 * two keys, told apart by their algorithm: Ed25519 and ML-DSA-65. An entry
 * that is not exactly one of the two forms (another key type, a private
 * member, a wrong length, a non-canonical `kid`, a `use` other than `sig`)
 * is skipped, so a gateway can publish key types this verifier does not know
 * yet. A `kid` listed twice for the same algorithm is trusted for neither.
 *
 * Throws `ProfileSignatureConfigurationError` only when the document is not
 * a key set or leaves no usable key, so the verifier keeps its last valid
 * set.
 */
export function parseProfileJwks(document: string): TrustedProfileKeys {
  const classical = new KeysOfOneAlgorithm<KeyObject>()
  const postQuantum = new KeysOfOneAlgorithm<MlDsaPublicKey>()
  let skippedEntries = 0

  for (const entry of readEntries(document)) {
    const ed25519 = readEd25519PublicJwk(entry)
    const mlDsa = ed25519 === undefined ? readMlDsaPublicJwk(entry) : undefined

    if (ed25519 !== undefined) classical.add(...ed25519)
    else if (mlDsa !== undefined) postQuantum.add(...mlDsa)
    else skippedEntries += 1
  }

  const keys = new TrustedProfileKeys(
    classical.unambiguous(),
    postQuantum.unambiguous(),
    skippedEntries
  )
  if (keys.size === 0) throw invalid("has no usable key")
  return keys
}
