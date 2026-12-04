import { createPublicKey, verify, type KeyObject } from "node:crypto"

/** JOSE algorithm name of the post-quantum profile signature (RFC 9964). */
export const ML_DSA_65 = "ML-DSA-65"
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952
export const ML_DSA_65_SIGNATURE_BYTES = 3309

/**
 * One trusted ML-DSA-65 public key (FIPS 204), held as published.
 *
 * The raw key is kept, not a `KeyObject`, so a key set that lists
 * post-quantum keys can be read on a runtime without ML-DSA (policy
 * `classical`). The key is imported into `node:crypto` on its first
 * verification and reused afterwards.
 */
export class MlDsaPublicKey {
  readonly #encodedPublicKey: string
  #imported: KeyObject | undefined

  /** `publicKey` must be the raw 1952-byte key. */
  constructor(publicKey: Uint8Array) {
    if (publicKey.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
      throw new RangeError("An ML-DSA-65 public key has 1952 bytes")
    }
    this.#encodedPublicKey = Buffer.from(publicKey).toString("base64url")
  }

  /**
   * Whether `signature` is this key's pure ML-DSA-65 signature (empty
   * context string) of `message`. Never throws: a signature of another
   * length, or a runtime without ML-DSA, verifies nothing.
   */
  verifies(message: Uint8Array, signature: Uint8Array): boolean {
    if (signature.byteLength !== ML_DSA_65_SIGNATURE_BYTES) return false

    try {
      this.#imported ??= createPublicKey({
        format: "jwk",
        key: { kty: "AKP", alg: ML_DSA_65, pub: this.#encodedPublicKey },
      })
      return verify(null, message, this.#imported, signature)
    } catch {
      return false
    }
  }
}
