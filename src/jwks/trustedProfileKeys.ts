import type { KeyObject } from "node:crypto"
import type { MlDsaPublicKey } from "./mlDsaPublicKey.js"

/**
 * The public keys a downstream service trusts, by key version (`kid`).
 *
 * One `kid` names up to two keys, told apart by their algorithm: Ed25519 and
 * ML-DSA-65. Immutable; the key maps are private.
 */
export class TrustedProfileKeys {
  readonly #classical: ReadonlyMap<string, KeyObject>
  readonly #postQuantum: ReadonlyMap<string, MlDsaPublicKey>
  /** How many entries of the JWKS were not a key this verifier reads. */
  readonly skippedEntries: number

  constructor(
    classical: ReadonlyMap<string, KeyObject> = new Map(),
    postQuantum: ReadonlyMap<string, MlDsaPublicKey> = new Map(),
    skippedEntries = 0
  ) {
    this.#classical = new Map(classical)
    this.#postQuantum = new Map(postQuantum)
    this.skippedEntries = skippedEntries
    Object.freeze(this)
  }

  /** The Ed25519 key of a `kid`, when the version is trusted. */
  keyFor(kid: string): KeyObject | undefined {
    return this.#classical.get(kid)
  }

  /** The ML-DSA-65 key of a `kid`, when the version is trusted. */
  postQuantumKeyFor(kid: string): MlDsaPublicKey | undefined {
    return this.#postQuantum.get(kid)
  }

  /** Versions with a trusted Ed25519 key. */
  get keyVersions(): string[] {
    return [...this.#classical.keys()].sort()
  }

  /** Versions with a trusted ML-DSA-65 key. */
  get postQuantumKeyVersions(): string[] {
    return [...this.#postQuantum.keys()].sort()
  }

  /** How many keys are trusted, of both algorithms. */
  get size(): number {
    return this.#classical.size + this.#postQuantum.size
  }
}
