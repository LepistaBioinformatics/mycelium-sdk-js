import { createPublicKey, verify } from "node:crypto"
import {
  ML_DSA_65,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
} from "./jwks/mlDsaPublicKey.js"

let probed: boolean | undefined

function probe(): boolean {
  try {
    const key = createPublicKey({
      format: "jwk",
      key: {
        kty: "AKP",
        alg: ML_DSA_65,
        pub: Buffer.alloc(ML_DSA_65_PUBLIC_KEY_BYTES).toString("base64url"),
      },
    })
    return !verify(
      null,
      Buffer.alloc(0),
      key,
      Buffer.alloc(ML_DSA_65_SIGNATURE_BYTES)
    )
  } catch {
    return false
  }
}

/**
 * Whether this Node.js runtime can verify ML-DSA-65 with `node:crypto`.
 *
 * Probed once by importing an AKP JWK and running a verification, because
 * the version alone does not decide it: Node.js added ML-DSA keys in 24.6.0
 * and needs OpenSSL 3.5 or newer underneath.
 */
export function runtimeVerifiesMlDsa65(): boolean {
  probed ??= probe()
  return probed
}
