import { describe, expect, it } from "vitest"
import { MlDsaPublicKey } from "./jwks/mlDsaPublicKey.js"
import { runtimeVerifiesMlDsa65 } from "./mlDsaRuntimeSupport.js"

const [major = 0, minor = 0] = process.versions.node.split(".").map(Number)
const openssl = Number.parseFloat(process.versions.openssl ?? "0")

describe("runtimeVerifiesMlDsa65", () => {
  it.skipIf(major < 24 || (major === 24 && minor < 6) || openssl < 3.5)(
    "is true from Node.js 24.6.0 with OpenSSL 3.5",
    () => {
      expect(runtimeVerifiesMlDsa65()).toBe(true)
    }
  )

  it.skipIf(major > 24 || (major === 24 && minor >= 6))(
    "is false before Node.js 24.6.0",
    () => {
      expect(runtimeVerifiesMlDsa65()).toBe(false)
    }
  )
})

describe("MlDsaPublicKey", () => {
  it.each([0, 32, 1312, 1951, 1953, 2592])(
    "only a raw 1952-byte key is a public key (%i bytes)",
    (length) => {
      expect(() => new MlDsaPublicKey(new Uint8Array(length))).toThrow(RangeError)
    }
  )

  it("verifies nothing with a signature of another length", () => {
    const key = new MlDsaPublicKey(new Uint8Array(1952))

    expect(key.verifies(new Uint8Array(0), new Uint8Array(64))).toBe(false)
    expect(key.verifies(new Uint8Array(0), new Uint8Array(3309))).toBe(false)
  })
})
