import { afterEach, describe, expect, it, vi } from "vitest"
import { ProfileSignatureConfigurationError } from "./errors.js"
import { JwksProfileSignatureVerifier } from "./jwks/jwksProfileSignatureVerifier.js"
import { ProfileKeyStore } from "./jwks/profileKeyStore.js"
import { TrustedProfileKeys } from "./jwks/trustedProfileKeys.js"
import { runtimeVerifiesMlDsa65 } from "./mlDsaRuntimeSupport.js"
import { loadProfileSignatureVerifierFromEnv } from "./profileSignatureConfig.js"
import { parseProfileSignaturePolicy } from "./profileSignaturePolicy.js"
import { ProfileSignatureVerifier } from "./profileSignatureVerifier.js"
import {
  TEST_AUDIENCE,
  TEST_JWKS_URL,
  fixedFetcher,
} from "./testdata/profileSignatureContract.js"

vi.mock("./mlDsaRuntimeSupport.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("./mlDsaRuntimeSupport.js")>()
  return { runtimeVerifiesMlDsa65: vi.fn(original.runtimeVerifiesMlDsa65) }
})

const ENABLED = {
  MYCELIUM_JWKS_URL: TEST_JWKS_URL,
  MYC_PROFILE_SIGNATURE_AUDIENCE: TEST_AUDIENCE,
}

function store() {
  return new ProfileKeyStore(new URL(TEST_JWKS_URL), fixedFetcher(["1"]), 30)
}

afterEach(() => vi.mocked(runtimeVerifiesMlDsa65).mockReset())

describe("parseProfileSignaturePolicy", () => {
  it("defaults to classical when the variable is absent", () => {
    expect(parseProfileSignaturePolicy(undefined)).toBe("classical")
    expect(loadProfileSignatureVerifierFromEnv(ENABLED)?.policy).toBe("classical")
  })

  it("reads the two policies, trimmed", () => {
    vi.mocked(runtimeVerifiesMlDsa65).mockReturnValue(true)

    expect(parseProfileSignaturePolicy("classical")).toBe("classical")
    expect(parseProfileSignaturePolicy(" dual ")).toBe("dual")
  })

  it.each(["", "Dual", "pq", "post-quantum", "off", "true"])(
    "any other value is a configuration error (%j)",
    (raw) => {
      expect(() => parseProfileSignaturePolicy(raw)).toThrow(
        ProfileSignatureConfigurationError
      )
      expect(() =>
        loadProfileSignatureVerifierFromEnv({ MYC_PROFILE_SIGNATURE_POLICY: raw })
      ).toThrow(/MYC_PROFILE_SIGNATURE_POLICY must be classical or dual/)
    }
  )
})

describe("policy dual on a runtime with ML-DSA-65", () => {
  it("configures a verifier that requires the post-quantum signature", () => {
    vi.mocked(runtimeVerifiesMlDsa65).mockReturnValue(true)
    const verifier = loadProfileSignatureVerifierFromEnv({
      ...ENABLED,
      MYC_PROFILE_SIGNATURE_POLICY: "dual",
    })

    expect(verifier?.policy).toBe("dual")
    expect(verifier?.requiresPostQuantumSignature).toBe(true)
  })
})

describe("policy dual on a runtime without ML-DSA-65", () => {
  it("is a configuration error at start, never a fallback to classical", () => {
    vi.mocked(runtimeVerifiesMlDsa65).mockReturnValue(false)

    expect(() => parseProfileSignaturePolicy("dual")).toThrow(/Node\.js >= 24\.6\.0/)
    for (const env of [
      { MYC_PROFILE_SIGNATURE_POLICY: "dual" },
      { ...ENABLED, MYC_PROFILE_SIGNATURE_POLICY: "dual" },
    ]) {
      expect(() => loadProfileSignatureVerifierFromEnv(env)).toThrow(
        ProfileSignatureConfigurationError
      )
    }
    expect(
      () => new JwksProfileSignatureVerifier(store(), 60, TEST_AUDIENCE, "dual")
    ).toThrow(ProfileSignatureConfigurationError)
    expect(
      () => new ProfileSignatureVerifier(new TrustedProfileKeys(), 60, undefined, "dual")
    ).toThrow(ProfileSignatureConfigurationError)
  })

  it("keeps the classical policy working", () => {
    vi.mocked(runtimeVerifiesMlDsa65).mockReturnValue(false)

    const verifier = loadProfileSignatureVerifierFromEnv({
      ...ENABLED,
      MYC_PROFILE_SIGNATURE_POLICY: "classical",
    })

    expect(verifier?.requiresPostQuantumSignature).toBe(false)
  })
})
