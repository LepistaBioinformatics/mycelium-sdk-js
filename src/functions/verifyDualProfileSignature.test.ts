import { createHash } from "node:crypto"
import { existsSync, readFileSync } from "node:fs"
import { describe, expect, it } from "vitest"
import { ProfileSignatureError } from "../errors.js"
import type { ProfileJwksFetcher } from "../jwks/fetchProfileJwks.js"
import { JwksProfileSignatureVerifier } from "../jwks/jwksProfileSignatureVerifier.js"
import { parseProfileJwks } from "../jwks/parseProfileJwks.js"
import { ProfileKeyStore } from "../jwks/profileKeyStore.js"
import { runtimeVerifiesMlDsa65 } from "../mlDsaRuntimeSupport.js"
import { ProfileSignatureVerifier } from "../profileSignatureVerifier.js"
import {
  DEFAULT_PROFILE_KEY,
  DEFAULT_PROFILE_SIGNATURE_KEY,
  DEFAULT_PROFILE_SIGNATURE_PQ_KEY,
  MAX_PROFILE_SIGNATURE_BYTES,
  MAX_PROFILE_SIGNATURE_PQ_BYTES,
  PROFILE_SIGNATURE_POLICY_ENV,
} from "../settings.js"
import type { SignedProfileHeaders } from "../signedProfileHeaders.js"
import {
  DUAL_CONTRACT,
  DUAL_CONTRACT_FILE,
  GATEWAY_DUAL_CONTRACT_FILE,
  dualKeySetNamed,
  dualVectorNamed,
  type DualContractVector,
} from "../testdata/profileSignatureContract.js"
import { verifyAndDecodeProfile } from "./verifyProfileSignature.js"

/** Vectors of the `dual` policy need ML-DSA-65 in this Node.js runtime. */
const RUNNABLE = DUAL_CONTRACT.vectors.filter(
  (vector) => vector.policy === "classical" || runtimeVerifiesMlDsa65()
)

function headersOf(vector: DualContractVector): SignedProfileHeaders {
  return {
    profile: vector.profileHeader,
    signature: vector.signature,
    postQuantumSignature: vector.postQuantumSignature ?? undefined,
  }
}

async function reasonOf(verification: Promise<unknown>): Promise<string> {
  try {
    await verification
    return "valid"
  } catch (error) {
    if (error instanceof ProfileSignatureError) return error.reason
    throw error
  }
}

function outcomeOf(vector: DualContractVector): Promise<string> {
  const verifier = new ProfileSignatureVerifier(
    parseProfileJwks(dualKeySetNamed(vector.keySet)),
    vector.toleranceSeconds,
    vector.expectedAudience ?? undefined,
    vector.policy
  )

  return reasonOf(
    verifyAndDecodeProfile(headersOf(vector), verifier, vector.nowSeconds)
  )
}

/** The same vector through the JWKS-backed verifier a service runs. */
function jwksOutcomeOf(vector: DualContractVector): Promise<string> {
  const fetcher: ProfileJwksFetcher = async () => ({
    keys: parseProfileJwks(dualKeySetNamed(vector.keySet)),
    maxAgeSeconds: 600,
  })
  const verifier = new JwksProfileSignatureVerifier(
    new ProfileKeyStore(new URL("https://gateway.test/jwks.json"), fetcher, 30),
    vector.toleranceSeconds,
    vector.expectedAudience ?? "billing-api",
    vector.policy
  )

  return reasonOf(verifier.verifyAndDecode(headersOf(vector), vector.nowSeconds))
}

describe("dual profile signature contract (gateway → JS)", () => {
  it.each(RUNNABLE.map((vector) => [vector.name, vector] as const))(
    "%s",
    async (_name, vector) => {
      expect(await outcomeOf(vector)).toBe(vector.expected)
    }
  )

  it.each(
    RUNNABLE.filter((vector) => vector.expectedAudience !== null).map(
      (vector) => [vector.name, vector] as const
    )
  )("%s (JWKS-backed verifier)", async (_name, vector) => {
    expect(await jwksOutcomeOf(vector)).toBe(vector.expected)
  })

  it("covers both policies and the post-quantum reasons", () => {
    const policies = new Set(DUAL_CONTRACT.vectors.map((vector) => vector.policy))
    const reasons = new Set(DUAL_CONTRACT.vectors.map((vector) => vector.expected))

    expect([...policies].sort()).toEqual(["classical", "dual"])
    for (const reason of [
      "valid",
      "missing_signature",
      "missing_post_quantum_signature",
      "malformed_signature",
      "unsupported_algorithm",
      "unknown_key",
      "invalid_signature",
      "invalid_claims",
      "timestamp_out_of_tolerance",
      "profile_hash_mismatch",
      "audience_mismatch",
    ]) {
      expect(reasons.has(reason)).toBe(true)
    }
  })

  it("SDK constants match the gateway contract", () => {
    expect(DUAL_CONTRACT.contract).toMatchObject({
      algorithm: "EdDSA",
      postQuantumAlgorithm: "ML-DSA-65",
      defaultPolicy: "classical",
      policies: ["classical", "dual"],
      policyVariable: PROFILE_SIGNATURE_POLICY_ENV,
      profileHeader: DEFAULT_PROFILE_KEY,
      signatureHeader: DEFAULT_PROFILE_SIGNATURE_KEY,
      postQuantumSignatureHeader: DEFAULT_PROFILE_SIGNATURE_PQ_KEY,
      maxSignatureBytes: MAX_PROFILE_SIGNATURE_BYTES,
      maxPostQuantumSignatureBytes: MAX_PROFILE_SIGNATURE_PQ_BYTES,
    })
  })

  it.skipIf(!existsSync(GATEWAY_DUAL_CONTRACT_FILE))(
    "local copy is byte-identical to the gateway output",
    () => {
      const digest = (path: string) =>
        createHash("sha256")
          .update(readFileSync(path, "utf8").replace(/\r\n/g, "\n"))
          .digest("hex")

      expect(digest(DUAL_CONTRACT_FILE)).toBe(digest(GATEWAY_DUAL_CONTRACT_FILE))
    }
  )
})

describe.skipIf(!runtimeVerifiesMlDsa65())("post-quantum signature header", () => {
  const valid = dualVectorNamed("valid_dual")

  function dualVerifier(keySet = "dual") {
    return new ProfileSignatureVerifier(
      parseProfileJwks(dualKeySetNamed(keySet)),
      valid.toleranceSeconds,
      valid.expectedAudience ?? undefined,
      "dual"
    )
  }

  function withPostQuantum(postQuantumSignature: string) {
    return reasonOf(
      verifyAndDecodeProfile(
        { ...headersOf(valid), postQuantumSignature },
        dualVerifier(),
        valid.nowSeconds
      )
    )
  }

  it("never accepts the Ed25519 token in the post-quantum header", async () => {
    expect(await withPostQuantum(valid.signature)).toBe("unsupported_algorithm")
  })

  it("never accepts the ML-DSA-65 token in the classical header", async () => {
    const reason = await reasonOf(
      verifyAndDecodeProfile(
        { ...headersOf(valid), signature: valid.postQuantumSignature! },
        dualVerifier(),
        valid.nowSeconds
      )
    )

    expect(reason).toBe("malformed_signature")
  })

  it.each([
    ["padded signature", (token: string) => `${token}=`],
    ["standard alphabet in the payload", (token: string) => token.replace(/\.(.)/, ".+")],
  ])("refuses a segment that is not unpadded Base64URL: %s", async (_name, corrupt) => {
    expect(await withPostQuantum(corrupt(valid.postQuantumSignature!))).toBe(
      "malformed_signature"
    )
  })

  it("refuses a truncated signature as invalid", async () => {
    const [header, payload] = valid.postQuantumSignature!.split(".")

    expect(await withPostQuantum(`${header}.${payload}.AAAA`)).toBe(
      "invalid_signature"
    )
  })
})
