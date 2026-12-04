import { describe, expect, it } from "vitest"
import {
  DEFAULT_CONNECTION_STRING_KEY,
  DEFAULT_EMAIL_KEY,
  DEFAULT_MYCELIUM_ROLE_KEY,
  DEFAULT_PROFILE_KEY,
  DEFAULT_PROFILE_SIGNATURE_KEY,
  DEFAULT_PROFILE_SIGNATURE_PQ_KEY,
  DEFAULT_REQUEST_ID_KEY,
  DEFAULT_SCOPE_KEY,
  DEFAULT_TENANT_ID_KEY,
  MAX_PROFILE_SIGNATURE_BYTES,
  MAX_PROFILE_SIGNATURE_PQ_BYTES,
  PROFILE_SIGNATURE_POLICY_ENV,
} from "./settings.js"

describe("header key constants", () => {
  it("matches the gateway's lib/http_tools/src/settings.rs values", () => {
    expect(DEFAULT_PROFILE_KEY).toBe("x-mycelium-profile")
    expect(DEFAULT_EMAIL_KEY).toBe("x-mycelium-email")
    expect(DEFAULT_SCOPE_KEY).toBe("x-mycelium-scope")
    expect(DEFAULT_MYCELIUM_ROLE_KEY).toBe("x-mycelium-role")
    expect(DEFAULT_REQUEST_ID_KEY).toBe("x-mycelium-request-id")
    expect(DEFAULT_CONNECTION_STRING_KEY).toBe("x-mycelium-connection-string")
    expect(DEFAULT_TENANT_ID_KEY).toBe("x-mycelium-tenant-id")
  })

  it("matches the gateway's profile signature settings", () => {
    expect(DEFAULT_PROFILE_SIGNATURE_KEY).toBe("x-mycelium-profile-signature")
    expect(DEFAULT_PROFILE_SIGNATURE_PQ_KEY).toBe(
      "x-mycelium-profile-signature-pq"
    )
    expect(MAX_PROFILE_SIGNATURE_BYTES).toBe(4096)
    expect(MAX_PROFILE_SIGNATURE_PQ_BYTES).toBe(8192)
    expect(PROFILE_SIGNATURE_POLICY_ENV).toBe("MYC_PROFILE_SIGNATURE_POLICY")
  })
})
