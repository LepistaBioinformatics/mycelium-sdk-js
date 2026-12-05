# mycelium-sdk-js

Mycelium SDK for Node.js/TypeScript backends — decode the `x-mycelium-profile` header
injected by the Mycelium API Gateway and enforce tenant/account/role authorization with a
fluent, typed API.

Mirrors [`mycelium-sdk-py`](https://github.com/LepistaBioinformatics/mycelium-sdk-py) for
Python backends, with full parity against the gateway's Rust `core::Profile` (including
`permitFlags`/`denyFlags`, typed `AccountMetaKey`, and the tenant-wide/admin methods the
Python SDK doesn't expose).

## Requirements

- Node.js **>= 23.8.0** (needed for `node:zlib`'s native `zstdDecompressSync`/
  `zstdCompressSync` — the SDK has zero third-party zstd dependency)
- Node.js **>= 24.6.0** (with OpenSSL >= 3.5, the one bundled by the official
  builds) only for the post-quantum policy `MYC_PROFILE_SIGNATURE_POLICY=dual`,
  which verifies ML-DSA-65 with `node:crypto`. Everything else, including the
  default `classical` policy, keeps working on 23.8.0. See
  [Post-quantum signature](#post-quantum-signature-policy-dual).

## Install

```bash
# Core only (framework-agnostic)
yarn add @lepistabioinformatics/mycelium-sdk

# With an Express adapter
yarn add @lepistabioinformatics/mycelium-sdk express

# With a Fastify adapter
yarn add @lepistabioinformatics/mycelium-sdk fastify
```

`express`/`fastify` are optional peer dependencies — the core package has no required
framework dependency. Import the adapter you need from its subpath:
`@lepistabioinformatics/mycelium-sdk/express` or `@lepistabioinformatics/mycelium-sdk/fastify`.

## Core usage

```ts
import { decodeAndDecompressProfileFromBase64 } from "@lepistabioinformatics/mycelium-sdk"

const profile = decodeAndDecompressProfileFromBase64(headerValue)

const relatedAccounts = profile
  .withReadAccess()
  .onTenant(tenantId)
  .withRoles(["admin"])
  .onAccount(accountId)
  .getRelatedAccountOrError()
```

`decodeAndDecompressProfileFromBase64` throws `ProfileDecodingError` on any failure
(invalid base64, invalid zstd, invalid JSON, or schema validation failure). Prefer the
non-throwing variant if you'd rather branch on a result:

```ts
import { safeDecodeAndDecompressProfileFromBase64 } from "@lepistabioinformatics/mycelium-sdk"

const result = safeDecodeAndDecompressProfileFromBase64(headerValue)
if (!result.success) {
  console.error(result.error.message)
} else {
  const profile = result.profile
}
```

### Federated grants

When the gateway federates with peer instances, the profile may carry an optional
`federatedResources` array: grants the subject holds on a peer, each a licensed
resource plus the `issuer` (the peer instance id). Every filter above works on the
local `licensedResources` only; opt in explicitly:

- `withFederated()` — adds every federated grant (any issuer) to the local ones.
- `fromIssuer(issuerId)` — keeps only the grants asserted by that issuer, dropping
  the local ones.

Both must come first in a chain: called after any other filter they yield no
licensed resources, so they can never widen an already narrowed chain.

```ts
profile.withFederated().withRoles(["admin"]).getRelatedAccountOrError()
profile.fromIssuer(peerInstanceId).withRoles(["admin"]).getIdsOrError()
```

## Express usage

```ts
import express from "express"
import { profileMiddleware } from "@lepistabioinformatics/mycelium-sdk/express"

const app = express()
app.use(profileMiddleware())

app.get("/whoami", (req, res) => {
  res.json({ accId: req.profile?.accId ?? null })
})
```

`req.profile` is `Profile | undefined` in development (missing/invalid headers resolve to
`undefined` instead of failing the request) and always a valid `Profile` in production
(missing header → `403`, invalid header → `401`). Use `getProfileFromHeaderRequired()` as
route-level middleware when a route must always have a valid profile, regardless of
environment:

```ts
import { getProfileFromHeaderRequired } from "@lepistabioinformatics/mycelium-sdk/express"

app.get("/admin", getProfileFromHeaderRequired(), (req, res) => {
  res.json({ accId: req.profile!.accId })
})
```

## Fastify usage

```ts
import Fastify from "fastify"
import { fastifyProfilePlugin } from "@lepistabioinformatics/mycelium-sdk/fastify"

const app = Fastify()
await app.register(fastifyProfilePlugin)

app.get("/whoami", async (request) => ({
  accId: request.profile?.accId ?? null,
}))
```

Same environment-gated behavior as the Express adapter (`request.profile` is
`Profile | undefined`, with the same 403/401/500 status codes in production).

## Profile signature verification (opt-in)

When the gateway is configured with `[core.profileSigning]`, it adds
`x-mycelium-profile-signature` to every request that carries
`x-mycelium-profile`: a compact JWS (`alg: EdDSA`, `kid: <key version>`) over
`{iat, ph, aud}`, where `ph` is the SHA-256 of the exact profile header and
`aud` the downstream service name. The gateway publishes its public keys as a
JWKS at `/.well-known/mycelium-profile-jwks.json`; this SDK downloads them
(Node's built-in `fetch`), caches them and verifies every signature locally.

> **Rollout order is mandatory.** Confirm the gateway in front of this service
> is already signing **before** setting `MYCELIUM_JWKS_URL` here. A service
> that verifies behind a gateway that does not sign rejects every request
> (403). To roll back, unset `MYCELIUM_JWKS_URL` here first, then disable
> signing in the gateway.

Point the SDK at the gateway JWKS before creating the middleware or
registering the plugin:

```bash
export MYCELIUM_JWKS_URL="https://gateway.internal/.well-known/mycelium-profile-jwks.json"
export MYC_PROFILE_SIGNATURE_AUDIENCE=billing-api   # required: this service's name in the gateway
export MYC_PROFILE_SIGNATURE_TOLERANCE_SECONDS=60   # optional, default 60, at most 300
export MYC_PROFILE_SIGNATURE_POLICY=classical       # optional: classical (default) or dual
# export MYCELIUM_JWKS_ALLOW_INSECURE_HTTP=true     # local development only (http:// URL)
```

`MYCELIUM_JWKS_URL` accepts either the complete endpoint (as above) or just
the gateway address, to which `/.well-known/mycelium-profile-jwks.json` is
appended: `mycelium.example.com` or `https://mycelium.example.com/prod` (a
path prefix is kept). `https://` is assumed when no scheme is given. A gateway
address must not carry a query or fragment.

The environment is read when `profileMiddleware()` /
`getProfileFromHeaderRequired()` are called or `fastifyProfilePlugin` is
registered. The verifier it configures is created once per process and shared
by every later call (one key cache, even with a middleware per route). Invalid configuration (non-`https` URL without the development
switch, URL with credentials, missing audience, invalid tolerance, a policy
other than `classical`/`dual`, or `dual` on a Node.js without ML-DSA-65) throws
`ProfileSignatureConfigurationError` there, so the application does not
start. Load `.env` files before that point.

**When the keys are downloaded:** on the first signed request, in both
Express and Fastify. Requests only reach this service through the gateway, so
when one arrives the gateway (and its JWKS) is up: the service never depends
on the gateway to start, and the two can be started in any order. Until the
keys are downloaded, requests fail closed (403) and the download is retried at
most every 5 seconds.

To download the keys at startup instead (and refuse to start when the
gateway keys cannot be fetched), prepare the verifier yourself and pass it in
(`fastifyProfilePlugin` takes the same `signatureVerifier` option):

```ts
import { prepareProfileSignatureVerifier } from "@lepistabioinformatics/mycelium-sdk"

// validates the settings and downloads the JWKS; rejects with
// ProfileJwksFetchError when the keys cannot be downloaded
const signatureVerifier = await prepareProfileSignatureVerifier()
app.use(profileMiddleware({ signatureVerifier }))
```

With verification enabled, the Express middlewares and the Fastify plugin
verify before decoding and answer **403** `Unable to verify Mycelium profile`
on signature rejection, in every environment (the development leniency never
applies). Duplicate headers are rejected. `next()` / the route handler only
run after the signature is accepted. Unexpected internal failures return generic
500 without invoking the handler. Without `MYCELIUM_JWKS_URL` nothing changes,
except that a signed profile logs one `console.warn` per process
(`MYCELIUM_JWKS_URL` is not set, so nothing is verified). Tolerance must be an
integer between 1 and 300 seconds (it is the replay window of a signature);
any other value is a configuration error.

Key handling follows the gateway contract (`jwks-vectors.json`):

- the set is cached for the `max-age` sent by the gateway (bounded to
  1 minute..1 day, 12 hours when absent), then refreshed;
- a signature with an unknown `kid` triggers one refetch, at most every
  30 seconds and shared by concurrent requests, so gateway key rotation needs
  no change or restart here;
- if a refresh fails, the last valid set is kept and the failure is logged
  (`console.warn`, prefixed `[mycelium-sdk]`); a set that expired more than
  1 day ago is no longer trusted, so requests fail closed (403) until a
  refresh succeeds;
- requests never wait for a refresh another request already started while
  keys are cached;
- the fetch is bounded (5 seconds, 64 KiB, redirects never followed);
- one `kid` names up to two keys, told apart by algorithm: Ed25519
  (`kty: OKP`, `crv: Ed25519`) and ML-DSA-65 (RFC 9964: `kty: AKP`,
  `alg: ML-DSA-65`, `pub` = the raw 1952-byte key);
- each entry is read strictly, and an entry that is not exactly one of the two
  forms (private material, another key type or parameter set, a wrong key
  length, a non-canonical `kid`, a `use` other than `sig`) is **skipped**, so
  the gateway can publish key types this SDK does not know yet. A `kid` listed
  twice for the same algorithm is trusted for neither. The document is refused
  as a whole only when it is not a key set or no usable key is left. (Before
  3.0.0 a single bad entry refused the whole document, so older SDKs refuse
  the JWKS of a gateway that signs twice.)

The JWKS URL comes only from configuration, never from a request.

```ts
app.use(
  profileMiddleware({
    // optional: observe rejections (log-safe reason, never the token)
    onSignatureRejected: (reason) => logger.warn({ reason }, "profile rejected"),
  })
)
```

Custom integrations can use the verifier directly. It is asynchronous: always
`await` it. `decodeAndDecompressProfileFromBase64` does **not** verify:

```ts
import { prepareProfileSignatureVerifier } from "@lepistabioinformatics/mycelium-sdk"

const verifier = await prepareProfileSignatureVerifier() // once, at startup
if (!verifier) throw new Error("Profile verification must be configured for this service")
const profile = await verifier.verifyAndDecode({
  profile: profileHeader, // x-mycelium-profile
  signature: signatureHeader, // x-mycelium-profile-signature
  // x-mycelium-profile-signature-pq; only read under the `dual` policy
  postQuantumSignature: verifier.requiresPostQuantumSignature
    ? postQuantumSignatureHeader
    : undefined,
})
```

### Post-quantum signature (policy `dual`)

A gateway configured with `postQuantumSignatures = "dual"` signs every
profile twice and adds a second header, `x-mycelium-profile-signature-pq`: a
compact JWS with `alg: ML-DSA-65` (FIPS 204, pure, empty context) over the
same `{iat, ph, aud}` claims, with the key version as `kid`. Its ML-DSA-65
public keys are published in the same JWKS, next to the Ed25519 key of each
`kid`.

`MYC_PROFILE_SIGNATURE_POLICY` decides what this service requires:

| Policy | Behavior |
|---|---|
| `classical` (default) | Requires the Ed25519 signature, exactly as before. The `-pq` header is **never read**: absent, garbage or duplicated, it cannot refuse a request. |
| `dual` | Requires **both** signatures, each valid on its own. The Ed25519 header is verified first and its reason wins; then the `-pq` header is verified by the same rules (its own algorithm, the ML-DSA-65 key of its `kid`, at most 8192 bytes). Absent or empty → `missing_post_quantum_signature`; repeated → `duplicate_header`. The two `kid`s need not be equal. |

The value is trimmed; any other value is a configuration error
(`ProfileSignatureConfigurationError`), never a silent default. Each header
accepts one algorithm only, so one signature can never stand in for the other.
Under `dual`, an unknown `kid` in the `-pq` header also triggers the JWKS
refetch described above.

**Runtime.** ML-DSA-65 is verified with `node:crypto` only (no extra
dependency), which needs Node.js >= 24.6.0 built with OpenSSL >= 3.5. The SDK
probes the runtime instead of trusting the version number. `dual` on a runtime
without ML-DSA-65 is a configuration error when the middleware is created or
the plugin registered — it never falls back to `classical`. `engines` stays at
`>=23.8.0` because the `classical` policy needs nothing newer.
`runtimeVerifiesMlDsa65()` exposes the probe.

> **Upgrade order.**
> 1. Upgrade every downstream service to this SDK (>= 3.0.0) and keep the
>    default `classical` policy. Older SDKs refuse the JWKS a dual gateway
>    publishes.
> 2. Switch the gateway to `postQuantumSignatures = "dual"`.
> 3. Set `MYC_PROFILE_SIGNATURE_POLICY=dual` in each service (on Node.js >=
>    24.6.0).
>
> To roll back, undo the steps in reverse order.

Diagnostic callbacks may return a promise. The SDK awaits it and contains both
synchronous exceptions and promise rejections, returning generic 500 without
executing the handler. Keep application callbacks bounded.

Limits (by design): a captured valid pair can be replayed to the same service
during the tolerance window; only `x-mycelium-profile` is signed. Mount the
middleware only on routes that require a profile.

Rust wire permissions `"read"` / `"write"` are accepted and normalized to the
SDK's existing numeric `Permission.READ = 0` / `Permission.WRITE = 1` API.
The optional Rust `verboseStatus: null` is accepted without weakening enum checks.

## Error handling

All SDK errors extend `MyceliumError` (`message`, `code`, `expTrue`), except
`ProfileJwksFetchError` (a plain `Error`, raised when the gateway JWKS cannot be
downloaded):

| Error | Code | Thrown by |
|---|---|---|
| `ProfileSignatureError` | `MYC_PROFILE_SIGNATURE_INVALID` | `verifyProfileSignature` / `verifyAndDecodeProfile` (carries a log-safe `reason`) |
| `ProfileSignatureConfigurationError` | `MYC_PROFILE_SIGNATURE_CONFIG_INVALID` | Invalid `MYCELIUM_JWKS_*` / `MYC_PROFILE_SIGNATURE_*` setting, policy `dual` on a Node.js without ML-DSA-65, or a JWKS with no usable key |
| `ProfileDecodingError` | `MYC00020` | `decodeAndDecompressProfileFromBase64` on any decode/validation failure |
| `InsufficientLicensesError` | `MYC00019` | `getRelatedAccountOrError()` when licensed resources are present but empty |
| `InsufficientPrivilegesError` | `MYC00019` | Any fluent method that requires a privilege the profile lacks (carries `filteringState` for debugging) |

## License

Apache-2.0
