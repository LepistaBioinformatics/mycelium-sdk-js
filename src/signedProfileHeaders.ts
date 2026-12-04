/**
 * The headers of one request that carry a profile and its signatures.
 *
 * `postQuantumSignature` is the value of `x-mycelium-profile-signature-pq`,
 * when the request has one. Whether it is required is the verifier's policy,
 * never the request's choice.
 */
export interface SignedProfileHeaders {
  readonly profile: string
  readonly signature: string
  readonly postQuantumSignature?: string
}
