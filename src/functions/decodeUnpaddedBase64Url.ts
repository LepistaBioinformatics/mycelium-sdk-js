const BASE64URL = /^[A-Za-z0-9_-]*$/

/**
 * Decode strict Base64URL: URL-safe alphabet, no padding, canonical trailing
 * bits. `undefined` for anything else (Node's own decoder is lenient).
 */
export function decodeUnpaddedBase64Url(encoded: string): Buffer | undefined {
  if (!BASE64URL.test(encoded)) return undefined

  const decoded = Buffer.from(encoded, "base64url")
  return decoded.toString("base64url") === encoded ? decoded : undefined
}
