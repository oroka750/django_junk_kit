export function base64URLStringToBytes(
  base64URLString: string
): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(base64URLString)) {
    throw new Error("Malformed Base64URL")
  }

  if (base64URLString.length % 4 === 1) {
    throw new Error("Malformed Base64URL")
  }

  const base64 = base64URLString
    .replace(/-/g, "+")
    .replace(/_/g, "/")

  const padLength = (4 - (base64.length % 4)) % 4
  const padded = base64 + "=".repeat(padLength)

  let binary: string

  try {
    binary = atob(padded)
  } catch {
    throw new Error("Malformed Base64URL")
  }

  const bytes = new Uint8Array(binary.length)

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }

  // Reject non-canonical encodings.
  if (bytesToBase64URLString(bytes) !== base64URLString) {
    throw new Error("Malformed Base64URL")
  }

  return bytes
}

export function bytesToBase64URLString(
  bytes: Uint8Array
): string {
  let str = ""

  for (const byte of bytes) {
    str += String.fromCharCode(byte)
  }

  return btoa(str)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")
}
