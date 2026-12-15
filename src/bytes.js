export function utf8ByteLength(value) {
  return new TextEncoder().encode(value).byteLength;
}

export function decodeBase64(value) {
  if (typeof Buffer !== 'undefined') {
    return Uint8Array.from(Buffer.from(value, 'base64'));
  }
  if (typeof atob === 'function') {
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  }
  throw new Error('No Base64 decoder is available');
}

// Caller verifies that the input contains complete byte pairs, optionally prefixed by %.
export function decodeHex(value, percent = false) {
  const stride = percent ? 3 : 2;
  const bytes = new Uint8Array(value.length / stride);
  for (let i = 0; i < bytes.length; i++) {
    const end = (i + 1) * stride;
    bytes[i] = Number.parseInt(value.slice(end - 2, end), 16);
  }
  return bytes;
}
