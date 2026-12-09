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
