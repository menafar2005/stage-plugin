// AES-256-GCM for installation API keys and launch signing secrets.
// Output: base64(iv[12] || ciphertext). A fresh random IV per call.
const encoder = new TextEncoder();
export const launchSecretContext = (kind: string) => `stage-plugin:launch-signing-secret:${kind}`;

function key(base64Key: string): Promise<CryptoKey> {
  const raw = Uint8Array.from(atob(base64Key), (c) => c.charCodeAt(0));
  if (raw.length !== 32) throw new Error("ENCRYPTION_KEY must be 32 bytes (base64)");
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function encryptSecret(base64Key: string, plain: string, context?: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const algorithm = { name: "AES-GCM", iv, additionalData: context === undefined ? undefined : encoder.encode(context) };
  const ct = new Uint8Array(await crypto.subtle.encrypt(algorithm, await key(base64Key), encoder.encode(plain)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return btoa(String.fromCharCode(...out));
}

export async function decryptSecret(base64Key: string, packed: string, context?: string): Promise<string> {
  const bytes = Uint8Array.from(atob(packed), (c) => c.charCodeAt(0));
  const algorithm = { name: "AES-GCM", iv: bytes.slice(0, 12), additionalData: context === undefined ? undefined : encoder.encode(context) };
  const pt = await crypto.subtle.decrypt(algorithm, await key(base64Key), bytes.slice(12));
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(pt);
}
