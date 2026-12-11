/**
 * Pure Web Crypto utilities (zero Node/external dependencies):
 * - SHA-256 & HMAC-SHA-256 with constant-time comparison
 * - Detached Ed25519 signing/verification matching Go agent-bus internal/updater/keys.go
 * - RS256 JWT generation for GitHub App authentication
 */

const textEncoder = new TextEncoder();

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function fromHex(hex: string): Uint8Array | null {
  const clean = hex.trim().toLowerCase();
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    return null;
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function fromBase64(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function toArrayBufferView(data: Uint8Array | string): Uint8Array<ArrayBuffer> {
  if (typeof data === 'string') {
    return textEncoder.encode(data);
  }
  const copy = new Uint8Array(new ArrayBuffer(data.byteLength));
  copy.set(data);
  return copy;
}

export function decodePemBlock(pem: string): Uint8Array<ArrayBuffer> {
  const stripped = pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '');
  if (!stripped) {
    throw new Error('Empty PEM block');
  }
  return toArrayBufferView(fromBase64(stripped));
}

export async function sha256Bytes(data: Uint8Array | string): Promise<Uint8Array<ArrayBuffer>> {
  const raw = toArrayBufferView(data);
  const buf = await crypto.subtle.digest('SHA-256', raw);
  return new Uint8Array(buf);
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return toHex(await sha256Bytes(data));
}

export function randomTokenHex(byteLen = 32): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

/**
 * Constant-time equality over arbitrary strings by comparing their HMAC-SHA-256
 * digests under a fresh per-call random key (works identically in workerd & Node).
 */
export async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const keyBytes = new Uint8Array(32);
  crypto.getRandomValues(keyBytes);
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const [sigA, sigB] = await Promise.all([
    crypto.subtle.sign('HMAC', key, textEncoder.encode(a)),
    crypto.subtle.sign('HMAC', key, textEncoder.encode(b)),
  ]);
  const bytesA = new Uint8Array(sigA);
  const bytesB = new Uint8Array(sigB);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i]! ^ bytesB[i]!;
  }
  return diff === 0 && a.length === b.length;
}

export async function hmacSha256Hex(secret: string, payload: Uint8Array | string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const raw = toArrayBufferView(payload);
  const sig = await crypto.subtle.sign('HMAC', key, raw);
  return toHex(new Uint8Array(sig));
}

export async function verifyGitHubWebhookSignature(
  secret: string,
  rawBody: Uint8Array,
  signatureHeader: string | null,
): Promise<boolean> {
  if (!secret || !signatureHeader || !signatureHeader.startsWith('sha256=')) {
    return false;
  }
  const expected = `sha256=${await hmacSha256Hex(secret, rawBody)}`;
  return timingSafeEqualStrings(expected, signatureHeader.trim().toLowerCase());
}

/**
 * Signs raw message bytes with a PKCS#8 Ed25519 private key PEM and returns
 * a standard base64 64-byte detached signature accepted by Go's VerifyDetachedEd25519.
 */
export async function signEd25519Detached(
  message: Uint8Array | string,
  pkcs8Pem: string,
): Promise<string> {
  const keyData = decodePemBlock(pkcs8Pem);
  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    keyData,
    { name: 'Ed25519' },
    false,
    ['sign'],
  );
  const payload = toArrayBufferView(message);
  const sigBuf = await crypto.subtle.sign('Ed25519', privateKey, payload);
  return toBase64(new Uint8Array(sigBuf));
}

/**
 * Verifies a detached Ed25519 signature (base64 or hex) against an SPKI PEM public key.
 */
export async function verifyEd25519Detached(
  message: Uint8Array | string,
  signatureText: string,
  spkiPem: string,
): Promise<boolean> {
  try {
    const trimmed = signatureText.trim();
    if (!trimmed) return false;
    let sigBytes: Uint8Array<ArrayBuffer>;
    if (trimmed.length === 128 && /^[0-9a-fA-F]+$/.test(trimmed)) {
      const parsed = fromHex(trimmed);
      if (!parsed) return false;
      sigBytes = toArrayBufferView(parsed);
    } else {
      sigBytes = toArrayBufferView(fromBase64(trimmed));
    }
    if (sigBytes.length !== 64) return false;
    const keyData = decodePemBlock(spkiPem);
    const publicKey = await crypto.subtle.importKey(
      'spki',
      keyData,
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    const payload = toArrayBufferView(message);
    return await crypto.subtle.verify('Ed25519', publicKey, sigBytes, payload);
  } catch {
    return false;
  }
}

/**
 * Creates a short-lived RS256 JWT for GitHub App authentication (valid 9 minutes).
 * Accepts a PKCS#8 PEM-encoded RSA private key.
 */
export async function signGitHubAppJwt(appId: string, pkcs8RsaPem: string, nowSec?: number): Promise<string> {
  const now = nowSec ?? Math.floor(Date.now() / 1000);
  const header = toBase64Url(textEncoder.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const payload = toBase64Url(
    textEncoder.encode(
      JSON.stringify({
        iat: now - 60,
        exp: now + 540,
        iss: appId,
      }),
    ),
  );
  const signingInput = `${header}.${payload}`;
  const keyData = decodePemBlock(pkcs8RsaPem);
  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    keyData,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', privateKey, textEncoder.encode(signingInput));
  return `${signingInput}.${toBase64Url(new Uint8Array(sig))}`;
}
