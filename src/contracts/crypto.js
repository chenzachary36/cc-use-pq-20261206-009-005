import { createHash, createHmac, createCipheriv, createDecipheriv, randomBytes,
  createPublicKey, sign, verify, timingSafeEqual } from 'node:crypto';
import { requireThat } from './errors.js';

export function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') return '{' + Object.keys(value).sort().map(
    key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  const serialized = JSON.stringify(value);
  requireThat(serialized !== undefined && (typeof value !== 'number' || Number.isSafeInteger(value)),
    422, 'CANONICAL_VALUE_INVALID');
  return serialized;
}

export const hash = input => createHash('sha256').update(input).digest('hex');
export const hashObject = input => hash(canonical(input));
export const randomId = () => randomBytes(32).toString('hex');

export function decode(value, max) {
  requireThat(typeof value === 'string' && value.length <= Math.ceil(max * 4 / 3) &&
    /^[A-Za-z0-9_-]+$/.test(value), 422, 'ENCODING_INVALID');
  const bytes = Buffer.from(value, 'base64url');
  requireThat(bytes.length <= max && bytes.toString('base64url') === value, 422, 'ENCODING_INVALID');
  return bytes;
}

export function publicKey(value) {
  const bytes = decode(value, 64);
  let key;
  try {
    key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  } catch {
    requireThat(false, 422, 'KEY_INVALID');
  }
  requireThat(key.asymmetricKeyType === 'ed25519' &&
    key.export({ format: 'der', type: 'spki' }).equals(bytes), 422, 'KEY_INVALID');
  return key;
}

function signedBytes(scope, value) {
  return Buffer.from('service-disclosure/v1/' + scope + '\n' + canonical(value));
}

export function signature(key, scope, body) {
  return sign(null, signedBytes(scope, body), key).toString('base64url');
}

export function verifySignature(encodedKey, scope, body, signed) {
  const sig = decode(signed, 64);
  requireThat(sig.length === 64 && verify(null, signedBytes(scope, body),
    publicKey(encodedKey), sig), 403, 'SIGNATURE_INVALID');
}

export function encryptionKey(input) {
  const key = decode(input, 32);
  requireThat(key.length === 32, 500, 'MASTER_KEY_INVALID');
  return key;
}

export function hmac(key, label, value) {
  return createHmac('sha256', key).update(label + '\n' + canonical(value)).digest('hex');
}

export function sameDigest(a, b) {
  return typeof a === 'string' && typeof b === 'string' && a.length === b.length &&
    timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export function seal(key, scope, value) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(scope));
  const ciphertext = Buffer.concat([cipher.update(canonical(value), 'utf8'), cipher.final()]);
  return Buffer.concat([nonce, cipher.getAuthTag(), ciphertext]).toString('base64url');
}

export function unseal(key, scope, value) {
  try {
    const bytes = Buffer.from(value, 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12));
    decipher.setAAD(Buffer.from(scope));
    decipher.setAuthTag(bytes.subarray(12, 28));
    const plaintext = Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]);
    return JSON.parse(plaintext.toString('utf8'));
  } catch {
    requireThat(false, 500, 'STORED_CONTENT_UNVERIFIED');
  }
}
