/**
 * Zero-server authenticated encryption for Secret Santa reveal links.
 *
 * Format of URL fragment:
 *   #s1-<base64url(version[1] || key[32] || iv[12] || ciphertext+tag)>
 *
 * - Algorithm: AES-256-GCM (Web Crypto API, 128-bit authentication tag)
 * - Key: 256-bit cryptographically random per-link key
 * - IV: 96-bit cryptographically random nonce
 * - Transport: Stored strictly in the URL fragment (#...), which browsers
 *   never transmit in HTTP requests to servers, proxies, or GitHub Pages logs.
 */

export const LINK_PREFIX = 's1-';
const FORMAT_VERSION = 1;
const KEY_BYTES = 32;
const IV_BYTES = 12;
const MIN_CIPHERTEXT_BYTES = 16; // GCM auth tag alone is 16 bytes

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class LinkCryptoError extends Error {
  /**
   * @param {string} message
   * @param {'INVALID_FORMAT' | 'UNSUPPORTED_VERSION' | 'DECRYPT_FAILED' | 'INVALID_PAYLOAD'} code
   */
  constructor(message, code) {
    super(message);
    this.name = 'LinkCryptoError';
    this.code = code;
  }
}

/**
 * Overwrites a Uint8Array with zeros to minimize plaintext/key lifetime in memory.
 * @param {Uint8Array | null | undefined} buffer
 */
export function wipeBytes(buffer) {
  if (buffer instanceof Uint8Array) {
    buffer.fill(0);
  }
}

/**
 * Encodes bytes to URL-safe Base64 without padding.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Decodes URL-safe Base64 (with or without padding) into bytes.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function fromBase64Url(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new LinkCryptoError('The link contains invalid characters.', 'INVALID_FORMAT');
  }
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLength = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLength);
  let binary;
  try {
    binary = atob(padded);
  } catch {
    throw new LinkCryptoError('The link could not be decoded.', 'INVALID_FORMAT');
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Compact schema keys to keep encrypted reveal links short for messaging apps:
 *   g: giver name
 *   r: receiver name
 *   h: receiver wishlist / hint (optional)
 *   e: event title (optional)
 *   b: budget (optional)
 *   d: exchange date (optional)
 *   n: event notes (optional)
 *
 * @typedef {Object} AssignmentPayload
 * @property {string} giver
 * @property {string} receiver
 * @property {string} [hint]
 * @property {string} [eventTitle]
 * @property {string} [budget]
 * @property {string} [eventDate]
 * @property {string} [eventNotes]
 */

/**
 * Encrypts a single Secret Santa assignment into a URL fragment string (including '#').
 * @param {AssignmentPayload} payload
 * @returns {Promise<string>} Fragment starting with '#s1-'
 */
export async function encryptAssignment(payload) {
  if (!payload || typeof payload.giver !== 'string' || typeof payload.receiver !== 'string') {
    throw new LinkCryptoError('Assignment must include giver and receiver names.', 'INVALID_PAYLOAD');
  }

  const compact = {
    g: payload.giver.trim(),
    r: payload.receiver.trim(),
  };
  if (payload.hint && payload.hint.trim()) compact.h = payload.hint.trim();
  if (payload.eventTitle && payload.eventTitle.trim()) compact.e = payload.eventTitle.trim();
  if (payload.budget && payload.budget.trim()) compact.b = payload.budget.trim();
  if (payload.eventDate && payload.eventDate.trim()) compact.d = payload.eventDate.trim();
  if (payload.eventNotes && payload.eventNotes.trim()) compact.n = payload.eventNotes.trim();

  const rawKey = new Uint8Array(KEY_BYTES);
  const iv = new Uint8Array(IV_BYTES);
  crypto.getRandomValues(rawKey);
  crypto.getRandomValues(iv);

  const plaintext = textEncoder.encode(JSON.stringify(compact));

  try {
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      rawKey,
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );

    const encryptedBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      cryptoKey,
      plaintext
    );

    const ciphertext = new Uint8Array(encryptedBuffer);
    const packed = new Uint8Array(1 + KEY_BYTES + IV_BYTES + ciphertext.length);
    packed[0] = FORMAT_VERSION;
    packed.set(rawKey, 1);
    packed.set(iv, 1 + KEY_BYTES);
    packed.set(ciphertext, 1 + KEY_BYTES + IV_BYTES);

    const fragment = `#${LINK_PREFIX}${toBase64Url(packed)}`;
    wipeBytes(packed);
    return fragment;
  } finally {
    wipeBytes(rawKey);
    wipeBytes(iv);
    wipeBytes(plaintext);
  }
}

/**
 * Decrypts and authenticates a URL fragment string into an AssignmentPayload.
 * @param {string} hashOrFragment
 * @returns {Promise<AssignmentPayload>}
 */
export async function decryptAssignment(hashOrFragment) {
  if (typeof hashOrFragment !== 'string') {
    throw new LinkCryptoError('Missing reveal link fragment.', 'INVALID_FORMAT');
  }

  const cleaned = hashOrFragment.startsWith('#') ? hashOrFragment.slice(1) : hashOrFragment;
  if (!cleaned.startsWith(LINK_PREFIX)) {
    throw new LinkCryptoError('Unrecognized reveal link format.', 'INVALID_FORMAT');
  }

  const encoded = cleaned.slice(LINK_PREFIX.length);
  const packed = fromBase64Url(encoded);

  const minLength = 1 + KEY_BYTES + IV_BYTES + MIN_CIPHERTEXT_BYTES;
  if (packed.length < minLength) {
    wipeBytes(packed);
    throw new LinkCryptoError('This reveal link is incomplete or truncated.', 'INVALID_FORMAT');
  }

  const version = packed[0];
  if (version !== FORMAT_VERSION) {
    wipeBytes(packed);
    throw new LinkCryptoError(
      `Unsupported link version (${version}).`,
      'UNSUPPORTED_VERSION'
    );
  }

  const rawKey = packed.slice(1, 1 + KEY_BYTES);
  const iv = packed.slice(1 + KEY_BYTES, 1 + KEY_BYTES + IV_BYTES);
  const ciphertext = packed.slice(1 + KEY_BYTES + IV_BYTES);
  wipeBytes(packed);

  let plaintextBytes = null;
  try {
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      rawKey,
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    );

    const decryptedBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      cryptoKey,
      ciphertext
    );

    plaintextBytes = new Uint8Array(decryptedBuffer);
    const parsed = JSON.parse(textDecoder.decode(plaintextBytes));

    if (!parsed || typeof parsed.g !== 'string' || typeof parsed.r !== 'string' || !parsed.g || !parsed.r) {
      throw new LinkCryptoError('The decrypted assignment is malformed.', 'INVALID_PAYLOAD');
    }

    return {
      giver: parsed.g,
      receiver: parsed.r,
      hint: typeof parsed.h === 'string' ? parsed.h : '',
      eventTitle: typeof parsed.e === 'string' ? parsed.e : '',
      budget: typeof parsed.b === 'string' ? parsed.b : '',
      eventDate: typeof parsed.d === 'string' ? parsed.d : '',
      eventNotes: typeof parsed.n === 'string' ? parsed.n : '',
    };
  } catch (err) {
    if (err instanceof LinkCryptoError) {
      throw err;
    }
    throw new LinkCryptoError(
      'Authentication failed. The link may have been truncated or modified.',
      'DECRYPT_FAILED'
    );
  } finally {
    wipeBytes(rawKey);
    wipeBytes(iv);
    wipeBytes(ciphertext);
    wipeBytes(plaintextBytes);
  }
}

/**
 * Checks whether a URL hash looks like a Secret Santa reveal fragment.
 * @param {string} hash
 * @returns {boolean}
 */
export function isRevealFragment(hash) {
  if (typeof hash !== 'string') return false;
  const cleaned = hash.startsWith('#') ? hash.slice(1) : hash;
  return cleaned.startsWith(LINK_PREFIX) && cleaned.length > LINK_PREFIX.length;
}
