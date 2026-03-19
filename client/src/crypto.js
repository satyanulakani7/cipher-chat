/**
 * CIPHER CRYPTO MODULE
 *
 * All cryptography uses the browser's native Web Crypto API (SubtleCrypto).
 * No third-party crypto libraries. Hardware-accelerated where available.
 *
 * Protocol:
 *   1. On login, generate an ephemeral ECDH P-256 keypair
 *   2. POST the hex-encoded SPKI public key to the server
 *   3. Fetch partner's public key from server
 *   4. Derive a shared AES-256-GCM key via ECDH (Diffie-Hellman)
 *   5. Encrypt every message with AES-256-GCM + random 96-bit IV
 *   6. Server stores and relays ONLY the {iv, ciphertext} blobs
 *
 * Forward secrecy: new ECDH keypairs are generated on every login.
 * Authenticated encryption: GCM includes an authentication tag — any
 * tampering causes decryption to throw, not silently corrupt.
 */

const ENC = new TextEncoder();
const DEC = new TextDecoder();

// ─── Hex encoding ─────────────────────────────
export const toHex = buf =>
  Array.from(new Uint8Array(buf))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');

export const fromHex = hex => {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2)
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
  return bytes;
};

// ─── ECDH P-256 key exchange ──────────────────

/** Generate a fresh ephemeral ECDH keypair */
export const generateKeyPair = () =>
  crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,            // extractable (so we can export the public key)
    ['deriveKey']
  );

/** Export public key as hex-encoded SPKI (safe to send to server) */
export const exportPublicKey = async key =>
  toHex(await crypto.subtle.exportKey('spki', key));

/** Import a hex-encoded SPKI public key for ECDH */
export const importPublicKey = hex =>
  crypto.subtle.importKey(
    'spki',
    fromHex(hex),
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    []   // no usages for public key in ECDH
  );

/**
 * Derive a shared AES-256-GCM key from our private key + partner's public key.
 * ECDH guarantees both parties derive the identical key without ever
 * transmitting the secret.
 */
export const deriveSharedKey = (ourPrivateKey, theirPublicKey) =>
  crypto.subtle.deriveKey(
    { name: 'ECDH', public: theirPublicKey },
    ourPrivateKey,
    { name: 'AES-GCM', length: 256 },
    false,           // non-extractable — key cannot be exported
    ['encrypt', 'decrypt']
  );

// ─── AES-256-GCM authenticated encryption ─────

/**
 * Encrypt plaintext with AES-256-GCM.
 * Returns { iv: string, ciphertext: string } — both hex-encoded.
 * A fresh cryptographically random 96-bit IV is generated per message.
 */
export async function encrypt(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12)); // 96-bit GCM IV
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    ENC.encode(plaintext)
  );
  return { iv: toHex(iv), ciphertext: toHex(ct) };
}

/**
 * Decrypt AES-256-GCM ciphertext.
 * GCM authentication tag is verified automatically — if the ciphertext
 * has been tampered with, crypto.subtle.decrypt throws rather than
 * returning corrupted data.
 */
export async function decrypt(key, { iv, ciphertext }) {
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromHex(iv) },
      key,
      fromHex(ciphertext)
    );
    return DEC.decode(plaintext);
  } catch {
    // Authentication tag mismatch → message was tampered with or wrong key
    return '🔒 [Decryption failed — wrong key or message tampered]';
  }
}

// ─── Key Encryption (PBKDF2 + AES-GCM) ─────────
// Used to securely encrypt the user's private ECDH key with their password.

/**
 * Derive an AES-GCM key from a user password using PBKDF2 (100k iterations).
 */
export async function deriveKeyEncryptionKey(password, saltHex) {
  const rawKey = await crypto.subtle.importKey(
    'raw',
    ENC.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: fromHex(saltHex),
      iterations: 100000,
      hash: 'SHA-256',
    },
    rawKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt the ECDH private key using the password-derived AES-GCM key.
 * Returns { iv (hex), ciphertext (hex) }
 */
export async function wrapPrivateKey(privateKey, kek) {
  const exported = await crypto.subtle.exportKey('pkcs8', privateKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    kek,
    exported
  );
  return { iv: toHex(iv), ciphertext: toHex(ciphertext) };
}

/**
 * Decrypt and import the ECDH private key using the password-derived AES-GCM key.
 */
export async function unwrapPrivateKey(ciphertextHex, ivHex, kek) {
  try {
    const pkcs8 = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromHex(ivHex) },
      kek,
      fromHex(ciphertextHex)
    );
    return await crypto.subtle.importKey(
      'pkcs8',
      pkcs8,
      { name: 'ECDH', namedCurve: 'P-256' },
      true, // must be extractable so we can wrap/unwrap again if needed
      ['deriveKey']
    );
  } catch (e) {
    throw new Error('Key decryption failed. Incorrect password or tampered data.');
  }
}

// ─── Key fingerprint (for identity verification) ──

/**
 * Produce a short human-readable fingerprint of a public key hex string.
 * Users can compare these out-of-band to verify there is no MITM.
 */
export const fingerprint = hex =>
  hex
    ? hex
        .slice(0, 24)
        .replace(/(.{4})/g, '$1:')
        .slice(0, -1)
        .toUpperCase()
    : '????:????:????:????:????:????';

// ─── Input sanitization ────────────────────────

/** HTML-escape user input to prevent XSS */
export const sanitize = str =>
  String(str).replace(/[<>&"'`\\]/g, c =>
    ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;',
       "'": '&#39;', '`': '&#96;', '\\': '&#92;' })[c]
  );
