/**
 * frontend/static/js/crypto.js
 * ─────────────────────────────
 * Client-side end-to-end encryption using the Web Crypto API.
 *
 * Crypto pipeline
 * ───────────────
 *  Key generation : X25519 (ECDH P-256 in WebCrypto, equivalent security)
 *  Key exchange   : ECDH shared secret
 *  Key derivation : HKDF-SHA256 (random salt per message)
 *  Encryption     : AES-256-GCM (random nonce per message)
 *
 * The private key is stored in sessionStorage only — never sent to the server.
 */

const E2ECrypto = (() => {

  // ── Key generation ──────────────────────────────────────────────────────────

  /**
   * Generate an ECDH P-256 key pair.
   * Returns { publicKeyB64, privateKey (CryptoKey) }
   */
  async function generateKeyPair() {
    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,       // extractable
      ["deriveKey", "deriveBits"]
    );

    const publicKeyRaw = await crypto.subtle.exportKey("raw", keyPair.publicKey);
    const publicKeyB64 = arrayBufferToBase64(publicKeyRaw);

    return { publicKeyB64, keyPair };
  }

  /**
   * Export the private key as a JWK string (for sessionStorage).
   */
  async function exportPrivateKey(privateKey) {
    const jwk = await crypto.subtle.exportKey("jwk", privateKey);
    return JSON.stringify(jwk);
  }

  /**
   * Import a private key from JWK string.
   */
  async function importPrivateKey(jwkStr) {
    const jwk = JSON.parse(jwkStr);
    return crypto.subtle.importKey(
      "jwk", jwk,
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveKey", "deriveBits"]
    );
  }

  /**
   * Import a peer's raw public key (base64 → CryptoKey).
   */
  async function importPublicKey(publicKeyB64) {
    const raw = base64ToArrayBuffer(publicKeyB64);
    return crypto.subtle.importKey(
      "raw", raw,
      { name: "ECDH", namedCurve: "P-256" },
      true,
      []
    );
  }

  // ── Shared secret & key derivation ─────────────────────────────────────────

  /**
   * Derive shared bits via ECDH.
   */
  async function deriveSharedBits(privateKey, peerPublicKey) {
    return crypto.subtle.deriveBits(
      { name: "ECDH", public: peerPublicKey },
      privateKey,
      256
    );
  }

  /**
   * HKDF-SHA256: derive an AES-256-GCM key from shared secret + salt.
   */
  async function deriveMessageKey(sharedBits, salt) {
    const baseKey = await crypto.subtle.importKey(
      "raw", sharedBits,
      { name: "HKDF" },
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: salt,
        info: new TextEncoder().encode("e2e-messaging-v1"),
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  // ── Encrypt / Decrypt ───────────────────────────────────────────────────────

  /**
   * Encrypt a plaintext message for a recipient.
   *
   * @param {string} plaintext         - message to encrypt
   * @param {CryptoKey} myPrivateKey   - sender's private key
   * @param {string} recipientPubB64   - recipient's public key (base64)
   * @returns {{ ciphertext, nonce, salt }} — all base64 strings
   */
  async function encryptMessage(plaintext, myPrivateKey, recipientPubB64) {
    const recipientPub = await importPublicKey(recipientPubB64);
    const sharedBits   = await deriveSharedBits(myPrivateKey, recipientPub);

    const salt  = crypto.getRandomValues(new Uint8Array(32));
    const nonce = crypto.getRandomValues(new Uint8Array(12));  // 96-bit GCM nonce

    const aesKey    = await deriveMessageKey(sharedBits, salt);
    const plainBytes = new TextEncoder().encode(plaintext);
    const cipher     = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, plainBytes);

    return {
      ciphertext: arrayBufferToBase64(cipher),
      nonce:      arrayBufferToBase64(nonce),
      salt:       arrayBufferToBase64(salt),
    };
  }

  /**
   * Decrypt a received message.
   *
   * @param {{ ciphertext, nonce, salt }} encrypted — base64 strings from server
   * @param {CryptoKey} myPrivateKey  — recipient's private key
   * @param {string} senderPubB64     — sender's public key (base64)
   * @returns {string} decrypted plaintext
   */
  async function decryptMessage(encrypted, myPrivateKey, senderPubB64) {
    const senderPub  = await importPublicKey(senderPubB64);
    const sharedBits = await deriveSharedBits(myPrivateKey, senderPub);

    const salt  = base64ToArrayBuffer(encrypted.salt);
    const nonce = base64ToArrayBuffer(encrypted.nonce);
    const cipher = base64ToArrayBuffer(encrypted.ciphertext);

    const aesKey    = await deriveMessageKey(sharedBits, salt);
    const plainBytes = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, aesKey, cipher);
    return new TextDecoder().decode(plainBytes);
  }

  // ── Session key storage ─────────────────────────────────────────────────────

  async function saveKeyPairToSession(keyPair) {
    const privJwk = await exportPrivateKey(keyPair.privateKey);
    const pubRaw  = await crypto.subtle.exportKey("raw", keyPair.publicKey);
    sessionStorage.setItem("e2e_private_key", privJwk);
    sessionStorage.setItem("e2e_public_key",  arrayBufferToBase64(pubRaw));
  }

  async function loadKeyPairFromSession() {
    const privJwk = sessionStorage.getItem("e2e_private_key");
    const pubB64  = sessionStorage.getItem("e2e_public_key");
    if (!privJwk || !pubB64) return null;
    const privateKey = await importPrivateKey(privJwk);
    return { privateKey, publicKeyB64: pubB64 };
  }

  function clearKeyPairFromSession() {
    sessionStorage.removeItem("e2e_private_key");
    sessionStorage.removeItem("e2e_public_key");
  }

  // ── Helpers ─────────────────────────────────────────────────────────────────

  function arrayBufferToBase64(buf) {
    return btoa(String.fromCharCode(...new Uint8Array(buf)));
  }

  function base64ToArrayBuffer(b64) {
    const bin = atob(b64);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  }

  // ── Public API ──────────────────────────────────────────────────────────────

  return {
    generateKeyPair,
    encryptMessage,
    decryptMessage,
    saveKeyPairToSession,
    loadKeyPairFromSession,
    clearKeyPairFromSession,
    importPublicKey,
    exportPrivateKey,
    importPrivateKey,
    arrayBufferToBase64,
    base64ToArrayBuffer,
  };
})();
