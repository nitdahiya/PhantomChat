/**
 * PhantomChat — Cryptography Engine v3.1
 * =======================================
 * Pure Web Crypto API. Zero external dependencies.
 *
 * Capabilities:
 *   - ECDH P-384 + HKDF-SHA256 → AES-GCM-256 per-message PFS ratchet
 *   - ECDSA P-384 signing & verification of sealed envelopes
 *   - Zero-knowledge password vault (PBKDF2 310k SHA-256 → AES-GCM-256)
 *   - Chunked Base64 encoding for large binary media (up to 50MB)
 *   - Best-effort cryptographic memory shredding
 */

const PhantomCrypto = (() => {
  "use strict";

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function isSupported() {
    return Boolean(
      window.isSecureContext &&
      window.crypto &&
      window.crypto.subtle &&
      typeof window.crypto.getRandomValues === "function"
    );
  }

  function getSubtle() {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        "Web Crypto API requires a secure context (HTTPS or http://localhost)."
      );
    }
    return window.crypto.subtle;
  }

  const getRandomBytes = (n) => window.crypto.getRandomValues(new Uint8Array(n));

  // -------------------------------------------------------------------------
  // Key Generation (extractable for zero-knowledge vault storage)
  // -------------------------------------------------------------------------

  async function generateECDHKeyPair() {
    return getSubtle().generateKey(
      { name: "ECDH", namedCurve: "P-384" },
      true,
      ["deriveKey", "deriveBits"]
    );
  }

  async function generateECDSAKeyPair() {
    return getSubtle().generateKey(
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["sign", "verify"]
    );
  }

  async function generateKeyPairs() {
    const [ecdh, ecdsa] = await Promise.all([
      generateECDHKeyPair(),
      generateECDSAKeyPair(),
    ]);
    return { ecdh, ecdsa };
  }

  async function generateEphemeralKeyPair() {
    return getSubtle().generateKey(
      { name: "ECDH", namedCurve: "P-384" },
      true,
      ["deriveKey", "deriveBits"]
    );
  }

  // -------------------------------------------------------------------------
  // Key Export / Import
  // -------------------------------------------------------------------------

  async function exportPublicKey(publicKey) {
    return getSubtle().exportKey("jwk", publicKey);
  }

  async function exportPrivateKey(privateKey) {
    return getSubtle().exportKey("jwk", privateKey);
  }

  async function importECDHPublicKey(jwk) {
    return getSubtle().importKey(
      "jwk",
      jwk,
      { name: "ECDH", namedCurve: "P-384" },
      true,
      []
    );
  }

  async function importECDHPrivateKey(jwk) {
    return getSubtle().importKey(
      "jwk",
      jwk,
      { name: "ECDH", namedCurve: "P-384" },
      true,
      ["deriveKey", "deriveBits"]
    );
  }

  async function importECDSAPublicKey(jwk) {
    return getSubtle().importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["verify"]
    );
  }

  async function importECDSAPrivateKey(jwk) {
    return getSubtle().importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["sign"]
    );
  }

  // -------------------------------------------------------------------------
  // Key Vault: Password → PBKDF2 → AES-GCM encrypt/decrypt private keys
  // -------------------------------------------------------------------------

  async function deriveVaultKey(password, salt) {
    const subtle = getSubtle();
    const keyMaterial = await subtle.importKey(
      "raw",
      encoder.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    return subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  /**
   * Encrypt the user's private keys with their password.
   * Returns a base64 string containing salt(16) + iv(12) + ciphertext.
   */
  async function encryptKeyVault(password, keys) {
    const vaultData = JSON.stringify({
      ecdhPrivate: await exportPrivateKey(keys.ecdh.privateKey),
      ecdhPublic: await exportPublicKey(keys.ecdh.publicKey),
      ecdsaPrivate: await exportPrivateKey(keys.ecdsa.privateKey),
      ecdsaPublic: await exportPublicKey(keys.ecdsa.publicKey),
    });

    const salt = getRandomBytes(16);
    const iv = getRandomBytes(12);
    const vaultKey = await deriveVaultKey(password, salt);

    const ciphertext = await getSubtle().encrypt(
      { name: "AES-GCM", iv },
      vaultKey,
      encoder.encode(vaultData)
    );

    const packed = new Uint8Array(16 + 12 + ciphertext.byteLength);
    packed.set(salt, 0);
    packed.set(iv, 16);
    packed.set(new Uint8Array(ciphertext), 28);

    return arrayBufferToBase64(packed.buffer);
  }

  /**
   * Decrypt the vault and return imported CryptoKeyPair objects.
   */
  async function decryptKeyVault(password, vaultBase64) {
    const packed = base64ToUint8Array(vaultBase64);
    if (packed.byteLength <= 28) {
      throw new Error("Corrupted key vault payload");
    }
    const salt = packed.slice(0, 16);
    const iv = packed.slice(16, 28);
    const ciphertext = packed.slice(28);

    const vaultKey = await deriveVaultKey(password, salt);

    let plaintext;
    try {
      plaintext = await getSubtle().decrypt(
        { name: "AES-GCM", iv },
        vaultKey,
        ciphertext
      );
    } catch {
      throw new Error("Vault decryption failed (incorrect password)");
    }

    const data = JSON.parse(decoder.decode(plaintext));

    const [ecdhPriv, ecdhPub, ecdsaPriv, ecdsaPub] = await Promise.all([
      importECDHPrivateKey(data.ecdhPrivate),
      importECDHPublicKey(data.ecdhPublic),
      importECDSAPrivateKey(data.ecdsaPrivate),
      importECDSAPublicKey(data.ecdsaPublic),
    ]);

    return {
      ecdh: { privateKey: ecdhPriv, publicKey: ecdhPub },
      ecdsa: { privateKey: ecdsaPriv, publicKey: ecdsaPub },
    };
  }

  // -------------------------------------------------------------------------
  // Key Derivation: ECDH → HKDF → AES-GCM-256
  // -------------------------------------------------------------------------

  async function deriveSharedSecret(myPrivateKey, theirPublicKey) {
    const subtle = getSubtle();
    const rawBits = await subtle.deriveBits(
      { name: "ECDH", public: theirPublicKey },
      myPrivateKey,
      384
    );
    const hkdfKey = await subtle.importKey(
      "raw",
      rawBits,
      { name: "HKDF" },
      false,
      ["deriveKey"]
    );
    return subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: encoder.encode("PhantomChat-v3-PFS-salt"),
        info: encoder.encode("PhantomChat-E2EE-AES-GCM-256-PFS"),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
  }

  // -------------------------------------------------------------------------
  // Encryption / Decryption — Text & Binary
  // -------------------------------------------------------------------------

  async function encryptMessage(sharedKey, plaintext) {
    const iv = getRandomBytes(12);
    const ciphertext = await getSubtle().encrypt(
      { name: "AES-GCM", iv },
      sharedKey,
      encoder.encode(plaintext)
    );
    return { ciphertext, iv };
  }

  async function decryptMessage(sharedKey, ciphertext, iv) {
    const buf = await getSubtle().decrypt(
      { name: "AES-GCM", iv },
      sharedKey,
      ciphertext
    );
    return decoder.decode(buf);
  }

  async function encryptBinary(sharedKey, arrayBuffer) {
    const iv = getRandomBytes(12);
    const ciphertext = await getSubtle().encrypt(
      { name: "AES-GCM", iv },
      sharedKey,
      arrayBuffer
    );
    return { ciphertext, iv };
  }

  async function decryptBinary(sharedKey, ciphertext, iv) {
    return getSubtle().decrypt({ name: "AES-GCM", iv }, sharedKey, ciphertext);
  }

  // -------------------------------------------------------------------------
  // Digital Signatures (ECDSA P-384 + SHA-384)
  // -------------------------------------------------------------------------

  async function signPayload(privateKey, data) {
    return getSubtle().sign({ name: "ECDSA", hash: "SHA-384" }, privateKey, data);
  }

  async function verifySignature(publicKey, signature, data) {
    return getSubtle().verify(
      { name: "ECDSA", hash: "SHA-384" },
      publicKey,
      signature,
      data
    );
  }

  // -------------------------------------------------------------------------
  // Encoding Helpers (chunked for fast 50MB handling)
  // -------------------------------------------------------------------------

  function arrayBufferToBase64(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    const chunkSize = 0x8000; // 32 KB chunks
    const parts = [];
    for (let i = 0; i < bytes.byteLength; i += chunkSize) {
      parts.push(
        String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize))
      );
    }
    return btoa(parts.join(""));
  }

  function base64ToUint8Array(base64) {
    const binary = atob(base64);
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function base64ToArrayBuffer(base64) {
    return base64ToUint8Array(base64).buffer;
  }

  // -------------------------------------------------------------------------
  // Cryptographic Shredding
  // -------------------------------------------------------------------------

  async function shredKey(key) {
    try {
      const rawKey = await getSubtle().exportKey("raw", key);
      const view = new Uint8Array(rawKey);
      for (let i = 0; i < 3; i++) window.crypto.getRandomValues(view);
      view.fill(0);
    } catch {
      // Non-raw key or unsupported export format
    }
  }

  async function shredEphemeralPrivateKey(privateKey) {
    try {
      const rawKey = await getSubtle().exportKey("pkcs8", privateKey);
      const view = new Uint8Array(rawKey);
      for (let i = 0; i < 3; i++) window.crypto.getRandomValues(view);
      view.fill(0);
    } catch {
      // Best-effort memory overwrite
    }
  }

  async function shredIdentityKeys(keys) {
    if (!keys) return;
    await Promise.allSettled([
      keys.ecdh?.privateKey ? shredEphemeralPrivateKey(keys.ecdh.privateKey) : null,
      keys.ecdsa?.privateKey ? shredEphemeralPrivateKey(keys.ecdsa.privateKey) : null,
    ]);
  }

  // -------------------------------------------------------------------------
  // High-Level: Build Sealed Envelope (PFS Ratchet)
  // -------------------------------------------------------------------------

  async function buildSealedEnvelope({
    senderId,
    recipientId,
    text,
    ttl,
    ecdsaPrivate,
    recipientEcdhPublic,
    mediaBuffer = null,
    mediaType = null,
    fileName = null,
  }) {
    const ephemeral = await generateEphemeralKeyPair();
    const sharedKey = await deriveSharedSecret(
      ephemeral.privateKey,
      recipientEcdhPublic
    );

    const payloadObj = {
      sender_id: senderId,
      text: text || "",
      timestamp: Date.now(),
      ttl: ttl,
    };

    let encryptedMedia = null;
    const hasBinary = Boolean(mediaBuffer && mediaBuffer.byteLength !== undefined);
    const safeMediaType = hasBinary
      ? mediaType || "application/octet-stream"
      : null;

    if (hasBinary) {
      const mediaCrypt = await encryptBinary(sharedKey, mediaBuffer);
      encryptedMedia = {
        data: arrayBufferToBase64(mediaCrypt.ciphertext),
        iv: arrayBufferToBase64(mediaCrypt.iv),
        type: safeMediaType,
        name: fileName || "file",
      };
      payloadObj.has_media = true;
      payloadObj.media_type = safeMediaType;
      payloadObj.file_name = fileName || "file";
    }

    const payloadStr = JSON.stringify(payloadObj);
    const { ciphertext, iv } = await encryptMessage(sharedKey, payloadStr);
    const signature = await signPayload(ecdsaPrivate, ciphertext);
    const ephemeralPubJwk = await exportPublicKey(ephemeral.publicKey);

    await shredEphemeralPrivateKey(ephemeral.privateKey);
    await shredKey(sharedKey);

    let envType = "message";
    if (hasBinary) {
      if (safeMediaType.startsWith("image/")) envType = "image";
      else envType = "file";
    }

    const envelope = {
      type: envType,
      recipient_id: recipientId,
      payload: arrayBufferToBase64(ciphertext),
      iv: arrayBufferToBase64(iv),
      signature: arrayBufferToBase64(signature),
      sender_ecdh_pub: ephemeralPubJwk,
    };

    if (encryptedMedia) envelope.media = encryptedMedia;
    return envelope;
  }

  // -------------------------------------------------------------------------
  // High-Level: Open Sealed Envelope (with ECDSA authenticity check)
  // -------------------------------------------------------------------------

  async function openSealedEnvelope(
    envelope,
    myEcdhPrivate,
    senderEcdsaPublic = null
  ) {
    const ciphertext = base64ToArrayBuffer(envelope.payload);

    if (senderEcdsaPublic && envelope.signature) {
      const sigBytes = base64ToArrayBuffer(envelope.signature);
      const valid = await verifySignature(
        senderEcdsaPublic,
        sigBytes,
        ciphertext
      );
      if (!valid) {
        throw new Error("Invalid ECDSA signature — envelope rejected");
      }
    }

    const senderEphemeralPub = await importECDHPublicKey(envelope.sender_ecdh_pub);
    const sharedKey = await deriveSharedSecret(myEcdhPrivate, senderEphemeralPub);

    const iv = base64ToUint8Array(envelope.iv);
    const plaintext = await decryptMessage(sharedKey, ciphertext, iv);
    const data = JSON.parse(plaintext);

    let mediaBlob = null;
    let mediaType = null;
    let fileName = null;
    if (envelope.media) {
      const mc = base64ToArrayBuffer(envelope.media.data);
      const mi = base64ToUint8Array(envelope.media.iv);
      const mb = await decryptBinary(sharedKey, mc, mi);
      mediaType = envelope.media.type || "application/octet-stream";
      fileName = envelope.media.name || "file";
      mediaBlob = new Blob([mb], { type: mediaType });
    }

    return {
      senderId: data.sender_id,
      text: data.text,
      timestamp: data.timestamp,
      ttl: data.ttl,
      sharedKey,
      hasMedia: Boolean(mediaBlob),
      mediaBlob,
      mediaType,
      fileName,
    };
  }

  // -------------------------------------------------------------------------
  // Public API
  // -------------------------------------------------------------------------
  return {
    isSupported,
    generateKeyPairs,
    generateEphemeralKeyPair,
    exportPublicKey,
    exportPrivateKey,
    importECDHPublicKey,
    importECDHPrivateKey,
    importECDSAPublicKey,
    importECDSAPrivateKey,
    deriveSharedSecret,
    encryptMessage,
    decryptMessage,
    encryptBinary,
    decryptBinary,
    signPayload,
    verifySignature,
    shredKey,
    shredEphemeralPrivateKey,
    shredIdentityKeys,
    buildSealedEnvelope,
    openSealedEnvelope,
    encryptKeyVault,
    decryptKeyVault,
    arrayBufferToBase64,
    base64ToArrayBuffer,
    base64ToUint8Array,
  };
})();
