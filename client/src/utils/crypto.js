const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const bytesToHex = (bytes) => Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
const hexToBytes = (hex) => new Uint8Array(hex.match(/.{1,2}/g).map((chunk) => parseInt(chunk, 16)));

export const arrayBufferToBase64 = (buffer) => {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x8000;
  for (let index = 0; index < bytes.length; index += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunkSize));
  }
  return btoa(binary);
};

export const base64ToArrayBuffer = (base64) => {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes.buffer;
};

export const hashArrayBufferSHA256 = async (buffer) => {
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  return bytesToHex(new Uint8Array(hashBuffer));
};

export const hashSHA256 = async (text) => {
  return hashArrayBufferSHA256(textEncoder.encode(text));
};

export const deriveWrappingKey = async (password, saltHex) => {
  const keyMaterial = await crypto.subtle.importKey('raw', textEncoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: 210000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
};

export const wrapRawFileKey = async (rawKeyBuffer, passphrase) => {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrappingKey = await deriveWrappingKey(passphrase, bytesToHex(salt));
  const wrappedKey = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrappingKey, rawKeyBuffer);

  return {
    wrappedKey: arrayBufferToBase64(wrappedKey),
    keyIv: bytesToHex(iv),
    keySalt: bytesToHex(salt),
  };
};

export const unwrapFileKey = async ({ wrappedKey, keyIv, keySalt }, passphrase) => {
  const wrappingKey = await deriveWrappingKey(passphrase, keySalt);
  const rawKey = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: hexToBytes(keyIv) },
    wrappingKey,
    base64ToArrayBuffer(wrappedKey)
  );
  return crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
};

export const unwrapRawFileKey = async ({ wrappedKey, keyIv, keySalt }, passphrase) => {
  const wrappingKey = await deriveWrappingKey(passphrase, keySalt);
  return crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: hexToBytes(keyIv) },
    wrappingKey,
    base64ToArrayBuffer(wrappedKey)
  );
};

export const encryptBufferPackage = async (buffer, passphrase) => {
  const fileKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const rawKey = await crypto.subtle.exportKey('raw', fileKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encryptedBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, fileKey, buffer);
  const wrapped = await wrapRawFileKey(rawKey, passphrase);

  return {
    encryptedData: arrayBufferToBase64(encryptedBuffer),
    iv: bytesToHex(iv),
    fileHash: await hashArrayBufferSHA256(encryptedBuffer),
    encryptedSize: encryptedBuffer.byteLength,
    rawKeyBuffer: rawKey,
    ...wrapped,
  };
};

export const decryptBufferPackage = async (item, passphrase) => {
  const fileKey = await unwrapFileKey(item, passphrase);
  return crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: hexToBytes(item.iv) },
    fileKey,
    base64ToArrayBuffer(item.encryptedData)
  );
};

export const encryptText = async (plainText, password) => {
  const encoded = textEncoder.encode(plainText);
  return encryptBufferPackage(encoded, password);
};

export const decryptText = async (item, password) => {
  const decrypted = await decryptBufferPackage(item, password);
  return textDecoder.decode(decrypted);
};

export const encryptedDataHash = async (item) => hashArrayBufferSHA256(base64ToArrayBuffer(item.encryptedData));

export const toBase64 = arrayBufferToBase64;
