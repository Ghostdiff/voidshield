import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

const ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

export interface EncryptedVariant {
  index: number;
  iv: Uint8Array;
  tag: Uint8Array;
  ciphertext: Uint8Array;
}

export function encryptVariant(
  code: string,
  key: Uint8Array,
  index: number
): EncryptedVariant {
  const iv = new Uint8Array(randomBytes(IV_LENGTH));
  const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });

  const plaintext = Buffer.from(code, "utf-8");
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = new Uint8Array(cipher.getAuthTag());

  return {
    index,
    iv,
    tag,
    ciphertext: new Uint8Array(encrypted),
  };
}

export function decryptVariant(
  encrypted: EncryptedVariant,
  key: Uint8Array
): string {
  const decipher = createDecipheriv(ALGORITHM, key, encrypted.iv, {
    authTagLength: TAG_LENGTH,
  });
  decipher.setAuthTag(encrypted.tag);

  const decrypted = Buffer.concat([
    decipher.update(encrypted.ciphertext),
    decipher.final(),
  ]);

  return decrypted.toString("utf-8");
}

export function serializeEncrypted(variant: EncryptedVariant): Uint8Array {
  // Format: [4 bytes index][12 bytes iv][16 bytes tag][rest = ciphertext]
  const buf = new Uint8Array(4 + IV_LENGTH + TAG_LENGTH + variant.ciphertext.length);
  const view = new DataView(buf.buffer);
  view.setUint32(0, variant.index);
  buf.set(variant.iv, 4);
  buf.set(variant.tag, 4 + IV_LENGTH);
  buf.set(variant.ciphertext, 4 + IV_LENGTH + TAG_LENGTH);
  return buf;
}

export function deserializeEncrypted(buf: Uint8Array): EncryptedVariant {
  const view = new DataView(buf.buffer, buf.byteOffset);
  const index = view.getUint32(0);
  const iv = buf.slice(4, 4 + IV_LENGTH);
  const tag = buf.slice(4 + IV_LENGTH, 4 + IV_LENGTH + TAG_LENGTH);
  const ciphertext = buf.slice(4 + IV_LENGTH + TAG_LENGTH);
  return { index, iv, tag, ciphertext };
}
