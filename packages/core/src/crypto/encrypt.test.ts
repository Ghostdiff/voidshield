import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  encryptVariant,
  decryptVariant,
  serializeEncrypted,
  deserializeEncrypted,
} from "./encrypt.js";

describe("encrypt/decrypt", () => {
  const key = new Uint8Array(randomBytes(32));
  const code = 'function score(x) { return x * 2 + 3; }';

  it("round-trips correctly", () => {
    const encrypted = encryptVariant(code, key, 0);
    const decrypted = decryptVariant(encrypted, key);
    assert.equal(decrypted, code);
  });

  it("ciphertext differs from plaintext", () => {
    const encrypted = encryptVariant(code, key, 0);
    const cipherStr = Buffer.from(encrypted.ciphertext).toString("utf-8");
    assert.notEqual(cipherStr, code);
  });

  it("different keys produce different ciphertext", () => {
    const key2 = new Uint8Array(randomBytes(32));
    const a = encryptVariant(code, key, 0);
    const b = encryptVariant(code, key2, 0);
    assert.notDeepEqual(a.ciphertext, b.ciphertext);
  });

  it("wrong key fails to decrypt", () => {
    const encrypted = encryptVariant(code, key, 0);
    const wrongKey = new Uint8Array(randomBytes(32));
    assert.throws(() => decryptVariant(encrypted, wrongKey));
  });

  it("tampered ciphertext fails to decrypt", () => {
    const encrypted = encryptVariant(code, key, 0);
    encrypted.ciphertext[0] ^= 0xff; // flip a byte
    assert.throws(() => decryptVariant(encrypted, key));
  });

  it("serialize/deserialize round-trips", () => {
    const encrypted = encryptVariant(code, key, 42);
    const buf = serializeEncrypted(encrypted);
    const restored = deserializeEncrypted(buf);
    assert.equal(restored.index, 42);
    assert.deepEqual(restored.iv, encrypted.iv);
    assert.deepEqual(restored.tag, encrypted.tag);
    assert.deepEqual(restored.ciphertext, encrypted.ciphertext);

    const decrypted = decryptVariant(restored, key);
    assert.equal(decrypted, code);
  });
});
