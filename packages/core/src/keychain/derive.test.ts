import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { deriveKeyChain, generateMasterSecret } from "./derive.js";

describe("deriveKeyChain", () => {
  const master = new Uint8Array(32).fill(42);
  const hwId = new Uint8Array(32).fill(7);

  it("derives a 256-bit key", () => {
    const chain = deriveKeyChain({
      masterSecret: master,
      hardwareId: hwId,
      slotDuration: 300_000, // 5 min
      executionThreshold: 100,
      totalSlots: 1000,
    });
    const key = chain.current();
    assert.equal(key.key.length, 32);
  });

  it("same slot returns same key", () => {
    const chain = deriveKeyChain({
      masterSecret: master,
      hardwareId: hwId,
      slotDuration: 300_000,
      executionThreshold: 100,
      totalSlots: 1000,
    });
    const a = chain.current();
    const b = chain.current();
    assert.deepEqual(a.key, b.key);
  });

  it("different slots produce different keys", () => {
    const chain = deriveKeyChain({
      masterSecret: master,
      hardwareId: hwId,
      slotDuration: 300_000,
      executionThreshold: 100,
      totalSlots: 1000,
    });
    const a = chain.forSlot(0);
    const b = chain.forSlot(1);
    assert.notDeepEqual(a.key, b.key);
  });

  it("different hardware IDs produce different keys", () => {
    const chain1 = deriveKeyChain({
      masterSecret: master,
      hardwareId: new Uint8Array(32).fill(1),
      slotDuration: 300_000,
      executionThreshold: 100,
      totalSlots: 1000,
    });
    const chain2 = deriveKeyChain({
      masterSecret: master,
      hardwareId: new Uint8Array(32).fill(2),
      slotDuration: 300_000,
      executionThreshold: 100,
      totalSlots: 1000,
    });
    assert.notDeepEqual(chain1.forSlot(0).key, chain2.forSlot(0).key);
  });

  it("rotate advances the slot", () => {
    const chain = deriveKeyChain({
      masterSecret: master,
      hardwareId: hwId,
      slotDuration: 300_000,
      executionThreshold: 100,
      totalSlots: 1000,
    });
    const before = chain.current();
    const after = chain.rotate();
    assert.notDeepEqual(before.key, after.key);
  });

  it("shouldRotate triggers on execution threshold", () => {
    const chain = deriveKeyChain({
      masterSecret: master,
      hardwareId: hwId,
      slotDuration: 300_000,
      executionThreshold: 50,
      totalSlots: 1000,
    });
    assert.equal(chain.shouldRotate(0), false);
    assert.equal(chain.shouldRotate(49), false);
    assert.equal(chain.shouldRotate(50), true);
  });

  it("generateMasterSecret returns 32 bytes", () => {
    const secret = generateMasterSecret();
    assert.equal(secret.length, 32);
  });

  it("generateMasterSecret is random each call", () => {
    const a = generateMasterSecret();
    const b = generateMasterSecret();
    assert.notDeepEqual(a, b);
  });
});
