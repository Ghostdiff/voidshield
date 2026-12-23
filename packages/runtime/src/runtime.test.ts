import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { writeFile, mkdir, rm } from "node:fs/promises";
import { resolve } from "node:path";
import { tmpdir } from "node:os";
import {
  generateVariants,
  deriveKeyChain,
  generateMasterSecret,
  encryptVariant,
  serializeEncrypted,
} from "@voidshield/core";
import { VoidshieldRuntime } from "./runtime.js";

const TEST_DIR = resolve(tmpdir(), `voidshield-test-${Date.now()}`);
const SOURCE = `
function compute(x, y) {
  const doubled = x * 2;
  const offset = y - 3;
  if (doubled > 10) {
    return doubled + offset;
  } else {
    return offset;
  }
}
`;

describe("VoidshieldRuntime", () => {
  before(async () => {
    await mkdir(resolve(TEST_DIR, "variants"), { recursive: true });

    const secret = generateMasterSecret();
    const chain = deriveKeyChain({
      masterSecret: secret,
      hardwareId: new Uint8Array(32),
      slotDuration: 300_000,
      executionThreshold: 100,
      totalSlots: 1000,
    });

    const variants = await generateVariants(SOURCE, {
      count: 3,
      masterSeed: secret,
    });

    const key = chain.current().key;
    const encrypted = variants.map((v) => encryptVariant(v.code, key, v.index));

    for (const ev of encrypted) {
      await writeFile(
        resolve(TEST_DIR, "variants", `v${ev.index}.bin`),
        serializeEncrypted(ev)
      );
    }

    const manifest = {
      name: "test",
      variantCount: 3,
      variants: encrypted.map((ev) => ({
        index: ev.index,
        file: `variants/v${ev.index}.bin`,
        hash: variants[ev.index]!.hash,
      })),
      keychain: {
        slotDuration: 300_000,
        executionThreshold: 100,
        totalSlots: 1000,
      },
    };

    await writeFile(
      resolve(TEST_DIR, "manifest.json"),
      JSON.stringify(manifest)
    );
    await writeFile(resolve(TEST_DIR, ".secret"), secret);
  });

  it("initializes from manifest", async () => {
    const rt = new VoidshieldRuntime({
      manifestPath: resolve(TEST_DIR, "manifest.json"),
    });
    await rt.init();
    assert.equal(rt.stats.variants, 3);
    assert.equal(rt.stats.executions, 0);
  });

  it("loads decrypted code", async () => {
    const rt = new VoidshieldRuntime({
      manifestPath: resolve(TEST_DIR, "manifest.json"),
    });
    const code = await rt.loadCode();
    assert.ok(code.includes("function"));
    assert.ok(code.length > 0);
  });

  it("loads different variants on repeated calls", async () => {
    const rt = new VoidshieldRuntime({
      manifestPath: resolve(TEST_DIR, "manifest.json"),
    });
    const codes = new Set<string>();
    for (let i = 0; i < 10; i++) {
      codes.add(await rt.loadCode());
    }
    assert.ok(codes.size >= 2, "should load different variants");
  });

  it("tracks execution stats", async () => {
    const rt = new VoidshieldRuntime({
      manifestPath: resolve(TEST_DIR, "manifest.json"),
    });
    await rt.loadCode();
    await rt.loadCode();
    assert.equal(rt.stats.executions, 2);
  });
});
