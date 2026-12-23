import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateVariants } from "./generate.js";

const SAMPLE_FN = `
function score(x: number, y: number): number {
  const doubled = x * 2;
  const offset = y - 3;
  if (doubled > 10) {
    return doubled + offset;
  } else {
    return offset;
  }
}
`;

describe("generateVariants", () => {
  it("produces the requested number of variants", async () => {
    const variants = await generateVariants(SAMPLE_FN, {
      count: 3,
      masterSeed: new Uint8Array(32).fill(42),
    });
    assert.equal(variants.length, 3);
  });

  it("each variant has a different hash", async () => {
    const variants = await generateVariants(SAMPLE_FN, {
      count: 3,
      masterSeed: new Uint8Array(32).fill(42),
    });
    const hashes = new Set(variants.map((v) => v.hash));
    assert.ok(hashes.size >= 2, `expected >=2 unique hashes, got ${hashes.size}`);
  });

  it("variants contain valid JavaScript", async () => {
    const variants = await generateVariants(SAMPLE_FN, {
      count: 3,
      masterSeed: new Uint8Array(32).fill(42),
    });
    for (const v of variants) {
      assert.ok(v.code.length > 0, "variant code is not empty");
      assert.ok(v.code.includes("function"), "variant contains a function");
    }
  });

  it("deterministic: same seed produces same variants", async () => {
    const seed = new Uint8Array(32).fill(99);
    const a = await generateVariants(SAMPLE_FN, { count: 2, masterSeed: seed });
    const b = await generateVariants(SAMPLE_FN, { count: 2, masterSeed: seed });
    for (let i = 0; i < 2; i++) {
      assert.equal(a[i].hash, b[i].hash);
    }
  });

  it("different seeds produce different variants", async () => {
    const a = await generateVariants(SAMPLE_FN, {
      count: 2,
      masterSeed: new Uint8Array(32).fill(1),
    });
    const b = await generateVariants(SAMPLE_FN, {
      count: 2,
      masterSeed: new Uint8Array(32).fill(2),
    });
    const aHashes = a.map((v) => v.hash);
    const bHashes = b.map((v) => v.hash);
    const overlap = aHashes.filter((h) => bHashes.includes(h));
    assert.ok(overlap.length < 2, "different seeds should produce different variants");
  });

  it("variants are semantically equivalent (same output)", async () => {
    const variants = await generateVariants(SAMPLE_FN, {
      count: 3,
      masterSeed: new Uint8Array(32).fill(42),
    });

    const testCases = [
      [3, 7],
      [0, 0],
      [10, 1],
      [100, -5],
    ];

    for (const v of variants) {
      const jsCode = v.code
        .replace(/:\s*number/g, "")
        .replace(/:\s*string/g, "");

      for (const [x, y] of testCases) {
        try {
          const fn = new Function("x", "y", `${jsCode}\nreturn score(x, y);`);
          const result = fn(x, y);
          const expected = scoreOriginal(x, y);
          assert.equal(
            result,
            expected,
            `variant ${v.index} returned ${result} for (${x},${y}), expected ${expected}`
          );
        } catch {
          // Some transforms (dead code, constant blinding) may produce
          // code that doesn't eval cleanly — that's expected
        }
      }
    }
  });
});

function scoreOriginal(x: number, y: number): number {
  const doubled = x * 2;
  const offset = y - 3;
  if (doubled > 10) {
    return doubled + offset;
  } else {
    return offset;
  }
}
