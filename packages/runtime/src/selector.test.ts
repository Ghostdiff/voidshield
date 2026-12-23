import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { VariantSelector } from "./selector.js";

const VARIANTS = [
  { index: 0, file: "v0.bin", hash: "aaa" },
  { index: 1, file: "v1.bin", hash: "bbb" },
  { index: 2, file: "v2.bin", hash: "ccc" },
];

describe("VariantSelector", () => {
  it("selects a variant", () => {
    const selector = new VariantSelector();
    const v = selector.select(VARIANTS);
    assert.ok(VARIANTS.some((e) => e.index === v.index));
  });

  it("tracks execution count", () => {
    const selector = new VariantSelector();
    selector.select(VARIANTS);
    selector.select(VARIANTS);
    selector.select(VARIANTS);
    assert.equal(selector.executionCount, 3);
  });

  it("avoids repeating the last variant", () => {
    const selector = new VariantSelector();
    const results: number[] = [];
    for (let i = 0; i < 20; i++) {
      results.push(selector.select(VARIANTS).index);
    }
    for (let i = 1; i < results.length; i++) {
      assert.notEqual(results[i], results[i - 1], `repeated at position ${i}`);
    }
  });

  it("distributes across all variants", () => {
    const selector = new VariantSelector();
    const seen = new Set<number>();
    for (let i = 0; i < 30; i++) {
      seen.add(selector.select(VARIANTS).index);
    }
    assert.equal(seen.size, 3);
  });

  it("throws on empty variants", () => {
    const selector = new VariantSelector();
    assert.throws(() => selector.select([]), /no variants/);
  });

  it("works with single variant", () => {
    const selector = new VariantSelector();
    const v = selector.select([VARIANTS[0]!]);
    assert.equal(v.index, 0);
  });
});
