import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  scrambleInMemory,
  unscramble,
  secureClear,
  executeProtected,
} from "./rewrite.js";

describe("metamorphic rewrite", () => {
  const code = new TextEncoder().encode('function f() { return 42; }');

  it("scramble produces different bytes", () => {
    const { scrambled } = scrambleInMemory(code);
    assert.notDeepEqual(scrambled, code);
  });

  it("unscramble recovers original", () => {
    const { scrambled, pattern } = scrambleInMemory(code);
    const recovered = unscramble(scrambled, pattern);
    assert.deepEqual(recovered, code);
  });

  it("two scrambles with different entropy produce different results", () => {
    const a = scrambleInMemory(code);
    const b = scrambleInMemory(code);
    // Entropy differs each call → patterns differ → scrambled bytes differ
    assert.notDeepEqual(a.pattern, b.pattern);
  });

  it("secureClear wipes the buffer", () => {
    const buf = new Uint8Array([1, 2, 3, 4, 5]);
    secureClear(buf);
    assert.deepEqual(buf, new Uint8Array(5).fill(0));
  });

  it("executeProtected returns correct result and re-scrambles", () => {
    const { scrambled, pattern } = scrambleInMemory(code);
    const { result, newScrambled, newPattern } = executeProtected(
      scrambled,
      pattern,
      (codeStr) => {
        assert.ok(codeStr.includes("function"));
        return 42;
      }
    );
    assert.equal(result, 42);
    // New scramble should differ from the original
    assert.notDeepEqual(newPattern, pattern);
    // But it should still unscramble to the original code
    const recovered = unscramble(newScrambled, newPattern);
    assert.deepEqual(recovered, code);
  });
});
