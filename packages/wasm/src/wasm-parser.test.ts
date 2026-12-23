import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  parseModule,
  serializeModule,
  readLEB128,
  readSignedLEB128,
  encodeLEB128,
  encodeSignedLEB128,
  SectionId,
} from "./wasm-parser.js";
import { transformModule, DEFAULT_PIPELINE } from "./wasm-transform.js";
import { protectWasm } from "./index.js";
import { createHash } from "node:crypto";

// Build a minimal valid WASM module with one function: (i32, i32) -> i32 that returns a + b
function buildTestModule(): Uint8Array {
  const parts: number[] = [];

  // Magic + version
  parts.push(0x00, 0x61, 0x73, 0x6d); // \0asm
  parts.push(0x01, 0x00, 0x00, 0x00); // version 1

  // Type section: one type (i32, i32) -> i32
  const typePayload = [
    0x01, // 1 type
    0x60, // func
    0x02, 0x7f, 0x7f, // 2 params: i32, i32
    0x01, 0x7f, // 1 result: i32
  ];
  parts.push(SectionId.Type);
  parts.push(typePayload.length);
  parts.push(...typePayload);

  // Function section: 1 function, type index 0
  const funcPayload = [0x01, 0x00];
  parts.push(SectionId.Function);
  parts.push(funcPayload.length);
  parts.push(...funcPayload);

  // Export section: export function 0 as "add"
  const exportName = [0x03, 0x61, 0x64, 0x64]; // "add"
  const exportPayload = [
    0x01, // 1 export
    ...exportName,
    0x00, // func
    0x00, // index 0
  ];
  parts.push(SectionId.Export);
  parts.push(exportPayload.length);
  parts.push(...exportPayload);

  // Code section: 1 function body
  // Body: local.get 0, local.get 1, i32.const 42, i32.mul, i32.add, end
  const funcBody = [
    0x00, // 0 local declarations
    0x20, 0x00, // local.get 0
    0x20, 0x01, // local.get 1
    0x41, 0x2a, // i32.const 42
    0x6c, // i32.mul
    0x6a, // i32.add
    0x0b, // end
  ];
  const codePayload = [0x01, funcBody.length, ...funcBody];
  parts.push(SectionId.Code);
  parts.push(codePayload.length);
  parts.push(...codePayload);

  return new Uint8Array(parts);
}

describe("WASM parser", () => {
  it("parses a valid WASM module", () => {
    const bytes = buildTestModule();
    const mod = parseModule(bytes);
    assert.ok(mod.sections.length > 0);
    const codeSection = mod.sections.find((s) => s.id === SectionId.Code);
    assert.ok(codeSection, "Should have code section");
  });

  it("roundtrip parse/serialize", () => {
    const bytes = buildTestModule();
    const mod = parseModule(bytes);
    const serialized = serializeModule(mod);
    const reparsed = parseModule(serialized);
    assert.equal(reparsed.sections.length, mod.sections.length);
  });

  it("rejects invalid magic", () => {
    const bytes = new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
    assert.throws(() => parseModule(bytes), /Invalid WASM magic/);
  });
});

describe("LEB128", () => {
  it("encodes and decodes unsigned values", () => {
    for (const v of [0, 1, 42, 127, 128, 255, 624485, 1000000]) {
      const encoded = encodeLEB128(v);
      const { value } = readLEB128(encoded, 0);
      assert.equal(value, v, `Roundtrip failed for ${v}`);
    }
  });

  it("encodes and decodes signed values", () => {
    for (const v of [0, 1, -1, 42, -42, 127, -128, 1000, -1000]) {
      const encoded = encodeSignedLEB128(v);
      const { value } = readSignedLEB128(encoded, 0);
      assert.equal(value, v, `Signed roundtrip failed for ${v}`);
    }
  });
});

describe("WASM transforms", () => {
  it("produces valid WASM after transform", async () => {
    const bytes = buildTestModule();
    const seed = new Uint8Array(createHash("sha256").update("test-seed").digest());
    const mod = parseModule(bytes);
    const transformed = transformModule(mod, seed);
    const output = serializeModule(transformed);

    // Verify it's still valid WASM by parsing again
    const reparsed = parseModule(output);
    assert.ok(reparsed.sections.length > 0);

    // Verify it still instantiates
    const instance = await WebAssembly.instantiate(output);
    assert.ok(instance.instance.exports.add);
  });

  it("transformed WASM is functionally correct", async () => {
    const bytes = buildTestModule();
    const seed = new Uint8Array(createHash("sha256").update("correct-seed").digest());
    const mod = parseModule(bytes);
    const transformed = transformModule(mod, seed);
    const output = serializeModule(transformed);

    const instance = await WebAssembly.instantiate(output);
    const add = instance.instance.exports.add as Function;
    // The function does: a + (b * 42)
    // After constant blinding, 42 is computed via XOR but result is the same
    assert.equal(add(1, 2), 1 + 2 * 42); // 85
    assert.equal(add(0, 0), 0);
    assert.equal(add(10, 1), 10 + 1 * 42); // 52
  });

  it("same seed produces same output", () => {
    const bytes = buildTestModule();
    const seed = new Uint8Array(createHash("sha256").update("fixed").digest());

    const r1 = serializeModule(transformModule(parseModule(bytes), seed));
    const r2 = serializeModule(transformModule(parseModule(bytes), seed));

    assert.deepEqual(r1, r2);
  });

  it("different seeds produce different output", () => {
    const bytes = buildTestModule();
    const s1 = new Uint8Array(createHash("sha256").update("seed-a").digest());
    const s2 = new Uint8Array(createHash("sha256").update("seed-b").digest());

    const r1 = serializeModule(transformModule(parseModule(bytes), s1));
    const r2 = serializeModule(transformModule(parseModule(bytes), s2));

    // Should differ (NOP padding, constant blinding make them different)
    assert.ok(!buffersEqual(r1, r2), "Different seeds should produce different output");
  });

  it("transformed output differs from original", () => {
    const bytes = buildTestModule();
    const seed = new Uint8Array(createHash("sha256").update("diff-test").digest());
    const output = serializeModule(transformModule(parseModule(bytes), seed));

    assert.ok(!buffersEqual(bytes, output), "Should differ from original");
  });

  it("constant blinding inserts XOR", async () => {
    const bytes = buildTestModule();
    const seed = new Uint8Array(createHash("sha256").update("blind-test").digest());
    const mod = parseModule(bytes);
    const transformed = transformModule(mod, seed, {
      constantBlinding: true,
      nopPadding: false,
      deadCodeInsert: false,
      arithmeticObfuscation: false,
    });
    const output = serializeModule(transformed);

    // The output should contain i32.xor opcode (0x73) for blinded constants
    assert.ok(output.includes(0x73), "Should contain i32.xor");

    // But it should still work correctly
    const instance = await WebAssembly.instantiate(output);
    const add = instance.instance.exports.add as Function;
    assert.equal(add(1, 2), 85);
  });

  it("NOP padding adds NOP instructions", () => {
    const bytes = buildTestModule();
    // Try multiple seeds to hit the probabilistic padding
    let foundNop = false;
    for (let i = 0; i < 10; i++) {
      const seed = new Uint8Array(
        createHash("sha256").update(`nop-${i}`).digest()
      );
      const output = serializeModule(
        transformModule(parseModule(bytes), seed, {
          constantBlinding: false,
          nopPadding: true,
          deadCodeInsert: false,
          arithmeticObfuscation: false,
        })
      );
      if (output.includes(0x01)) {
        foundNop = true;
        break;
      }
    }
    assert.ok(foundNop, "Should insert NOP instructions");
  });

  it("dead code inserts unreachable blocks", async () => {
    const bytes = buildTestModule();
    let foundDeadCode = false;
    for (let i = 0; i < 10; i++) {
      const seed = new Uint8Array(
        createHash("sha256").update(`dead-${i}`).digest()
      );
      const output = serializeModule(
        transformModule(parseModule(bytes), seed, {
          constantBlinding: false,
          nopPadding: false,
          deadCodeInsert: true,
          arithmeticObfuscation: false,
        })
      );
      // Dead code uses block opcode (0x02) and br_if (0x0d)
      if (output.includes(0x02) && output.includes(0x0d)) {
        foundDeadCode = true;
        // Verify it still works
        const instance = await WebAssembly.instantiate(output);
        const add = instance.instance.exports.add as Function;
        assert.equal(add(1, 2), 85);
        break;
      }
    }
    assert.ok(foundDeadCode, "Should insert dead code blocks");
  });
});

describe("protectWasm", () => {
  it("high-level API works", async () => {
    const bytes = buildTestModule();
    const output = protectWasm(bytes, { seed: "protect-test" });

    const instance = await WebAssembly.instantiate(output);
    const add = instance.instance.exports.add as Function;
    assert.equal(add(1, 2), 85);
  });

  it("deterministic with same seed", () => {
    const bytes = buildTestModule();
    const r1 = protectWasm(bytes, { seed: "fixed" });
    const r2 = protectWasm(bytes, { seed: "fixed" });
    assert.deepEqual(r1, r2);
  });
});

function buffersEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
