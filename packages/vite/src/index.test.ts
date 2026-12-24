import { describe, it } from "node:test";
import assert from "node:assert/strict";
import voidshield from "./index.js";

function makeChunk(fileName: string) {
  return { fileName };
}

describe("@voidshield/vite", () => {
  it("creates a plugin with correct name", () => {
    const plugin = voidshield();
    assert.equal(plugin.name, "voidshield");
  });

  it("enforces post position", () => {
    const plugin = voidshield();
    assert.equal(plugin.enforce, "post");
  });

  it("transforms JS files in build mode", async () => {
    const plugin = voidshield({ seed: "test-seed" });

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "build" });

    const renderChunk = plugin.renderChunk as Function;
    const result = await renderChunk(
      "function add(a, b) { const x = a * 2; return x + b; }",
      makeChunk("assets/app.js")
    );

    assert.ok(result, "should return transformed code");
    assert.ok(result.code, "should have code property");
    assert.ok(result.code.includes("function"), "should contain function");
  });

  it("skips transforms in dev mode", async () => {
    const plugin = voidshield();

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "serve" });

    const renderChunk = plugin.renderChunk as Function;
    const result = await renderChunk("const x = 1;", makeChunk("assets/app.js"));
    assert.equal(result, null, "should skip in dev mode");
  });

  it("skips non-JS chunks", async () => {
    const plugin = voidshield({ seed: "test" });

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "build" });

    const renderChunk = plugin.renderChunk as Function;
    const result = await renderChunk(
      "body { color: red; }",
      makeChunk("assets/style.css")
    );
    assert.equal(result, null, "should skip CSS chunks");
  });

  it("deterministic: same seed produces same output", async () => {
    const p1 = voidshield({ seed: "fixed-seed" });
    const p2 = voidshield({ seed: "fixed-seed" });

    (p1.configResolved as Function)({ command: "build" });
    (p2.configResolved as Function)({ command: "build" });

    const code = "function calc(x) { const doubled = x * 2; return doubled + 10; }";

    const r1 = await (p1.renderChunk as Function)(code, makeChunk("assets/app.js"));
    const r2 = await (p2.renderChunk as Function)(code, makeChunk("assets/app.js"));

    assert.equal(r1.code, r2.code);
  });

  it("different seeds produce different output", async () => {
    const p1 = voidshield({ seed: "seed-a" });
    const p2 = voidshield({ seed: "seed-b" });

    (p1.configResolved as Function)({ command: "build" });
    (p2.configResolved as Function)({ command: "build" });

    const code = "function calc(x) { const doubled = x * 2; return doubled + 10; }";

    const r1 = await (p1.renderChunk as Function)(code, makeChunk("assets/app.js"));
    const r2 = await (p2.renderChunk as Function)(code, makeChunk("assets/app.js"));

    assert.notEqual(r1.code, r2.code);
  });

  it("strips source maps (intentional for protection)", async () => {
    const plugin = voidshield({ seed: "test" });
    (plugin.configResolved as Function)({ command: "build" });

    const result = await (plugin.renderChunk as Function)(
      "function f() { const x = 42 * 2; return x; }",
      makeChunk("assets/app.js")
    );

    assert.equal(result.map, null);
  });

  it("can disable individual transforms", async () => {
    const plugin = voidshield({
      seed: "test",
      pipeline: {
        constantBlinding: false,
        deadCodeInsert: false,
      },
    });

    (plugin.configResolved as Function)({ command: "build" });

    const result = await (plugin.renderChunk as Function)(
      "function f(x) { return x * 2; }",
      makeChunk("assets/app.js")
    );

    assert.ok(result, "should still transform");
  });
});
