import { describe, it } from "node:test";
import assert from "node:assert/strict";
import voidshield from "./index.js";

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

    // Simulate build config
    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "build" });

    const transform = plugin.transform as Function;
    const result = await transform(
      "function add(a, b) { const x = a * 2; return x + b; }",
      "/src/app.js"
    );

    assert.ok(result, "should return transformed code");
    assert.ok(result.code, "should have code property");
    assert.ok(result.code.includes("function"), "should contain function");
  });

  it("skips transforms in dev mode", async () => {
    const plugin = voidshield();

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "serve" });

    const transform = plugin.transform as Function;
    const result = await transform("const x = 1;", "/src/app.js");
    assert.equal(result, null, "should skip in dev mode");
  });

  it("skips node_modules by default", async () => {
    const plugin = voidshield({ seed: "test" });

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "build" });

    const transform = plugin.transform as Function;
    const result = await transform(
      "const x = 1;",
      "/node_modules/lodash/index.js"
    );
    assert.equal(result, null, "should skip node_modules");
  });

  it("skips test files by default", async () => {
    const plugin = voidshield({ seed: "test" });

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "build" });

    const transform = plugin.transform as Function;
    const result = await transform("const x = 1;", "/src/app.test.ts");
    assert.equal(result, null, "should skip test files");
  });

  it("skips non-JS files", async () => {
    const plugin = voidshield({ seed: "test" });

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "build" });

    const transform = plugin.transform as Function;
    const result = await transform("body { color: red; }", "/src/style.css");
    assert.equal(result, null, "should skip CSS files");
  });

  it("respects custom exclude patterns", async () => {
    const plugin = voidshield({
      seed: "test",
      exclude: [/analytics/],
    });

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "build" });

    const transform = plugin.transform as Function;
    const result = await transform(
      "const x = 1;",
      "/src/analytics/tracker.js"
    );
    assert.equal(result, null, "should skip excluded patterns");
  });

  it("respects include patterns", async () => {
    const plugin = voidshield({
      seed: "test",
      include: [/src\/core/],
    });

    const configResolved = plugin.configResolved as Function;
    configResolved({ command: "build" });

    const transform = plugin.transform as Function;

    const included = await transform(
      "function f() { const x = 42 * 2; return x; }",
      "/src/core/payment.ts"
    );
    assert.ok(included, "should transform included files");

    const excluded = await transform(
      "const x = 1;",
      "/src/utils/helper.ts"
    );
    assert.equal(excluded, null, "should skip non-included files");
  });

  it("deterministic: same seed produces same output", async () => {
    const p1 = voidshield({ seed: "fixed-seed" });
    const p2 = voidshield({ seed: "fixed-seed" });

    (p1.configResolved as Function)({ command: "build" });
    (p2.configResolved as Function)({ command: "build" });

    const code = "function calc(x) { const doubled = x * 2; return doubled + 10; }";

    const r1 = await (p1.transform as Function)(code, "/src/app.js");
    const r2 = await (p2.transform as Function)(code, "/src/app.js");

    assert.equal(r1.code, r2.code);
  });

  it("different seeds produce different output", async () => {
    const p1 = voidshield({ seed: "seed-a" });
    const p2 = voidshield({ seed: "seed-b" });

    (p1.configResolved as Function)({ command: "build" });
    (p2.configResolved as Function)({ command: "build" });

    const code = "function calc(x) { const doubled = x * 2; return doubled + 10; }";

    const r1 = await (p1.transform as Function)(code, "/src/app.js");
    const r2 = await (p2.transform as Function)(code, "/src/app.js");

    assert.notEqual(r1.code, r2.code);
  });

  it("strips source maps (intentional for protection)", async () => {
    const plugin = voidshield({ seed: "test" });
    (plugin.configResolved as Function)({ command: "build" });

    const result = await (plugin.transform as Function)(
      "function f() { const x = 42 * 2; return x; }",
      "/src/app.js"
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

    const result = await (plugin.transform as Function)(
      "function f(x) { return x * 2; }",
      "/src/app.js"
    );

    assert.ok(result, "should still transform");
  });
});
