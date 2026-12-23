import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFile, rm, mkdir, writeFile, access } from "node:fs/promises";
import { resolve } from "node:path";
import { tmpdir } from "node:os";

const exec = promisify(execFile);
const CLI = resolve(import.meta.dirname, "../dist/index.js");
const TEST_DIR = resolve(tmpdir(), `voidshield-cli-test-${Date.now()}`);
const SAMPLE = resolve(TEST_DIR, "sample.ts");

describe("CLI integration", () => {
  before(async () => {
    await mkdir(TEST_DIR, { recursive: true });
    await writeFile(
      SAMPLE,
      `function compute(x: number, y: number): number {
  const doubled = x * 2;
  const offset = y - 3;
  if (doubled > 10) {
    return doubled + offset;
  } else {
    return offset;
  }
}
`
    );
  });

  after(async () => {
    await rm(TEST_DIR, { recursive: true, force: true });
  });

  it("--version prints version", async () => {
    const { stdout } = await exec("node", [CLI, "--version"]);
    assert.match(stdout.trim(), /^voidshield \d+\.\d+\.\d+$/);
  });

  it("--help prints usage", async () => {
    const { stdout } = await exec("node", [CLI, "--help"]);
    assert.ok(stdout.includes("Usage:"));
    assert.ok(stdout.includes("protect"));
  });

  it("protect generates output directory", async () => {
    const outDir = resolve(TEST_DIR, "out1");
    await exec("node", [CLI, "protect", SAMPLE, "-o", outDir, "-n", "3"], {
      timeout: 30_000,
    });

    await access(resolve(outDir, "manifest.json"));
    await access(resolve(outDir, ".secret"));
    await access(resolve(outDir, "loader.mjs"));
    await access(resolve(outDir, "variants", "v0.bin"));
    await access(resolve(outDir, "variants", "v1.bin"));
    await access(resolve(outDir, "variants", "v2.bin"));
  });

  it("manifest has correct variant count", async () => {
    const outDir = resolve(TEST_DIR, "out2");
    await exec("node", [CLI, "protect", SAMPLE, "-o", outDir, "-n", "4"], {
      timeout: 30_000,
    });

    const manifest = JSON.parse(
      await readFile(resolve(outDir, "manifest.json"), "utf-8")
    );
    assert.equal(manifest.variantCount, 4);
    assert.equal(manifest.variants.length, 4);
  });

  it("variants have different hashes", async () => {
    const outDir = resolve(TEST_DIR, "out3");
    await exec("node", [CLI, "protect", SAMPLE, "-o", outDir, "-n", "3"], {
      timeout: 30_000,
    });

    const manifest = JSON.parse(
      await readFile(resolve(outDir, "manifest.json"), "utf-8")
    );
    const hashes = new Set(manifest.variants.map((v: any) => v.hash));
    assert.ok(hashes.size >= 2, "variants should have different hashes");
  });

  it("fingerprint flag sets manifest fingerprint", async () => {
    const outDir = resolve(TEST_DIR, "out4");
    await exec(
      "node",
      [CLI, "protect", SAMPLE, "-o", outDir, "-n", "2", "-f", "user-abc"],
      { timeout: 30_000 }
    );

    const manifest = JSON.parse(
      await readFile(resolve(outDir, "manifest.json"), "utf-8")
    );
    assert.equal(manifest.fingerprint, "user-abc");
  });

  it("shorthand: file without protect keyword works", async () => {
    const outDir = resolve(TEST_DIR, "out5");
    await exec("node", [CLI, SAMPLE, "-o", outDir, "-n", "2"], {
      timeout: 30_000,
    });

    const manifest = JSON.parse(
      await readFile(resolve(outDir, "manifest.json"), "utf-8")
    );
    assert.equal(manifest.variantCount, 2);
  });

  it("--init creates config file", async () => {
    const configDir = resolve(TEST_DIR, "config-test");
    await mkdir(configDir, { recursive: true });
    await exec("node", [CLI, "--init"], { cwd: configDir });

    const config = JSON.parse(
      await readFile(resolve(configDir, "voidshield.config.json"), "utf-8")
    );
    assert.equal(config.variants, 5);
    assert.equal(config.pipeline.expressionRewrite, true);
  });

  it("secret file is 32 bytes", async () => {
    const outDir = resolve(TEST_DIR, "out1");
    const secret = await readFile(resolve(outDir, ".secret"));
    assert.equal(secret.length, 32);
  });
});
