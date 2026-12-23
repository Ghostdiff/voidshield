#!/usr/bin/env node

import { parseArgs } from "node:util";
import { protect } from "./protect.js";
import { loadConfig } from "./config.js";

const { values, positionals } = parseArgs({
  args: process.argv.slice(2),
  options: {
    output: { type: "string", short: "o" },
    variants: { type: "string", short: "n" },
    fingerprint: { type: "string", short: "f" },
    help: { type: "boolean", short: "h", default: false },
    version: { type: "boolean", short: "v", default: false },
    init: { type: "boolean", default: false },
  },
  allowPositionals: true,
  strict: true,
});

if (values.version) {
  console.log("voidshield 0.1.0");
  process.exit(0);
}

if (values.init) {
  const { writeFile } = await import("node:fs/promises");
  const template = {
    output: "voidshield-out",
    variants: 5,
    pipeline: {
      expressionRewrite: true,
      constantBlinding: true,
      controlFlowDiversify: true,
      deadCodeInsert: true,
      blockReorder: true,
    },
    keychain: {
      slotDuration: 300000,
      executionThreshold: 100,
      totalSlots: 1000,
    },
  };
  await writeFile("voidshield.config.json", JSON.stringify(template, null, 2) + "\n");
  console.log("Created voidshield.config.json");
  process.exit(0);
}

if (values.help || positionals.length === 0) {
  console.log(`
voidshield — self-mutating code protection

Usage:
  voidshield protect <file.ts|file.js> [options]
  voidshield <file> [options]

Options:
  -o, --output <dir>       Output directory (default: voidshield-out)
  -n, --variants <count>   Number of variants to generate (default: 5)
  -f, --fingerprint <id>   Distribution ID for per-user fingerprinting

General:
  --init                   Create voidshield.config.json with defaults
  -h, --help               Show this help
  -v, --version            Show version

Config:
  Place a voidshield.config.json in your project root to set defaults.
  CLI flags override config file values.

Platform plugins (recommended):
  JS/TS:    npm install @voidshield/vite     → plugins: [voidshield()]
  Android:  plugins { id("com.voidshield") } → Gradle build integration
`);
  process.exit(0);
}

const config = await loadConfig(process.cwd());
const command = positionals[0];

if (command === "protect") {
  const inputFile = positionals[1];
  if (!inputFile) {
    console.error("Error: no input file specified\n  Usage: voidshield protect <file>");
    process.exit(1);
  }

  await protect({
    inputFile,
    outputDir: values.output ?? config.output,
    variantCount: values.variants ? parseInt(values.variants, 10) : config.variants,
    distributionId: values.fingerprint ?? config.fingerprint,
    pipeline: config.pipeline,
    keychain: config.keychain,
  });
} else {
  // Shorthand: treat first positional as input file
  await protect({
    inputFile: command!,
    outputDir: values.output ?? config.output,
    variantCount: values.variants ? parseInt(values.variants, 10) : config.variants,
    distributionId: values.fingerprint ?? config.fingerprint,
    pipeline: config.pipeline,
    keychain: config.keychain,
  });
}
