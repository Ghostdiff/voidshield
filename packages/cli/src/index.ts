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
    apktool: { type: "string" },
    "build-tools": { type: "string" },
    keystore: { type: "string" },
    "ks-pass": { type: "string" },
    "key-alias": { type: "string" },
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
  voidshield protect-apk <file.apk> [options]
  voidshield <file> [options]

Commands:
  protect      Protect a JS/TS file with polymorphic variants
  protect-apk  Protect an Android APK with smali-level transforms

JS/TS Options:
  -o, --output <dir>       Output directory (default: voidshield-out)
  -n, --variants <count>   Number of variants to generate (default: 5)
  -f, --fingerprint <id>   Distribution ID for per-user fingerprinting

APK Options:
  -o, --output <dir>       Output directory (default: voidshield-out)
  -n, --variants <count>   Number of APK variants (default: 3)
  --apktool <path>         Path to apktool (default: apktool on PATH)
  --build-tools <path>     Android SDK build-tools dir (for zipalign/apksigner)
  --keystore <path>        Keystore for signing
  --ks-pass <pass>         Keystore password
  --key-alias <alias>      Key alias

General:
  --init                   Create voidshield.config.json with defaults
  -h, --help               Show this help
  -v, --version            Show version

Config:
  Place a voidshield.config.json in your project root to set defaults.
  CLI flags override config file values.
`);
  process.exit(0);
}

const config = await loadConfig(process.cwd());
const command = positionals[0];

if (command === "protect-apk") {
  const inputApk = positionals[1];
  if (!inputApk) {
    console.error("Error: no APK file specified\n  Usage: voidshield protect-apk <file.apk>");
    process.exit(1);
  }

  const { protectApk } = await import("@voidshield/android");
  await protectApk({
    inputApk,
    outputDir: values.output ?? config.output,
    variantCount: values.variants ? parseInt(values.variants, 10) : 3,
    apktoolPath: values.apktool,
    buildToolsPath: values["build-tools"],
    keystorePath: values.keystore,
    keystorePass: values["ks-pass"],
    keyAlias: values["key-alias"],
  });
} else if (command === "protect") {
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
  // Auto-detect: .apk → protect-apk, otherwise → protect
  const file = command!;
  if (file.endsWith(".apk")) {
    const { protectApk } = await import("@voidshield/android");
    await protectApk({
      inputApk: file,
      outputDir: values.output ?? config.output,
      variantCount: values.variants ? parseInt(values.variants, 10) : 3,
      apktoolPath: values.apktool,
      buildToolsPath: values["build-tools"],
      keystorePath: values.keystore,
      keystorePass: values["ks-pass"],
      keyAlias: values["key-alias"],
    });
  } else {
    await protect({
      inputFile: file,
      outputDir: values.output ?? config.output,
      variantCount: values.variants ? parseInt(values.variants, 10) : config.variants,
      distributionId: values.fingerprint ?? config.fingerprint,
      pipeline: config.pipeline,
      keychain: config.keychain,
    });
  }
}
