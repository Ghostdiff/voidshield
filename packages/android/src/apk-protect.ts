import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFile, writeFile, readdir, mkdir, cp } from "node:fs/promises";
import { resolve, join, relative } from "node:path";
import { createHash } from "node:crypto";
import { generateMasterSecret } from "@voidshield/core";
import {
  parseSmaliClass,
  serializeSmaliClass,
} from "./smali-parser.js";
import {
  transformMethod,
  type SmaliPipeline,
  DEFAULT_SMALI_PIPELINE,
} from "./smali-transforms.js";

const exec = promisify(execFile);

export interface ApkProtectOptions {
  inputApk: string;
  outputDir: string;
  variantCount: number;
  pipeline?: SmaliPipeline;
  apktoolPath?: string;
  buildToolsPath?: string;
  keystorePath?: string;
  keystorePass?: string;
  keyAlias?: string;
}

export interface ApkVariant {
  index: number;
  apkPath: string;
  hash: string;
}

export async function protectApk(
  options: ApkProtectOptions
): Promise<ApkVariant[]> {
  const {
    inputApk,
    outputDir,
    variantCount,
    pipeline = DEFAULT_SMALI_PIPELINE,
    apktoolPath = "apktool",
    buildToolsPath,
  } = options;

  const outDir = resolve(outputDir);
  await mkdir(outDir, { recursive: true });

  // 1. Decompile APK
  const decompDir = resolve(outDir, "_decompiled");
  console.log(`Decompiling ${inputApk}...`);
  await exec(apktoolPath, ["d", "-f", "-o", decompDir, resolve(inputApk)], {
    timeout: 120_000,
  });

  // 2. Find all smali files
  const smaliFiles = await findSmaliFiles(decompDir);
  console.log(`Found ${smaliFiles.length} smali files`);

  // 3. Generate variants
  const masterSecret = generateMasterSecret();
  const variants: ApkVariant[] = [];

  for (let i = 0; i < variantCount; i++) {
    console.log(`Generating variant ${i + 1}/${variantCount}...`);

    const variantDir = resolve(outDir, `variant_${i}`);
    await cp(decompDir, variantDir, { recursive: true });

    const seed = deriveSeed(masterSecret, i);

    // Transform each smali file
    for (const smaliPath of smaliFiles) {
      const relPath = relative(decompDir, smaliPath);
      const targetPath = resolve(variantDir, relPath);
      const source = await readFile(smaliPath, "utf-8");

      const cls = parseSmaliClass(source);
      let methodIndex = 0;

      for (let m = 0; m < cls.methods.length; m++) {
        const method = cls.methods[m]!;
        // Skip abstract/native methods and constructors
        if (
          method.accessFlags.includes("abstract") ||
          method.accessFlags.includes("native") ||
          method.signature.includes("<init>") ||
          method.signature.includes("<clinit>")
        ) {
          continue;
        }

        const methodSeed = deriveMethodSeed(seed, methodIndex++);
        cls.methods[m] = transformMethod(method, methodSeed, pipeline);
      }

      const output = serializeSmaliClass(cls);
      await writeFile(targetPath, output);
    }

    // Rebuild APK
    const builtApk = resolve(outDir, `variant_${i}.apk`);
    console.log(`  Rebuilding APK...`);
    await exec(apktoolPath, ["b", "-o", builtApk, variantDir], {
      timeout: 120_000,
    });

    // Zipalign
    if (buildToolsPath) {
      const alignedApk = resolve(outDir, `variant_${i}_aligned.apk`);
      const zipalign = resolve(buildToolsPath, "zipalign");
      await exec(zipalign, ["-f", "4", builtApk, alignedApk]);

      // Sign if keystore provided
      if (options.keystorePath) {
        const apksigner = resolve(buildToolsPath, "apksigner");
        await exec(apksigner, [
          "sign",
          "--ks", options.keystorePath,
          "--ks-pass", `pass:${options.keystorePass ?? "android"}`,
          "--ks-key-alias", options.keyAlias ?? "key0",
          alignedApk,
        ]);
      }

      variants.push({
        index: i,
        apkPath: alignedApk,
        hash: await hashFile(alignedApk),
      });
    } else {
      variants.push({
        index: i,
        apkPath: builtApk,
        hash: await hashFile(builtApk),
      });
    }
  }

  // Write manifest
  const manifest = {
    name: resolve(inputApk).split("/").pop()?.replace(".apk", ""),
    version: "0.1.0",
    created: new Date().toISOString(),
    variantCount: variants.length,
    variants: variants.map((v) => ({
      index: v.index,
      file: relative(outDir, v.apkPath),
      hash: v.hash,
    })),
  };

  await writeFile(
    resolve(outDir, "manifest.json"),
    JSON.stringify(manifest, null, 2)
  );

  console.log(`\nProtected APK → ${outDir}/`);
  console.log(`  ${variants.length} variant APKs`);

  return variants;
}

async function findSmaliFiles(dir: string): Promise<string[]> {
  const results: string[] = [];
  const entries = await readdir(dir, { withFileTypes: true, recursive: true });

  for (const entry of entries) {
    if (entry.isFile() && entry.name.endsWith(".smali")) {
      const parentPath = entry.parentPath ?? entry.path;
      results.push(join(parentPath, entry.name));
    }
  }

  return results;
}

function deriveSeed(master: Uint8Array, index: number): Uint8Array {
  const seed = new Uint8Array(master.length + 4);
  seed.set(master);
  seed[master.length] = (index >>> 24) & 0xff;
  seed[master.length + 1] = (index >>> 16) & 0xff;
  seed[master.length + 2] = (index >>> 8) & 0xff;
  seed[master.length + 3] = index & 0xff;
  return seed;
}

function deriveMethodSeed(seed: Uint8Array, methodIndex: number): Uint8Array {
  const mseed = new Uint8Array(seed.length + 4);
  mseed.set(seed);
  mseed[seed.length] = (methodIndex >>> 24) & 0xff;
  mseed[seed.length + 1] = (methodIndex >>> 16) & 0xff;
  mseed[seed.length + 2] = (methodIndex >>> 8) & 0xff;
  mseed[seed.length + 3] = methodIndex & 0xff;
  return mseed;
}

async function hashFile(path: string): Promise<string> {
  const content = await readFile(path);
  return createHash("sha256").update(content).digest("hex");
}
