import { readFile, mkdir, writeFile } from "node:fs/promises";
import { resolve, basename, extname } from "node:path";
import {
  generateVariants,
  deriveKeyChain,
  generateMasterSecret,
  encryptVariant,
  serializeEncrypted,
  fingerprint as applyFingerprint,
  type TransformPipeline,
} from "@voidshield/core";

export interface ProtectOptions {
  inputFile: string;
  outputDir: string;
  variantCount: number;
  distributionId?: string;
  pipeline?: TransformPipeline;
  keychain?: {
    slotDuration: number;
    executionThreshold: number;
    totalSlots: number;
  };
}

export async function protect(options: ProtectOptions): Promise<void> {
  const { inputFile, outputDir, variantCount, distributionId } = options;
  const kc = options.keychain ?? {
    slotDuration: 300_000,
    executionThreshold: 100,
    totalSlots: 1000,
  };

  console.log(`Reading ${inputFile}...`);
  const source = await readFile(resolve(inputFile), "utf-8");

  const masterSecret = generateMasterSecret();
  const hardwareId = new Uint8Array(32);
  const chain = deriveKeyChain({
    masterSecret,
    hardwareId,
    ...kc,
  });

  // 3. Generate variants
  console.log(`Generating ${variantCount} polymorphic variants...`);
  const variants = await generateVariants(source, {
    count: variantCount,
    masterSeed: masterSecret,
    pipeline: options.pipeline,
  });

  // 4. Optionally fingerprint each variant
  const stamped = variants.map((v) => {
    if (distributionId) {
      const result = applyFingerprint(v.code, {
        distributionId,
        spread: "medium",
      });
      return { ...v, code: result.code, fpHash: result.fingerprint };
    }
    return v;
  });

  // 5. Encrypt each variant
  console.log("Encrypting variants...");
  const key = chain.current().key;
  const encrypted = stamped.map((v) => encryptVariant(v.code, key, v.index));

  // 6. Write output
  const outDir = resolve(outputDir);
  await mkdir(outDir, { recursive: true });
  await mkdir(resolve(outDir, "variants"), { recursive: true });

  // Write encrypted variant blobs
  for (const ev of encrypted) {
    const blob = serializeEncrypted(ev);
    await writeFile(
      resolve(outDir, "variants", `v${ev.index}.bin`),
      blob
    );
  }

  // Write manifest
  const name = basename(inputFile, extname(inputFile));
  const manifest = {
    name,
    version: "0.1.0",
    created: new Date().toISOString(),
    variantCount: encrypted.length,
    variants: encrypted.map((ev) => ({
      index: ev.index,
      file: `variants/v${ev.index}.bin`,
      hash: stamped[ev.index]!.hash,
    })),
    keychain: kc,
    fingerprint: distributionId ?? null,
  };

  await writeFile(
    resolve(outDir, "manifest.json"),
    JSON.stringify(manifest, null, 2)
  );

  // Write the master secret (in production: store in secure enclave)
  await writeFile(resolve(outDir, ".secret"), masterSecret);

  // Write the runtime loader
  await writeFile(resolve(outDir, "loader.mjs"), generateLoader(name));

  console.log(`\nProtected ${inputFile} → ${outDir}/`);
  console.log(`  ${encrypted.length} encrypted variants`);
  console.log(`  manifest.json — variant metadata`);
  console.log(`  loader.mjs — runtime loader`);
  console.log(`  .secret — master key (keep secure!)`);
  if (distributionId) {
    console.log(`  fingerprint: ${distributionId}`);
  }
}

function generateLoader(name: string): string {
  return `// Voidshield Runtime Loader — ${name}
// This file loads and executes a protected variant at runtime.
// In production, the master secret comes from a secure enclave, not disk.

import { readFile } from "node:fs/promises";
import { createHash, createHmac, createDecipheriv } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));

async function load() {
  const manifest = JSON.parse(
    await readFile(resolve(__dirname, "manifest.json"), "utf-8")
  );
  const secret = new Uint8Array(
    await readFile(resolve(__dirname, ".secret"))
  );

  // Derive current key (simplified — full version uses hardware-bound HKDF)
  const slot = Math.floor(Date.now() / manifest.keychain.slotDuration);
  const info = \`voidshield:v1:\${slot}\`;
  const key = new Uint8Array(
    createHmac("sha256", secret).update(info).digest()
  );

  // Pick a random variant
  const idx = Math.floor(Math.random() * manifest.variantCount);
  const variantPath = resolve(__dirname, manifest.variants[idx].file);
  const blob = new Uint8Array(await readFile(variantPath));

  // Deserialize: [4 bytes index][12 bytes iv][16 bytes tag][ciphertext]
  const iv = blob.slice(4, 16);
  const tag = blob.slice(16, 32);
  const ciphertext = blob.slice(32);

  const decipher = createDecipheriv("aes-256-gcm", key, iv, {
    authTagLength: 16,
  });
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);

  const code = decrypted.toString("utf-8");

  // Execute the decrypted variant
  const fn = new Function(code);
  return fn();
}

load().catch(console.error);
`;
}
