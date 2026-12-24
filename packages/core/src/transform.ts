import { parse, print } from "@swc/core";
import { createHash, randomBytes } from "node:crypto";
import { applyTransforms, applyModuleTransforms, type TransformPipeline, DEFAULT_PIPELINE } from "./variants/transforms.js";
import { applyPostTransforms } from "./variants/postTransforms.js";
import { collectBuildFingerprint, mixSeeds } from "./buildFingerprint.js";

export interface TransformOptions {
  seed?: Uint8Array;
  pipeline?: TransformPipeline;
  filename?: string;
  serverKey?: Uint8Array;
}

export interface TransformResult {
  code: string;
  hash: string;
}

// Machine fingerprint collected once per process
let cachedFingerprint: Uint8Array | null = null;

export async function transformSource(
  source: string,
  options: TransformOptions = {}
): Promise<TransformResult> {
  const { pipeline = DEFAULT_PIPELINE, filename } = options;

  const userSeed = options.seed ?? new Uint8Array(randomBytes(32));

  // Mix user seed with machine-specific entropy
  if (!cachedFingerprint) {
    cachedFingerprint = collectBuildFingerprint();
  }
  const seed = mixSeeds(userSeed, cachedFingerprint);

  const isTs =
    filename?.endsWith(".ts") ||
    filename?.endsWith(".tsx") ||
    source.includes(": ") ||
    false;

  const ast = await parse(source, {
    syntax: isTs ? "typescript" : "ecmascript",
    tsx: filename?.endsWith(".tsx"),
    jsx: filename?.endsWith(".jsx"),
    target: "es2022",
  });

  ast.body = ast.body.map((item: any) => {
    return applyTransforms(item, seed, pipeline);
  });

  ast.body = applyModuleTransforms(ast.body, seed, pipeline);

  const output = await print(ast, { minify: false });

  // Post-print text transforms: runtime decryption wrapper + self-defense
  const finalCode = applyPostTransforms(output.code, seed, pipeline, options.serverKey);

  const hash = createHash("sha256").update(finalCode).digest("hex");

  return { code: finalCode, hash };
}
