import { parse, print } from "@swc/core";
import { createHash, randomBytes } from "node:crypto";
import { applyTransforms, type TransformPipeline, DEFAULT_PIPELINE } from "./variants/transforms.js";

export interface TransformOptions {
  seed?: Uint8Array;
  pipeline?: TransformPipeline;
  filename?: string;
}

export interface TransformResult {
  code: string;
  hash: string;
}

export async function transformSource(
  source: string,
  options: TransformOptions = {}
): Promise<TransformResult> {
  const { pipeline = DEFAULT_PIPELINE, filename } = options;

  const seed = options.seed ?? new Uint8Array(randomBytes(32));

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

  const output = await print(ast, { minify: false });
  const hash = createHash("sha256").update(output.code).digest("hex");

  return { code: output.code, hash };
}
