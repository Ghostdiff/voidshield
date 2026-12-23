import { parse, print } from "@swc/core";
import { createHash, randomBytes } from "node:crypto";
import { applyTransforms, type TransformPipeline, DEFAULT_PIPELINE } from "./transforms.js";

export interface VariantOptions {
  count: number;
  pipeline?: TransformPipeline;
  masterSeed?: Uint8Array;
}

export interface GeneratedVariant {
  index: number;
  code: string;
  hash: string;
}

export async function generateVariants(
  source: string,
  options: VariantOptions
): Promise<GeneratedVariant[]> {
  const { count, pipeline = DEFAULT_PIPELINE, masterSeed } = options;

  const ast = await parse(source, {
    syntax: "typescript",
    target: "es2022",
  });

  const seed0 = masterSeed ?? new Uint8Array(randomBytes(32));
  const variants: GeneratedVariant[] = [];

  for (let i = 0; i < count; i++) {
    const seed = deriveSeed(seed0, i);

    const transformedAst = structuredClone(ast);

    transformedAst.body = transformedAst.body.map((item: any) => {
      return applyTransforms(item, seed, pipeline);
    });

    const output = await print(transformedAst, { minify: false });

    variants.push({
      index: i,
      code: output.code,
      hash: hashCode(output.code),
    });
  }

  return variants;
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

function hashCode(code: string): string {
  return createHash("sha256").update(code).digest("hex");
}
