import type { Plugin } from "vite";
import { createHash, randomBytes } from "node:crypto";
import { transformSource, type TransformPipeline } from "@voidshield/core";

export interface VoidshieldOptions {
  exclude?: (string | RegExp)[];
  include?: (string | RegExp)[];
  seed?: string;
  pipeline?: Partial<TransformPipeline>;
}

const DEFAULT_EXCLUDE = [
  /node_modules/,
  /\.test\./,
  /\.spec\./,
  /__tests__/,
  /\.d\.ts$/,
];

const CODE_EXTENSIONS = /\.(js|ts|jsx|tsx|mjs|cjs)$/;

export default function voidshield(options: VoidshieldOptions = {}): Plugin {
  const excludePatterns = [...DEFAULT_EXCLUDE, ...(options.exclude ?? [])];
  const includePatterns = options.include ?? [];

  const buildSeed = options.seed
    ? createHash("sha256").update(options.seed).digest()
    : randomBytes(32);

  const pipeline: TransformPipeline = {
    expressionRewrite: true,
    constantBlinding: true,
    controlFlowDiversify: true,
    deadCodeInsert: true,
    blockReorder: true,
    ...options.pipeline,
  };

  let enabled = true;

  return {
    name: "voidshield",
    enforce: "post",

    configResolved(config) {
      // Only protect production builds
      enabled = config.command === "build";
    },

    async transform(code, id) {
      if (!enabled) return null;
      if (!CODE_EXTENSIONS.test(id)) return null;
      if (shouldExclude(id, excludePatterns, includePatterns)) return null;

      // Per-file seed: build seed + file path → deterministic per file per build
      const fileSeed = deriveFileSeed(buildSeed, id);

      try {
        const result = await transformSource(code, {
          seed: fileSeed,
          pipeline,
          filename: id,
        });

        return {
          code: result.code,
          map: null, // source maps intentionally stripped — this is protection
        };
      } catch {
        // If a file fails to transform, pass it through unchanged
        // rather than breaking the build
        return null;
      }
    },
  };
}

function shouldExclude(
  id: string,
  excludePatterns: (string | RegExp)[],
  includePatterns: (string | RegExp)[]
): boolean {
  // If include patterns exist, file must match at least one
  if (includePatterns.length > 0) {
    const included = includePatterns.some((p) => matches(id, p));
    if (!included) return true;
  }

  // Check exclusions
  return excludePatterns.some((p) => matches(id, p));
}

function matches(id: string, pattern: string | RegExp): boolean {
  if (typeof pattern === "string") {
    return id.includes(pattern);
  }
  return pattern.test(id);
}

function deriveFileSeed(buildSeed: Buffer | Uint8Array, filePath: string): Uint8Array {
  const hash = createHash("sha256");
  hash.update(buildSeed);
  hash.update(filePath);
  return new Uint8Array(hash.digest());
}

export { type TransformPipeline } from "@voidshield/core";
