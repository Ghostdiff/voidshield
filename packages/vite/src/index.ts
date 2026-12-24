import type { Plugin, IndexHtmlTransformResult } from "vite";
import { createHash, randomBytes } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { transformSource, type TransformPipeline } from "@voidshield/core";

export interface VoidshieldOptions {
  exclude?: (string | RegExp)[];
  include?: (string | RegExp)[];
  seed?: string;
  pipeline?: Partial<TransformPipeline>;
  serverKeyEndpoint?: string;
  /** Per-user fingerprint ID — makes every copy structurally unique and traceable if leaked */
  fingerprintId?: string;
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

  // Per-user fingerprint: mix fingerprintId into the seed so every copy
  // has structurally unique variable names, control flow, dead code choices
  const baseSeed = options.seed
    ? createHash("sha256").update(options.seed).digest()
    : randomBytes(32);
  const buildSeed = options.fingerprintId
    ? createHash("sha256").update(baseSeed).update("fp:" + options.fingerprintId).digest()
    : baseSeed;

  const pipeline: TransformPipeline = {
    expressionRewrite: true,
    constantBlinding: true,
    controlFlowDiversify: true,
    deadCodeInsert: true,
    blockReorder: true,
    nopPadding: true,
    stringEncrypt: true,
    antiDebug: true,
    identifierRename: true,
    controlFlowFlatten: true,
    propertyIndirection: true,
    memberKeyMangle: true,
    runtimeDecrypt: true,
    selfDefend: true,
    ...options.pipeline,
  };

  // v9: Generate 16-byte AES-128 server key if endpoint configured
  const serverKeyEndpoint = options.serverKeyEndpoint;
  const serverKey = serverKeyEndpoint
    ? new Uint8Array(randomBytes(16))
    : undefined;
  const buildId = createHash("sha256").update(buildSeed).digest("hex").slice(0, 16);

  let enabled = true;
  let outDir = "";

  return {
    name: "voidshield",
    enforce: "post",

    configResolved(config) {
      enabled = config.command === "build";
      outDir = config.build.outDir;
    },

    transformIndexHtml(): IndexHtmlTransformResult | void {
      if (!enabled || !serverKeyEndpoint || !serverKey) return;

      return [
        {
          tag: "script",
          attrs: { type: "text/javascript" },
          children: `(function(){` +
            `var e="${serverKeyEndpoint}/${buildId}";` +
            `var x=new XMLHttpRequest();` +
            `x.open("GET",e,false);` +
            `x.overrideMimeType("text/plain;charset=x-user-defined");` +
            `x.send();` +
            `if(x.status===200){` +
            `var t=x.responseText,a=new Uint8Array(t.length);` +
            `for(var i=0;i<t.length;i++)a[i]=t.charCodeAt(i)&255;` +
            `var w=typeof window!=="undefined"?window:typeof globalThis!=="undefined"?globalThis:this;` +
            `w.__vsKey=a` +
            `}` +
            `})()`,
          injectTo: "head-prepend",
        },
      ];
    },

    async renderChunk(code, chunk) {
      if (!enabled) return null;
      if (!chunk.fileName.endsWith(".js")) return null;

      const fileSeed = deriveFileSeed(buildSeed, chunk.fileName);

      try {
        const result = await transformSource(code, {
          seed: fileSeed,
          pipeline,
          filename: chunk.fileName,
          serverKey,
        });

        return {
          code: result.code,
          map: null,
        };
      } catch {
        return null;
      }
    },

    writeBundle() {
      if (!serverKey || !serverKeyEndpoint) return;

      const keyDir = join(outDir, ".voidshield");
      mkdirSync(keyDir, { recursive: true });
      writeFileSync(join(keyDir, `${buildId}.bin`), serverKey);
      writeFileSync(
        join(keyDir, "manifest.json"),
        JSON.stringify({ buildId, keyFile: `${buildId}.bin`, endpoint: serverKeyEndpoint })
      );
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
