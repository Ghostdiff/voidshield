export { parseModule, serializeModule, type WasmModule, type WasmSection } from "./wasm-parser.js";
export { transformModule, type WasmPipeline, DEFAULT_PIPELINE } from "./wasm-transform.js";
export { WasmRuntime, type WasmRuntimeOptions, type ThreatReport, type ThreatLevel, encryptDataSection, decryptDataSection } from "./runtime.js";
import { parseModule, serializeModule } from "./wasm-parser.js";
import { transformModule, type WasmPipeline, DEFAULT_PIPELINE } from "./wasm-transform.js";
import { createHash, randomBytes } from "node:crypto";

export interface ProtectOptions {
  seed?: string;
  pipeline?: Partial<WasmPipeline>;
}

export function protectWasm(wasmBytes: Uint8Array, options: ProtectOptions = {}): Uint8Array {
  const seedStr = options.seed ?? randomBytes(32).toString("hex");
  const seed = createHash("sha256").update(seedStr).digest();

  const pipeline: WasmPipeline = { ...DEFAULT_PIPELINE, ...options.pipeline };

  const mod = parseModule(wasmBytes);
  const transformed = transformModule(mod, new Uint8Array(seed), pipeline);
  return serializeModule(transformed);
}
