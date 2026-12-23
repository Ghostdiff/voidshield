import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

export interface VoidshieldConfig {
  output: string;
  variants: number;
  fingerprint?: string;
  pipeline: {
    expressionRewrite: boolean;
    constantBlinding: boolean;
    controlFlowDiversify: boolean;
    deadCodeInsert: boolean;
    blockReorder: boolean;
  };
  keychain: {
    slotDuration: number;
    executionThreshold: number;
    totalSlots: number;
  };
}

const DEFAULTS: VoidshieldConfig = {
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
    slotDuration: 300_000,
    executionThreshold: 100,
    totalSlots: 1000,
  },
};

export async function loadConfig(dir: string): Promise<VoidshieldConfig> {
  const configPath = resolve(dir, "voidshield.config.json");
  try {
    const raw = await readFile(configPath, "utf-8");
    const parsed = JSON.parse(raw);
    return merge(DEFAULTS, parsed);
  } catch {
    return { ...DEFAULTS };
  }
}

function merge(defaults: VoidshieldConfig, overrides: Partial<VoidshieldConfig>): VoidshieldConfig {
  return {
    output: overrides.output ?? defaults.output,
    variants: overrides.variants ?? defaults.variants,
    fingerprint: overrides.fingerprint ?? defaults.fingerprint,
    pipeline: {
      ...defaults.pipeline,
      ...(overrides.pipeline ?? {}),
    },
    keychain: {
      ...defaults.keychain,
      ...(overrides.keychain ?? {}),
    },
  };
}
