import { readFile } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import {
  deriveKeyChain,
  decryptVariant,
  deserializeEncrypted,
} from "@voidshield/core";
import { TripwireMonitor } from "./tripwire.js";
import { VariantSelector, type VariantEntry } from "./selector.js";

export interface RuntimeOptions {
  manifestPath: string;
  secretPath?: string;
  onThreat?: (level: string, signals: string[]) => void;
}

interface Manifest {
  name: string;
  variantCount: number;
  variants: VariantEntry[];
  keychain: {
    slotDuration: number;
    executionThreshold: number;
    totalSlots: number;
  };
}

export class VoidshieldRuntime {
  private manifest!: Manifest;
  private secret!: Uint8Array;
  private baseDir!: string;
  private tripwire = new TripwireMonitor();
  private selector = new VariantSelector();
  private chain!: ReturnType<typeof deriveKeyChain>;
  private initialized = false;

  constructor(private options: RuntimeOptions) {}

  async init(): Promise<void> {
    this.baseDir = dirname(resolve(this.options.manifestPath));

    this.manifest = JSON.parse(
      await readFile(resolve(this.options.manifestPath), "utf-8")
    );

    const secretPath =
      this.options.secretPath ?? resolve(this.baseDir, ".secret");
    this.secret = new Uint8Array(await readFile(secretPath));

    this.chain = deriveKeyChain({
      masterSecret: this.secret,
      hardwareId: new Uint8Array(32), // placeholder for real hardware binding
      slotDuration: this.manifest.keychain.slotDuration,
      executionThreshold: this.manifest.keychain.executionThreshold,
      totalSlots: this.manifest.keychain.totalSlots,
    });

    this.initialized = true;
  }

  async execute<T = unknown>(): Promise<T> {
    if (!this.initialized) await this.init();

    // 1. Tripwire check — detect tampering
    const threat = this.tripwire.check();
    if (threat.level !== "none") {
      this.options.onThreat?.(threat.level, threat.signals);
      // On threat: rotate key immediately
      if (this.tripwire.shouldRotate()) {
        this.chain.rotate();
        this.tripwire.reset();
      }
    }

    // 2. Check if key rotation is due
    if (this.chain.shouldRotate(this.selector.executionCount)) {
      this.chain.rotate();
    }

    // 3. Select a variant
    const entry = this.selector.select(this.manifest.variants);

    // 4. Load + decrypt
    const blobPath = resolve(this.baseDir, entry.file);
    const blob = new Uint8Array(await readFile(blobPath));
    const encrypted = deserializeEncrypted(blob);

    const key = this.chain.current().key;
    const code = decryptVariant(encrypted, key);

    // 5. Execute
    const fn = new Function(code);
    return fn() as T;
  }

  async loadCode(): Promise<string> {
    if (!this.initialized) await this.init();

    const entry = this.selector.select(this.manifest.variants);
    const blobPath = resolve(this.baseDir, entry.file);
    const blob = new Uint8Array(await readFile(blobPath));
    const encrypted = deserializeEncrypted(blob);
    const key = this.chain.current().key;
    return decryptVariant(encrypted, key);
  }

  get stats() {
    return {
      executions: this.selector.executionCount,
      threats: this.tripwire.threatEscalation,
      variants: this.manifest?.variantCount ?? 0,
    };
  }
}
