import { createHash } from "node:crypto";

export interface WasmRuntimeOptions {
  masterSecret: Uint8Array;
  onThreat?: (level: string, signals: string[]) => void;
}

export class WasmRuntime {
  private keyChain: KeyChain;
  private tripwire: TripwireMonitor;
  private selector: VariantSelector;

  constructor(private options: WasmRuntimeOptions) {
    this.keyChain = new KeyChain(options.masterSecret);
    this.tripwire = new TripwireMonitor();
    this.selector = new VariantSelector();
  }

  check(): ThreatReport {
    const report = this.tripwire.check();
    if (report.level !== "none") {
      this.options.onThreat?.(report.level, report.signals);
      if (this.tripwire.shouldRotate()) {
        this.keyChain.rotate();
        this.tripwire.reset();
      }
    }
    if (this.keyChain.shouldRotate()) {
      this.keyChain.rotate();
    }
    return report;
  }

  currentKey(): Uint8Array {
    return this.keyChain.currentKey();
  }

  selectVariant<T>(variants: T[]): T {
    return this.selector.select(variants);
  }

  computeHash(data: Uint8Array): Uint8Array {
    return new Uint8Array(createHash("sha256").update(data).digest());
  }

  verifyIntegrity(data: Uint8Array, expected: Uint8Array): boolean {
    const actual = this.computeHash(data);
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) diff |= actual[i]! ^ expected[i]!;
    return diff === 0;
  }
}

class KeyChain {
  private slot = 0;
  private key: Uint8Array;

  constructor(private masterSecret: Uint8Array) {
    this.key = this.derive(0);
  }

  currentKey(): Uint8Array {
    return new Uint8Array(this.key);
  }

  rotate(): void {
    this.slot++;
    this.key = this.derive(this.slot);
  }

  shouldRotate(): boolean {
    return this.slot === 0 || Math.floor(Date.now() / 60_000) % 5 === 0;
  }

  private derive(slot: number): Uint8Array {
    const input = Buffer.concat([
      this.masterSecret,
      Buffer.from(`voidshield:slot:${slot}`),
    ]);
    return new Uint8Array(createHash("sha256").update(input).digest());
  }
}

export type ThreatLevel = "none" | "low" | "medium" | "high";

export interface ThreatReport {
  level: ThreatLevel;
  signals: string[];
  timestamp: number;
}

class TripwireMonitor {
  private escalationCount = 0;

  check(): ThreatReport {
    const signals: string[] = [];

    if (this.detectTiming()) signals.push("timing_anomaly");
    if (this.detectDevTools()) signals.push("devtools_detected");
    if (this.detectIntegrity()) signals.push("integrity_violation");

    const level: ThreatLevel =
      signals.length === 0 ? "none" :
      signals.length === 1 ? "low" :
      signals.length === 2 ? "medium" : "high";

    if (level !== "none") this.escalationCount++;

    return { level, signals, timestamp: Date.now() };
  }

  shouldRotate(): boolean {
    return this.escalationCount >= 3;
  }

  reset(): void {
    this.escalationCount = 0;
  }

  private detectTiming(): boolean {
    const start = performance.now();
    for (let i = 0; i < 1000; i++) void 0;
    return performance.now() - start > 50;
  }

  private detectDevTools(): boolean {
    if (typeof process !== "undefined") {
      const args = process.execArgv?.join(" ") ?? "";
      return args.includes("--inspect") || args.includes("--debug");
    }
    return false;
  }

  private detectIntegrity(): boolean {
    const fn = Function.prototype.toString.call(Array.prototype.map);
    return !fn.includes("native code");
  }
}

class VariantSelector {
  private lastIndex = -1;
  private useCounts = new Map<number, number>();

  select<T>(variants: T[]): T {
    if (variants.length === 0) throw new Error("no variants");
    if (variants.length === 1) return variants[0]!;

    const candidates = [...Array(variants.length).keys()].filter(i => i !== this.lastIndex);
    const pool = candidates.length > 0 ? candidates : [...Array(variants.length).keys()];

    const minUse = Math.min(...pool.map(i => this.useCounts.get(i) ?? 0));
    const leastUsed = pool.filter(i => (this.useCounts.get(i) ?? 0) === minUse);

    const chosen = leastUsed[Math.floor(Math.random() * leastUsed.length)]!;
    this.lastIndex = chosen;
    this.useCounts.set(chosen, (this.useCounts.get(chosen) ?? 0) + 1);

    return variants[chosen]!;
  }
}

export function encryptDataSection(data: Uint8Array, key: number): Uint8Array {
  const result = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) {
    result[i] = data[i]! ^ (key & 0xff);
  }
  return result;
}

export function decryptDataSection(data: Uint8Array, key: number): Uint8Array {
  return encryptDataSection(data, key);
}
