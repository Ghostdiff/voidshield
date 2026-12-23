export type ThreatLevel = "none" | "low" | "medium" | "high";

export interface TripwireResult {
  triggered: boolean;
  level: ThreatLevel;
  signals: string[];
}

export interface TripwireConfig {
  timing: boolean;
  integrity: boolean;
  environment: boolean;
  memory: boolean;
  behavioral: boolean;
  hardware: boolean;
}

export const DEFAULT_TRIPWIRE_CONFIG: TripwireConfig = {
  timing: true,
  integrity: true,
  environment: true,
  memory: true,
  behavioral: true,
  hardware: true,
};

export function checkTripwires(config: TripwireConfig = DEFAULT_TRIPWIRE_CONFIG): TripwireResult {
  const signals: string[] = [];

  if (config.timing) {
    const timing = checkTiming();
    if (timing) signals.push(timing);
  }

  if (config.environment) {
    const env = checkEnvironment();
    if (env) signals.push(env);
  }

  if (config.integrity) {
    const integrity = checkIntegrity();
    if (integrity) signals.push(integrity);
  }

  const level = classifyThreat(signals.length);

  return {
    triggered: signals.length > 0,
    level,
    signals,
  };
}

// Timing check: measure execution speed of a known-cost operation
// Debugger stepping makes it 10-100x slower
function checkTiming(): string | null {
  const iterations = 10000;
  const start = performance.now();

  let acc = 0;
  for (let i = 0; i < iterations; i++) {
    acc = (acc * 1664525 + 1013904223) >>> 0;
  }

  const elapsed = performance.now() - start;

  // 10K iterations of integer math should take < 1ms
  // Under a debugger or Frida: 50-500ms
  if (elapsed > 10) {
    return `timing:${elapsed.toFixed(1)}ms`;
  }

  // Use acc to prevent dead code elimination
  if (acc === 0) void 0;

  return null;
}

// Environment check: detect DevTools, Node inspector, known analysis tools
function checkEnvironment(): string | null {
  // Check for Node.js inspector
  if (typeof process !== "undefined") {
    const execArgv = process.execArgv || [];
    for (const arg of execArgv) {
      if (arg.includes("--inspect") || arg.includes("--debug")) {
        return "env:node-inspector";
      }
    }
  }

  // Check for browser DevTools (when running in browser/Electron)
  if (typeof window !== "undefined") {
    const devtools = (window as any).__REACT_DEVTOOLS_GLOBAL_HOOK__;
    if (devtools) return "env:devtools";

    // Console timing trick
    const start = performance.now();
    // debugger statement detection: if DevTools is open, this pauses
    // We skip actual `debugger` to avoid blocking — use regex check instead
    const fnStr = Function.prototype.toString.call(console.log);
    if (fnStr.includes("native code") === false) {
      return "env:console-hook";
    }
  }

  return null;
}

// Integrity check: verify own code hasn't been modified
function checkIntegrity(): string | null {
  // In production: check checksum of the runtime module
  // For now: verify critical function signatures haven't been patched
  const fnStr = checkTiming.toString();
  if (!fnStr.includes("iterations") || !fnStr.includes("1664525")) {
    return "integrity:function-modified";
  }
  return null;
}

function classifyThreat(signalCount: number): ThreatLevel {
  if (signalCount === 0) return "none";
  if (signalCount === 1) return "low";
  if (signalCount <= 3) return "medium";
  return "high";
}
