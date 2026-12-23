export type ThreatLevel = "none" | "low" | "medium" | "high";

export interface ThreatReport {
  level: ThreatLevel;
  signals: string[];
  timestamp: number;
}

export class TripwireMonitor {
  private history: ThreatReport[] = [];
  private escalationCount = 0;

  check(): ThreatReport {
    const signals: string[] = [];

    if (this.detectDebuggerTiming()) signals.push("timing_anomaly");
    if (this.detectEnvironment()) signals.push("debug_environment");
    if (this.detectIntegrity()) signals.push("integrity_violation");

    const level = this.classify(signals);
    const report: ThreatReport = {
      level,
      signals,
      timestamp: Date.now(),
    };

    this.history.push(report);
    if (this.history.length > 100) this.history.shift();

    if (level !== "none") this.escalationCount++;

    return report;
  }

  get threatEscalation(): number {
    return this.escalationCount;
  }

  shouldRotate(): boolean {
    return this.escalationCount >= 3;
  }

  reset(): void {
    this.escalationCount = 0;
  }

  private classify(signals: string[]): ThreatLevel {
    if (signals.length === 0) return "none";
    if (signals.length === 1) return "low";
    if (signals.length === 2) return "medium";
    return "high";
  }

  private detectDebuggerTiming(): boolean {
    const start = performance.now();
    // Debugger breakpoints cause >100ms pauses on a no-op
    for (let i = 0; i < 1000; i++) void 0;
    const elapsed = performance.now() - start;
    return elapsed > 50;
  }

  private detectEnvironment(): boolean {
    // Node inspector detection
    if (typeof process !== "undefined") {
      const execArgs = process.execArgv?.join(" ") ?? "";
      if (execArgs.includes("--inspect") || execArgs.includes("--debug")) {
        return true;
      }
    }
    return false;
  }

  private detectIntegrity(): boolean {
    // Check if core functions have been monkey-patched
    const fnStr = Function.prototype.toString.call(Array.prototype.map);
    return !fnStr.includes("native code");
  }
}
