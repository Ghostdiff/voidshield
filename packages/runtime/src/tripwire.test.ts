import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { TripwireMonitor } from "./tripwire.js";

describe("TripwireMonitor", () => {
  it("reports none when no threats detected", () => {
    const monitor = new TripwireMonitor();
    const report = monitor.check();
    assert.equal(report.level, "none");
    assert.ok(report.timestamp > 0);
  });

  it("tracks escalation count", () => {
    const monitor = new TripwireMonitor();
    monitor.check();
    assert.equal(monitor.threatEscalation, 0);
  });

  it("shouldRotate returns false with no threats", () => {
    const monitor = new TripwireMonitor();
    monitor.check();
    assert.equal(monitor.shouldRotate(), false);
  });

  it("reset clears escalation", () => {
    const monitor = new TripwireMonitor();
    monitor.check();
    monitor.reset();
    assert.equal(monitor.threatEscalation, 0);
  });
});
