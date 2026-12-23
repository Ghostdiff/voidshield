# Voidshield

Self-mutating code protection. Your binary contains nothing — the code is a ghost that never stops moving.

## What it does

Voidshield wraps your sensitive functions in six defense layers that operate autonomously — no server required:

1. **Autonomous Key Chain** — Keys rotate every N minutes + every N executions, derived from hardware-bound secrets via HKDF
2. **Algorithm Polymorphism** — 100+ structurally different variants of each function, one active at a time
3. **Self-Rewriting Code** — Memory pattern changes after every execution, seeded by device entropy
4. **Hardware-Bound Keys** — Master secret sealed in Secure Enclave / TPM / TEE, never exportable
5. **Tripwire Mesh** — Multi-signal detection (timing, integrity, environment, memory) triggers mutation, not crash
6. **Per-User Fingerprint** — Every copy is structurally unique, traceable if leaked

Reverse engineer it — you find the void.

## Install

```bash
npm install voidshield
```

## Usage

```bash
# Initialize
npx voidshield init

# Protect sensitive code
npx voidshield protect src/core/pricing.ts --variants 50 --rotation 5m

# Package with per-user fingerprint
npx voidshield package --distribution-id user-47291
```

## Why

Every existing protection tool is broken:

| Tool | Problem |
|---|---|
| Denuvo | Zero uncracked titles as of April 2026 |
| VMProtect | Static — analyze once, done forever |
| ProGuard/R8 | AI reads the output in seconds |
| Jscrambler | JS only, per-build (not per-session) |
| Guardsquare | Mobile only, enterprise pricing |

Voidshield is **dynamic** (mutates per session), **universal** (JS/TS now, native coming), and **offline** (no server dependency).

## Packages

| Package | What |
|---|---|
| `@voidshield/core` | Variant generation, key chain, crypto, fingerprinting, tripwires, metamorphic engine |
| `@voidshield/runtime` | Embedded runtime (WASM) — manages rotation, detection, mutation at execution time |
| `@voidshield/cli` | Developer CLI — protect, build, package commands |

## Status

**Phase 1: JavaScript/TypeScript protection** — in progress

## License

MIT
