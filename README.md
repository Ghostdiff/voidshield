<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg">
    <img src="docs/assets/banner-light.svg" alt="Voidshield — Code protection for JavaScript & TypeScript" width="100%">
  </picture>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &nbsp;&middot;&nbsp;
  <a href="#serving-the-key">Serving the Key</a> &nbsp;&middot;&nbsp;
  <a href="#defense-layers">Defense Layers</a> &nbsp;&middot;&nbsp;
  <a href="#how-it-works">How It Works</a> &nbsp;&middot;&nbsp;
  <a href="#options">Options</a>
</p>

---

AES-encrypted strings, autonomous key rotation, and self-rewriting memory for JS/TS. Built as the defense layer against [REA](https://github.com/morluto/rea) — the AI reverse engineering agent. Add one plugin to your Vite config and every string in your bundle becomes ciphertext that mutates at runtime.

## Quick Start

Install the Vite plugin:

```bash
npm install @voidshield/vite
```

Add it to your Vite config:

```ts
// vite.config.ts
import { defineConfig } from "vite";
import voidshield from "@voidshield/vite";

export default defineConfig({
  plugins: [
    voidshield({
      seed: "my-app-v1",
      serverKeyEndpoint: "/__voidshield/key",
    }),
  ],
});
```

Build:

```bash
npx vite build
```

That's it. Every string in your bundle is now AES-128-CTR encrypted, control flow is flattened, identifiers are renamed, and dead code is injected.

<br/>

## Serving the Key

The build outputs a `.voidshield/` directory inside your build folder containing the AES key (16 bytes). Your server needs to serve it at the configured endpoint.

<details>
<summary><strong>Express</strong></summary>

```js
import express from "express";
import { readFileSync } from "fs";
import { join } from "path";

const app = express();

app.get("/__voidshield/key/:buildId", (req, res) => {
  const keyPath = join("dist/.voidshield", `${req.params.buildId}.bin`);
  res.set("Cache-Control", "no-store");
  res.set("Content-Type", "application/octet-stream");
  res.send(readFileSync(keyPath));
});

app.use(express.static("dist"));
app.listen(3000);
```

</details>

<details>
<summary><strong>Node.js HTTP</strong></summary>

```js
import { createServer } from "http";
import { readFileSync, existsSync } from "fs";
import { join, extname } from "path";

const DIST = "dist";
const KEY_DIR = join(DIST, ".voidshield");

createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");

  if (url.pathname.startsWith("/__voidshield/key/")) {
    const buildId = url.pathname.split("/").pop();
    const keyFile = join(KEY_DIR, `${buildId}.bin`);
    if (existsSync(keyFile)) {
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Cache-Control": "no-store",
      });
      return res.end(readFileSync(keyFile));
    }
    res.writeHead(404);
    return res.end("Key not found");
  }

  const filePath = join(DIST, url.pathname === "/" ? "index.html" : url.pathname);
  if (!existsSync(filePath)) {
    res.writeHead(404);
    return res.end("Not found");
  }
  res.writeHead(200);
  res.end(readFileSync(filePath));
}).listen(3000);
```

</details>

The key is fetched once on page load via sync XHR before any of your code runs. Without the key, every string in the bundle is ciphertext.

<br/>

## How It Works

```
                    Build Time                              Runtime
               ┌─────────────────┐                 ┌───────────────────────┐
               │                 │                 │                       │
  Source  ───► │  14 transform   │ ───►  Bundle    │  Sync XHR fetches     │
  code         │  passes         │   (AES cipher)  │  16-byte AES key      │
               │                 │                 │         │              │
               │  ► string enc   │                 │  AES decrypt ──►      │
               │  ► identifier   │                 │  re-encrypt with      │
               │    rename       │                 │  epoch key            │
               │  ► control flow │                 │         │              │
               │    flatten      │                 │  rotate every         │
               │  ► dead code    │                 │  ~600 calls / ~30s    │
               │  ► constant     │                 │         │              │
               │    blinding     │                 │  server key zeroed    │
               │  ► 9 more...    │                 │  from memory          │
               │                 │                 │                       │
               └─────────────────┘                 └───────────────────────┘
```

**Before** (your source):

```js
const API_KEY = "sk-secret-key-12345";
const endpoint = "https://api.example.com/v2/data";
```

**After** (in the bundle):

```js
var _w = typeof window !== "undefined" ? window : globalThis;
var _sk = _w.__vsKey || new Uint8Array(16);
// ... AES S-box, key expansion, CTR mode decrypt ...
var _i1 = [/* 76 encrypted bytes */];
var _i2 = [/* 112 encrypted bytes */];
// epoch key derived via HKDF, strings re-encrypted in memory
// server key zeroed, __vsKey deleted
delete _w.__vsKey;
```

Strings only exist as plaintext for the instant they're read. The epoch key rotates every ~600 calls or ~30 seconds, re-encrypting everything in memory with a new derived key.

<br/>

## Defense Layers

| Layer | What it does |
|:---|:---|
| **AES-128-CTR encryption** | Every string literal encrypted with a server-held 16-byte key. Without the key, the bundle is ciphertext. |
| **Autonomous key rotation** | Epoch keys derived via HKDF from the server key. Rotate every N calls + N seconds. Old keys zeroed from memory. |
| **Self-rewriting memory** | After initial AES decrypt, strings are immediately re-encrypted with the current epoch key. Memory pattern changes at every rotation. |
| **Polymorphic dispatch** | 3 structurally different decrypt implementations rotate each epoch. Different code path every cycle. |
| **Tripwire mesh** | 6 detection signals: timing anomaly, function integrity hash, memory length, eval in stack, DevTools height gap, `performance.now` precision. Response: poison the epoch key (silent mutation), not crash. |
| **Per-user fingerprint** | `fingerprintId` mixes into the build seed. Every copy has different variable names, control flow, and dead code. Traceable if leaked. |
| **Hardware-bound build** | Build fingerprint collects platform-specific hardware IDs (macOS `IOPlatformUUID`, Linux `machine-id`, Windows `MachineGuid`) via HKDF-SHA256. |
| **14 transform passes** | Control flow flattening, identifier rename, constant blinding, dead code, block reorder, property indirection, expression rewrite, nop padding, member key mangle, anti-debug, and more. |

<br/>

## Options

```ts
voidshield({
  // Deterministic seed — same seed = same output (default: random)
  seed: "my-app-v1",

  // Server endpoint for the AES key (enables AES-128-CTR mode)
  serverKeyEndpoint: "/__voidshield/key",

  // Per-user fingerprint — structurally unique output per copy
  fingerprintId: "user-47291",

  // Include/exclude files
  include: [/src\/core/],
  exclude: [/\.test\./, /node_modules/],

  // Toggle individual transforms (all on by default)
  pipeline: {
    stringEncrypt: true,        // AES-encrypt all string literals
    controlFlowFlatten: true,   // switch-dispatch control flow
    identifierRename: true,     // rename variables and functions
    deadCodeInsert: true,       // inject unreachable decoy code
    constantBlinding: true,     // hide numeric constants behind XOR
    blockReorder: true,         // shuffle basic blocks
    nopPadding: true,           // insert no-op instructions
    propertyIndirection: true,  // obj.x → obj[computed]
    memberKeyMangle: true,      // obfuscate property access keys
    expressionRewrite: true,    // algebraic expression transforms
    controlFlowDiversify: true, // structural variation per build
    antiDebug: true,            // debugger statement injection
    selfDefend: true,           // tripwire mesh
    runtimeDecrypt: true,       // key rotation + self-rewriting memory
  },
});
```

<br/>

## Packages

| Package | Description |
|:---|:---|
| [`@voidshield/vite`](packages/vite) | Vite plugin — one-line integration |
| [`@voidshield/core`](packages/core) | Transform engine, AES crypto, HKDF key derivation, fingerprinting |
| [`@voidshield/cli`](packages/cli) | CLI tool |
| [`@voidshield/runtime`](packages/runtime) | Runtime helpers |

### Platform packages

| Repo | Language |
|:---|:---|
| [voidshield-android](https://github.com/Ghostdiff/voidshield-android) | Kotlin / Gradle plugin |
| [voidshield-swift](https://github.com/Ghostdiff/voidshield-swift) | Swift package (iOS / macOS) |
| [voidshield-rust](https://github.com/Ghostdiff/voidshield-rust) | Rust crate |
| [voidshield-wasm](https://github.com/Ghostdiff/voidshield-wasm) | WASM bindings |

<br/>

## Requirements

- Node.js >= 22
- Vite >= 5

## License

MIT
