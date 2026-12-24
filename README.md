# Voidshield

Code protection for JavaScript and TypeScript. Strings are AES-encrypted, keys rotate at runtime, and every copy is structurally unique.

## Quick start

```bash
npm install @voidshield/vite
```

Add the plugin to your Vite config:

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

## Serving the key

The build outputs a `.voidshield/` directory inside your build folder containing the AES key (16 bytes). Your server needs to serve this key at the endpoint you configured.

**Express example:**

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

The key is fetched once on page load via sync XHR before any of your code runs. Without the key, every string in the bundle is ciphertext.

## Options

```ts
voidshield({
  // Deterministic seed — same seed = same output (default: random)
  seed: "my-app-v1",

  // Server endpoint for the AES key (enables AES-128-CTR encryption)
  serverKeyEndpoint: "/__voidshield/key",

  // Per-user fingerprint — different variable names, control flow, dead code per copy
  fingerprintId: "user-47291",

  // Include/exclude files
  include: [/src\/core/],
  exclude: [/\.test\./, /node_modules/],

  // Toggle individual transforms (all enabled by default)
  pipeline: {
    stringEncrypt: true,       // AES-encrypt all string literals
    controlFlowFlatten: true,  // switch-dispatch control flow
    identifierRename: true,    // rename variables and functions
    deadCodeInsert: true,      // inject unreachable decoy code
    constantBlinding: true,    // hide numeric constants behind XOR
    blockReorder: true,        // shuffle basic blocks
    nopPadding: true,          // insert no-op instructions
    propertyIndirection: true, // obj.x -> obj[computed]
    memberKeyMangle: true,     // obfuscate property access keys
    antiDebug: true,           // debugger statement injection
    selfDefend: true,          // tripwire mesh (timing, integrity, devtools detection)
    runtimeDecrypt: true,      // autonomous key rotation + self-rewriting memory
    expressionRewrite: true,   // algebraic expression transforms
    controlFlowDiversify: true,// structural variation per build
  },
});
```

## What happens to your code

**Before** (your source):

```js
const API_KEY = "sk-secret-key-12345";
const endpoint = "https://api.example.com/v2/data";
```

**After** (in the bundle):

```js
var _w = typeof window !== "undefined" ? window : globalThis;
var _sk = _w.__vsKey || new Uint8Array(16);
// ... AES S-box, key expansion, CTR decrypt ...
var _i1 = [/* encrypted bytes */];
// String 0: 76 encrypted bytes → decrypted on access
// String 1: 112 encrypted bytes → decrypted on access
// Server key zeroed from memory after init
delete _w.__vsKey;
```

Strings only exist as plaintext for the instant they're used. The epoch key rotates every ~600 calls or ~30 seconds, re-encrypting everything in memory with a new key.

## Defense layers

| Layer | What it does |
|---|---|
| **AES-128-CTR encryption** | Every string literal encrypted with a server-held key. Without the key, the bundle is ciphertext. |
| **Autonomous key rotation** | Epoch keys derived via HKDF from the server key. Rotate every N calls + N seconds. Old keys zeroed. |
| **Self-rewriting memory** | After AES decrypt, strings are re-encrypted with the epoch key. Memory pattern changes at every rotation. |
| **Polymorphic dispatch** | 3 structurally different decrypt implementations. Active variant rotates each epoch. |
| **Tripwire mesh** | Timing loops, function integrity hash, memory length check, eval detection, DevTools gap, perf precision. Triggers key poisoning (mutation), not crash. |
| **Per-user fingerprint** | `fingerprintId` mixes into the build seed. Every copy has different variable names, control flow, and dead code. Traceable if leaked. |
| **Hardware-bound build** | Build fingerprint collects platform-specific hardware IDs (macOS IOPlatformUUID, Linux machine-id, Windows MachineGuid) and derives keys via HKDF-SHA256. |
| **14 transform passes** | Control flow flattening, identifier rename, constant blinding, dead code injection, block reorder, property indirection, expression rewrite, and more. |

## Packages

| Package | Description |
|---|---|
| [`@voidshield/vite`](packages/vite) | Vite plugin — one-line integration |
| [`@voidshield/core`](packages/core) | Transform engine, crypto, key derivation, fingerprinting |
| [`@voidshield/cli`](packages/cli) | CLI tool |
| [`@voidshield/runtime`](packages/runtime) | Runtime helpers |

## Platform packages (separate repos)

| Repo | Language |
|---|---|
| [voidshield-android](https://github.com/Ghostdiff/voidshield-android) | Kotlin / Gradle plugin |
| [voidshield-swift](https://github.com/Ghostdiff/voidshield-swift) | Swift package (iOS/macOS) |
| [voidshield-rust](https://github.com/Ghostdiff/voidshield-rust) | Rust crate |
| [voidshield-wasm](https://github.com/Ghostdiff/voidshield-wasm) | WASM bindings |

## Requirements

- Node.js >= 22
- Vite >= 5.0

## License

MIT
