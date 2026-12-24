import { createCipheriv } from "node:crypto";
import type { TransformPipeline } from "./transforms.js";

function createSeededRng(seed: Uint8Array): () => number {
  let h = 0;
  for (const b of seed) h = (h * 31 + b) >>> 0;
  for (let i = 0; i < 5000; i++) {
    h = (h * 1664525 + 1013904223) >>> 0;
  }
  return () => {
    h = (h * 1664525 + 1013904223) >>> 0;
    return (h >>> 0) / 0xffffffff;
  };
}

// ═══════════════════════════════════════════════════════════════
// v5: Environment binding — browser-specific checks mixed into
// the decryption key. The decryptor runs fine in Node.js but
// produces garbage because the environment factor differs.
// ═══════════════════════════════════════════════════════════════

interface EnvCheck {
  code: string;        // JS expression evaluated at runtime
  browserResult: number; // what it returns in a real browser (0 or 1)
}

function createEnvChecks(rng: () => number): EnvCheck[] {
  // All available checks — a random subset is selected per build
  const allChecks: EnvCheck[] = [
    // Level 1: typeof checks (defeated by simple global mocking)
    { code: 'typeof document==="object"?1:0', browserResult: 1 },
    { code: 'typeof window==="object"?1:0', browserResult: 1 },
    { code: 'typeof navigator==="object"?1:0', browserResult: 1 },
    { code: 'typeof process==="undefined"?1:0', browserResult: 1 },
    { code: 'typeof global==="undefined"?1:0', browserResult: 1 },
    { code: 'typeof Buffer==="undefined"?1:0', browserResult: 1 },
    { code: 'typeof __dirname==="undefined"?1:0', browserResult: 1 },
    { code: 'typeof __filename==="undefined"?1:0', browserResult: 1 },
    { code: 'typeof module==="undefined"?1:0', browserResult: 1 },
    // Level 2: deep property checks (need deep mocks)
    { code: 'typeof document!=="undefined"&&typeof document.createElement==="function"?1:0', browserResult: 1 },
    { code: 'typeof navigator!=="undefined"&&typeof navigator.userAgent==="string"?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&typeof window.addEventListener==="function"?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&typeof window.setTimeout==="function"?1:0', browserResult: 1 },
    { code: 'typeof document!=="undefined"&&typeof document.querySelector==="function"?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&typeof window.getComputedStyle==="function"?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&typeof window.requestAnimationFrame==="function"?1:0', browserResult: 1 },
    // Level 3: behavioral checks (need JSDOM or real browser)
    { code: 'typeof document!=="undefined"&&document.createElement("div").nodeName==="DIV"?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&typeof window.location==="object"&&typeof window.location.href==="string"?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&typeof window.history==="object"&&typeof window.history.pushState==="function"?1:0', browserResult: 1 },
    // Level 4: native function detection (mock functions show JS source, not [native code])
    { code: 'typeof document!=="undefined"&&typeof document.createElement==="function"&&/\\[native code\\]/.test(document.createElement+"")?1:0', browserResult: 1 },
    { code: 'typeof document!=="undefined"&&typeof document.querySelector==="function"&&/\\[native code\\]/.test(document.querySelector+"")?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&typeof window.getComputedStyle==="function"&&/\\[native code\\]/.test(window.getComputedStyle+"")?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&typeof window.requestAnimationFrame==="function"&&/\\[native code\\]/.test(window.requestAnimationFrame+"")?1:0', browserResult: 1 },
    { code: 'typeof document!=="undefined"&&typeof document.createTextNode==="function"&&/\\[native code\\]/.test(document.createTextNode+"")?1:0', browserResult: 1 },
    // Level 5: object identity — Object.prototype.toString reveals internal [[Class]]
    // Mock objects return "[object Object]", real DOM objects return their true tag
    { code: 'typeof document!=="undefined"&&Object.prototype.toString.call(document)==="[object HTMLDocument]"?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&Object.prototype.toString.call(window)==="[object Window]"?1:0', browserResult: 1 },
    { code: 'typeof navigator!=="undefined"&&Object.prototype.toString.call(navigator)==="[object Navigator]"?1:0', browserResult: 1 },
    { code: 'typeof document!=="undefined"&&"defaultView" in document?1:0', browserResult: 1 },
    { code: 'typeof document!=="undefined"&&"doctype" in document?1:0', browserResult: 1 },
    // Level 6: property enumeration — real browser objects have hundreds of properties
    { code: 'typeof window!=="undefined"&&Object.getOwnPropertyNames(window).length>50?1:0', browserResult: 1 },
    { code: 'typeof window!=="undefined"&&"onmousemove" in window?1:0', browserResult: 1 },
    { code: 'typeof document!=="undefined"&&"onvisibilitychange" in document?1:0', browserResult: 1 },
  ];

  // Split checks by tier to guarantee coverage across all levels
  const tiers: EnvCheck[][] = [[], [], []];
  for (const check of allChecks) {
    if (check.code.includes('native code') || check.code.includes('Object.prototype.toString') ||
        check.code.includes('getOwnPropertyNames') || check.code.includes('onmousemove') ||
        check.code.includes('onvisibilitychange') || check.code.includes('defaultView') ||
        check.code.includes('doctype')) {
      tiers[2].push(check); // L4-L6: hard to mock
    } else if (check.code.includes('createElement') || check.code.includes('userAgent') ||
               check.code.includes('addEventListener') || check.code.includes('setTimeout') ||
               check.code.includes('querySelector') || check.code.includes('getComputedStyle') ||
               check.code.includes('requestAnimationFrame') || check.code.includes('nodeName') ||
               check.code.includes('location') || check.code.includes('history')) {
      tiers[1].push(check); // L2-L3: need mocks
    } else {
      tiers[0].push(check); // L1: typeof checks
    }
  }

  // Shuffle each tier independently
  for (const tier of tiers) {
    for (let i = tier.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [tier[i], tier[j]] = [tier[j], tier[i]];
    }
  }

  // Guarantee minimum from each tier, then fill randomly
  const minPerTier = [3, 4, 4]; // at least 3 L1, 4 L2-L3, 4 L4-L6
  const selected: EnvCheck[] = [];
  for (let t = 0; t < 3; t++) {
    const take = Math.min(minPerTier[t], tiers[t].length);
    selected.push(...tiers[t].splice(0, take));
  }

  // Pool remaining and fill to target count
  const remaining = [...tiers[0], ...tiers[1], ...tiers[2]];
  for (let i = remaining.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [remaining[i], remaining[j]] = [remaining[j], remaining[i]];
  }
  const targetCount = Math.floor(rng() * 5) + 14; // 14-18 total
  const extra = Math.min(targetCount - selected.length, remaining.length);
  selected.push(...remaining.slice(0, extra));

  // Final shuffle so tiers aren't grouped in output
  for (let i = selected.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [selected[i], selected[j]] = [selected[j], selected[i]];
  }

  return selected;
}

function computeEnvFactor(checks: EnvCheck[], prime: number, init: number): number {
  let h = init;
  for (const check of checks) {
    h = (Math.imul(h, prime) + check.browserResult) >>> 0;
  }
  return h % 256;
}

function computeEnvFactor32(checks: EnvCheck[], prime: number, init: number): number {
  let h = init;
  for (const check of checks) {
    h = (Math.imul(h, prime) + check.browserResult) >>> 0;
  }
  return h;
}

// ═══════════════════════════════════════════════════════════════
// v9: AES-128-CTR encryption
// Build-time uses Node crypto; runtime uses inline pure-JS AES.
// ═══════════════════════════════════════════════════════════════

const AES_SBOX = [
  99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118,
  202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192,
  183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21,
  4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117,
  9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132,
  83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207,
  208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168,
  81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210,
  205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115,
  96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219,
  224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121,
  231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8,
  186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138,
  112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158,
  225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223,
  140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22,
];

function aesCtrEncryptBuild(plaintext: Uint8Array, key: Uint8Array, nonce: Uint8Array): Uint8Array {
  const iv = Buffer.alloc(16);
  iv.set(nonce.slice(0, 12));
  const cipher = createCipheriv("aes-128-ctr", key, iv);
  return new Uint8Array(Buffer.concat([cipher.update(plaintext), cipher.final()]));
}

function buildAesNonce(envFactor: number, strIndex: number, buildSalt: number): Uint8Array {
  const nonce = new Uint8Array(12);
  nonce[0] = envFactor & 0xff;
  nonce[1] = (envFactor >>> 8) & 0xff;
  nonce[2] = (envFactor >>> 16) & 0xff;
  nonce[3] = (envFactor >>> 24) & 0xff;
  nonce[4] = strIndex & 0xff;
  nonce[5] = (strIndex >>> 8) & 0xff;
  nonce[6] = (strIndex >>> 16) & 0xff;
  nonce[7] = (strIndex >>> 24) & 0xff;
  nonce[8] = buildSalt & 0xff;
  nonce[9] = (buildSalt >>> 8) & 0xff;
  nonce[10] = (buildSalt >>> 16) & 0xff;
  nonce[11] = (buildSalt >>> 24) & 0xff;
  return nonce;
}

function generateRuntimeAes(sboxVar: string, xtimeVar: string, expandVar: string, blockVar: string): string {
  return `var ${sboxVar}=[${AES_SBOX.join(",")}];` +
    `function ${xtimeVar}(a){return((a<<1)^(((a>>7)&1)*27))&255}` +
    `function ${expandVar}(key){` +
      `var rk=new Uint8Array(176);rk.set(key);` +
      `var rc=[1,2,4,8,16,32,64,128,27,54];` +
      `for(var i=4;i<44;i++){` +
        `var t0=rk[(i-1)*4],t1=rk[(i-1)*4+1],t2=rk[(i-1)*4+2],t3=rk[(i-1)*4+3];` +
        `if(i%4===0){var tmp=t0;t0=${sboxVar}[t1]^rc[i/4-1];t1=${sboxVar}[t2];t2=${sboxVar}[t3];t3=${sboxVar}[tmp]}` +
        `rk[i*4]=rk[(i-4)*4]^t0;rk[i*4+1]=rk[(i-4)*4+1]^t1;rk[i*4+2]=rk[(i-4)*4+2]^t2;rk[i*4+3]=rk[(i-4)*4+3]^t3` +
      `}return rk}` +
    `function ${blockVar}(st,rk){` +
      `var i,r,t,c,a0,a1,a2,a3,x0,x1,x2,x3;` +
      `for(i=0;i<16;i++)st[i]^=rk[i];` +
      `for(r=1;r<=10;r++){` +
        `for(i=0;i<16;i++)st[i]=${sboxVar}[st[i]];` +
        `t=st[1];st[1]=st[5];st[5]=st[9];st[9]=st[13];st[13]=t;` +
        `t=st[2];st[2]=st[10];st[10]=t;t=st[6];st[6]=st[14];st[14]=t;` +
        `t=st[3];st[3]=st[15];st[15]=st[11];st[11]=st[7];st[7]=t;` +
        `if(r<10){for(c=0;c<4;c++){` +
          `i=c*4;a0=st[i];a1=st[i+1];a2=st[i+2];a3=st[i+3];` +
          `x0=${xtimeVar}(a0);x1=${xtimeVar}(a1);x2=${xtimeVar}(a2);x3=${xtimeVar}(a3);` +
          `st[i]=x0^x1^a1^a2^a3;st[i+1]=a0^x1^x2^a2^a3;` +
          `st[i+2]=a0^a1^x2^x3^a3;st[i+3]=x0^a0^a1^a2^x3}}` +
        `var ki=r*16;for(i=0;i<16;i++)st[i]^=rk[ki+i]` +
      `}}`;
}

function randHex(rng: () => number, len: number): string {
  let s = "";
  for (let i = 0; i < len; i++) s += Math.floor(rng() * 16).toString(16);
  return s;
}

function randName(rng: () => number, prefix: string): string {
  return `${prefix}${randHex(rng, 3 + Math.floor(rng() * 4))}`;
}

export function applyPostTransforms(
  code: string,
  seed: Uint8Array,
  pipeline: TransformPipeline,
  serverKey?: Uint8Array
): string {
  let result = code;
  if (pipeline.runtimeDecrypt) {
    result = wrapRuntimeDecryption(result, seed, serverKey);
  }
  if (pipeline.selfDefend) {
    result = injectSelfDefense(result, seed);
  }
  return result;
}

// ═══════════════════════════════════════════════════════════════
// Polymorphic hash scheme definitions
// Each scheme generates UNIQUE key-derivation JS code
// The build's machine-mixed seed selects which scheme and
// what constants to use — different machine = different scheme
// ═══════════════════════════════════════════════════════════════

interface HashScheme {
  name: string;
  generate(seeds: number[], varH: string, varS: string, varI: string): string;
  compute(seeds: number[]): number;
}

function createSchemes(rng: () => number): HashScheme[] {
  // Each scheme uses different random prime/basis constants
  // derived from the machine-mixed RNG, making them unique per build
  const fnvBasis = (Math.floor(rng() * 0xffffffff) | 0x80000000) >>> 0;
  const fnvPrime = (Math.floor(rng() * 0x00ffffff) | 0x01000000) >>> 0;
  const djbInit = (Math.floor(rng() * 0xffff) + 1000) >>> 0;
  const murmurC = (Math.floor(rng() * 0xffffffff) | 0x00100000) >>> 0;
  const jenkShift1 = Math.floor(rng() * 5) + 8;
  const jenkShift2 = Math.floor(rng() * 5) + 4;
  const jenkShift3 = Math.floor(rng() * 5) + 11;
  const polyA = (Math.floor(rng() * 0xffff) + 1) >>> 0;
  const polyB = (Math.floor(rng() * 0xffff) + 1) >>> 0;
  const polyC = (Math.floor(rng() * 0xffff)) >>> 0;

  return [
    // Scheme 0: Custom FNV variant with unique basis/prime
    {
      name: "fnv-custom",
      generate(seeds, vh, vs, vi) {
        return `var ${vh}=${fnvBasis}>>>0;` +
          `for(var ${vi}=0;${vi}<${vs}.length;${vi}++){` +
          `${vh}^=${vs}[${vi}]&255;${vh}=Math.imul(${vh},${fnvPrime})>>>0;` +
          `${vh}^=(${vs}[${vi}]>>>8)&255;${vh}=Math.imul(${vh},${fnvPrime})>>>0;` +
          `${vh}^=(${vs}[${vi}]>>>16)&255;${vh}=Math.imul(${vh},${fnvPrime})>>>0;` +
          `${vh}^=(${vs}[${vi}]>>>24)&255;${vh}=Math.imul(${vh},${fnvPrime})>>>0;` +
          `}`;
      },
      compute(seeds) {
        let h = fnvBasis >>> 0;
        for (const s of seeds) {
          h ^= s & 0xff; h = Math.imul(h, fnvPrime) >>> 0;
          h ^= (s >>> 8) & 0xff; h = Math.imul(h, fnvPrime) >>> 0;
          h ^= (s >>> 16) & 0xff; h = Math.imul(h, fnvPrime) >>> 0;
          h ^= (s >>> 24) & 0xff; h = Math.imul(h, fnvPrime) >>> 0;
        }
        return h;
      },
    },
    // Scheme 1: djb2 variant with custom init
    {
      name: "djb2-custom",
      generate(seeds, vh, vs, vi) {
        return `var ${vh}=${djbInit};` +
          `for(var ${vi}=0;${vi}<${vs}.length;${vi}++){` +
          `var _b=${vs}[${vi}];` +
          `${vh}=((${vh}<<5)+${vh}+(_b&255))>>>0;` +
          `${vh}=((${vh}<<5)+${vh}+((_b>>>8)&255))>>>0;` +
          `${vh}=((${vh}<<5)+${vh}+((_b>>>16)&255))>>>0;` +
          `${vh}=((${vh}<<5)+${vh}+((_b>>>24)&255))>>>0;` +
          `}`;
      },
      compute(seeds) {
        let h = djbInit;
        for (const s of seeds) {
          h = ((h << 5) + h + (s & 0xff)) >>> 0;
          h = ((h << 5) + h + ((s >>> 8) & 0xff)) >>> 0;
          h = ((h << 5) + h + ((s >>> 16) & 0xff)) >>> 0;
          h = ((h << 5) + h + ((s >>> 24) & 0xff)) >>> 0;
        }
        return h;
      },
    },
    // Scheme 2: MurmurHash-like
    {
      name: "murmur-custom",
      generate(seeds, vh, vs, vi) {
        return `var ${vh}=${seeds[0] ?? 0}>>>0;` +
          `for(var ${vi}=0;${vi}<${vs}.length;${vi}++){` +
          `${vh}^=${vs}[${vi}];` +
          `${vh}=Math.imul(${vh},${murmurC})>>>0;` +
          `${vh}^=${vh}>>>13;` +
          `${vh}=Math.imul(${vh},${murmurC})>>>0;` +
          `${vh}^=${vh}>>>15;` +
          `}`;
      },
      compute(seeds) {
        let h = (seeds[0] ?? 0) >>> 0;
        for (const s of seeds) {
          h ^= s; h = Math.imul(h, murmurC) >>> 0;
          h ^= h >>> 13; h = Math.imul(h, murmurC) >>> 0;
          h ^= h >>> 15;
        }
        return h;
      },
    },
    // Scheme 3: Jenkins one-at-a-time with custom shifts
    {
      name: "jenkins-custom",
      generate(seeds, vh, vs, vi) {
        return `var ${vh}=0;` +
          `for(var ${vi}=0;${vi}<${vs}.length;${vi}++){` +
          `var _b=${vs}[${vi}];` +
          `for(var _k=0;_k<4;_k++){` +
          `${vh}+=(_b>>>(_k*8))&255;` +
          `${vh}+=(${vh}<<${jenkShift1});` +
          `${vh}^=(${vh}>>>${jenkShift2});` +
          `${vh}=(${vh})>>>0;` +
          `}}` +
          `${vh}+=(${vh}<<3);${vh}^=(${vh}>>>${jenkShift3});${vh}+=(${vh}<<15);${vh}=${vh}>>>0;`;
      },
      compute(seeds) {
        let h = 0;
        for (const s of seeds) {
          for (let k = 0; k < 4; k++) {
            h += (s >>> (k * 8)) & 0xff;
            h += (h << jenkShift1);
            h ^= (h >>> jenkShift2);
            h = h >>> 0;
          }
        }
        h += (h << 3); h ^= (h >>> jenkShift3); h += (h << 15); h = h >>> 0;
        return h;
      },
    },
    // Scheme 4: Polynomial rolling with custom coefficients
    {
      name: "poly-custom",
      generate(seeds, vh, vs, vi) {
        return `var ${vh}=${polyC};` +
          `for(var ${vi}=0;${vi}<${vs}.length;${vi}++){` +
          `var _b=${vs}[${vi}];` +
          `${vh}=(Math.imul(${vh},${polyA})+(_b&255)+${polyB})>>>0;` +
          `${vh}=(Math.imul(${vh},${polyA})+((_b>>>8)&255)+${polyB})>>>0;` +
          `${vh}=(Math.imul(${vh},${polyA})+((_b>>>16)&255)+${polyB})>>>0;` +
          `${vh}=(Math.imul(${vh},${polyA})+((_b>>>24)&255)+${polyB})>>>0;` +
          `}`;
      },
      compute(seeds) {
        let h = polyC;
        for (const s of seeds) {
          h = (Math.imul(h, polyA) + (s & 0xff) + polyB) >>> 0;
          h = (Math.imul(h, polyA) + ((s >>> 8) & 0xff) + polyB) >>> 0;
          h = (Math.imul(h, polyA) + ((s >>> 16) & 0xff) + polyB) >>> 0;
          h = (Math.imul(h, polyA) + ((s >>> 24) & 0xff) + polyB) >>> 0;
        }
        return h;
      },
    },
  ];
}

// ═══════════════════════════════════════════════════════════════
// Polymorphic string table encodings
// ═══════════════════════════════════════════════════════════════

type TableEncoding = "flat" | "interleaved" | "delta" | "xor-chain";

function encodeTable(
  bytes: number[],
  encoding: TableEncoding,
  rng: () => number
): { encoded: number[]; decodeLine: (tblVar: string, idxVar: string) => string } {
  switch (encoding) {
    case "flat":
      return {
        encoded: bytes,
        decodeLine: (t, _j) => `${t}[_off+${_j}]`,
      };

    case "interleaved": {
      // Interleave real bytes with random junk at even/odd positions
      const encoded: number[] = [];
      for (let i = 0; i < bytes.length; i++) {
        encoded.push(bytes[i]);
        encoded.push(Math.floor(rng() * 256));
      }
      return {
        encoded,
        decodeLine: (t, _j) => `${t}[(_off+${_j})*2]`,
      };
    }

    case "delta": {
      // Delta encoding: each byte is difference from previous
      const encoded: number[] = [bytes[0] ?? 0];
      for (let i = 1; i < bytes.length; i++) {
        encoded.push(((bytes[i] - bytes[i - 1]) + 256) % 256);
      }
      return {
        encoded,
        decodeLine: (t, _j) =>
          `(function(){var _v=${t}[_off],_a=_v;for(var _q=1;_q<=${_j};_q++){_v=((_v+${t}[_off+_q])%256);_a=_v}return _a}())`,
      };
    }

    case "xor-chain": {
      // Each byte is XORed with the previous encoded byte
      const chainKey = Math.floor(rng() * 256);
      const encoded: number[] = [];
      let prev = chainKey;
      for (const b of bytes) {
        const enc = b ^ prev;
        encoded.push(enc);
        prev = enc;
      }
      return {
        encoded,
        decodeLine: (t, _j) =>
          `(function(){var _p=${chainKey},_a;for(var _q=0;_q<=${_j};_q++){_a=${t}[_off+_q]^_p;_p=${t}[_off+_q]}return _a}())`,
      };
    }
  }
}

// ═══════════════════════════════════════════════════════════════
// Main runtime decryption wrapper
// ═══════════════════════════════════════════════════════════════

function wrapRuntimeDecryption(code: string, seed: Uint8Array, serverKey?: Uint8Array): string {
  const rng = createSeededRng(seed);

  // Collect all encrypted string patterns
  interface StringEntry { bytes: number[]; key: number; }
  const entries: StringEntry[] = [];
  const replacements = new Map<string, number>();

  const XOR_PATTERN = /String\.fromCharCode\(\.\.\.\[\s*([\d\s,\n\t]+)\s*\]\.map\(\(_c\)\s*=>\s*_c\s*\^\s*(\d+)\)\)/g;
  let match;
  const tempPattern = new RegExp(XOR_PATTERN.source, "g");
  while ((match = tempPattern.exec(code)) !== null) {
    if (!replacements.has(match[0])) {
      const bytes = match[1].split(",").map(s => parseInt(s.trim())).filter(n => !isNaN(n));
      replacements.set(match[0], entries.length);
      entries.push({ bytes, key: parseInt(match[2]) });
    }
  }

  if (entries.length === 0) return code;

  // ── SELECT POLYMORPHIC SCHEME ──
  const schemes = createSchemes(rng);
  const schemeIndex = Math.floor(rng() * schemes.length);
  const scheme = schemes[schemeIndex];

  // ── SELECT TABLE ENCODING ──
  const encodings: TableEncoding[] = ["flat", "interleaved"];
  const encIndex = Math.floor(rng() * encodings.length);
  const selectedEncoding = encodings[encIndex];

  // ── GENERATE SEED CONSTANTS ──
  const seedCount = Math.floor(rng() * 5) + 6;
  const seeds: number[] = [];
  for (let i = 0; i < seedCount; i++) {
    seeds.push(Math.floor(rng() * 0xffffffff));
  }

  // Compute primary key using selected scheme
  const fullHash = scheme.compute(seeds);
  const pk = fullHash % 256;

  // ── v5: ENVIRONMENT BINDING ──
  const envChecks = createEnvChecks(rng);
  const envPrime = (Math.floor(rng() * 0xffff) | 0x1001) >>> 0;
  const envInit = (Math.floor(rng() * 0xffff) + 100) >>> 0;
  const envFactor = computeEnvFactor(envChecks, envPrime, envInit);

  // Anti-eval: poison value that differs when inside new Function()/eval
  // We use a constant that gets XORed in if stack-trace sniffing detects eval
  const antiEvalPoison = (Math.floor(rng() * 254) + 1);
  // In a real browser, antiEval contributes 0. In eval context, it contributes antiEvalPoison.
  // Build-time encryption assumes antiEval = 0, so eval context gets wrong key.

  // v7: Per-string environment key — the env factor is mixed with each string's
  // index so no single XOR delta can correct all strings simultaneously.
  const envSalt = (Math.floor(rng() * 0xfffe) + 1) >>> 0;

  // v8/v9: Server key support
  const hasServerKey = serverKey && serverKey.length > 0;
  const skLen = hasServerKey ? serverKey!.length : 0;

  // v9: AES-128-CTR mode — if server key is exactly 16 bytes, use AES
  const useAes = hasServerKey && serverKey!.length === 16;
  const aesBuildSalt = (Math.floor(rng() * 0xffffffff)) >>> 0;
  const envFactor32 = computeEnvFactor32(envChecks, envPrime, envInit);

  // ── BUILD STRING TABLE ──
  const rawTableBytes: number[] = [];
  const indexTable: number[][] = [];

  for (let si = 0; si < entries.length; si++) {
    const entry = entries[si];
    const offset = rawTableBytes.length;
    const secondaryKey = useAes ? 0 : Math.floor(rng() * 254) + 1;
    const perStrEnvKey = useAes ? 0 : (Math.imul(envFactor, si + envSalt) >>> 0) % 256;

    if (useAes) {
      // v9: AES-128-CTR encrypt
      const plaintext = new Uint8Array(entry.bytes.length);
      for (let bi = 0; bi < entry.bytes.length; bi++) {
        plaintext[bi] = entry.bytes[bi] ^ entry.key; // undo original XOR
      }
      const nonce = buildAesNonce(envFactor32, si, aesBuildSalt);
      const ciphertext = aesCtrEncryptBuild(plaintext, serverKey!, nonce);
      for (let bi = 0; bi < ciphertext.length; bi++) {
        rawTableBytes.push(ciphertext[bi]);
      }
      indexTable.push([offset, entry.bytes.length]);
    } else {
      // v8 fallback: XOR-based encryption
      for (let bi = 0; bi < entry.bytes.length; bi++) {
        const originalChar = entry.bytes[bi] ^ entry.key;
        let encrypted = originalChar ^ pk ^ secondaryKey ^ perStrEnvKey;
        if (hasServerKey) {
          encrypted ^= serverKey![(offset + bi) % skLen];
        }
        rawTableBytes.push(encrypted);
      }
      indexTable.push([offset, entry.bytes.length, secondaryKey]);
    }
  }

  // Apply table encoding (flat for AES, any for XOR)
  const effectiveEncoding = useAes ? "flat" as TableEncoding : selectedEncoding;
  const { encoded: tableBytes } = encodeTable(rawTableBytes, effectiveEncoding, rng);

  // ── GENERATE UNIQUE VARIABLE NAMES ──
  const fnName = randName(rng, "_d");
  const tblName = randName(rng, "_b");
  const idxName = randName(rng, "_i");
  const seedVarName = randName(rng, "_k");
  const hashVarName = randName(rng, "_h");
  const pkVarName = randName(rng, "_p");
  const itrName = randName(rng, "_j");
  const envVarName = randName(rng, "_e");
  const envKeyVarName = randName(rng, "_v");
  const aeVarName = randName(rng, "_a");

  // ── GENERATE SCATTERED SEED DECLARATIONS ──
  const seedVarNames: string[] = [];
  const scatteredDecls: string[] = [];
  for (let i = 0; i < seeds.length; i++) {
    const vn = randName(rng, "_s");
    seedVarNames.push(vn);
    scatteredDecls.push(`var ${vn}=0x${(seeds[i] >>> 0).toString(16)};`);
  }
  const gatherSeeds = `var ${seedVarName}=[${seedVarNames.join(",")}];`;

  // ── v5: GENERATE ENVIRONMENT CHECK CODE ──
  // Shuffle check order and scatter them across the IIFE
  const envCheckLines: string[] = [];
  envCheckLines.push(`var ${envVarName}=${envInit};`);
  for (const check of envChecks) {
    envCheckLines.push(
      `${envVarName}=(Math.imul(${envVarName},${envPrime})+(${check.code}))>>>0;`
    );
  }
  // v7: Keep envFactor as full 32-bit value — per-string key computed at runtime
  // envCheckLines already pushed envVarName computation

  // ── v5: ANTI-EVAL DETECTION ──
  const antiEvalCode =
    `var ${aeVarName}=0;` +
    `try{var _stk=new Error().stack||"";` +
    `if(/\\bnew Function\\b/.test(_stk)||/\\bFunction\\b/.test(_stk.split("\\n").slice(0,3).join(""))||` +
    `/\\beval\\b/.test(_stk.split("\\n").slice(0,4).join("")))` +
    `${aeVarName}=${antiEvalPoison};}catch(_x){}` +
    `${envVarName}=${envVarName}^${aeVarName};`;

  // v7: Per-string environment key variable
  const envSaltVarName = randName(rng, "_es");

  // v9: AES runtime variable names
  const sboxRtVar = randName(rng, "_sb");
  const xtimeRtVar = randName(rng, "_xt");
  const expandRtVar = randName(rng, "_ke");
  const blockRtVar = randName(rng, "_ab");
  const rkCacheVar = randName(rng, "_rk");
  const aesSaltVar = randName(rng, "_as");

  // ── BUILD DECRYPTION FUNCTION BODY ──
  const perStrEnvExpr = `(Math.imul(${envVarName},_n+${envSaltVarName})>>>0)%256`;

  // v8: Server key reference — read from window.__vsKey (Uint8Array fetched at page load)
  const skVarName = randName(rng, "_sk");
  const skXor = hasServerKey && !useAes
    ? `^${skVarName}[(_off+${itrName})%${skVarName}.length]`
    : ``;
  const skDecl = hasServerKey
    ? `var ${skVarName}=_w.__vsKey||new Uint8Array(${useAes ? 16 : 0});`
    : ``;

  // v10: Key rotation + self-rewriting variable names
  const epochVar = randName(rng, "_ep");
  const callCntVar = randName(rng, "_cc");
  const lastRotVar = randName(rng, "_lr");
  const epochKeyVar = randName(rng, "_ek");
  const protectedVar = randName(rng, "_pt");
  const deriveVar = randName(rng, "_dk");
  const rotateVar = randName(rng, "_ro");
  const variantIdxVar = randName(rng, "_vi");
  const tripwireVar = randName(rng, "_tw");
  const intHashVar = randName(rng, "_ih");

  // v10: Rotation parameters (randomized per build)
  const rotateEveryN = Math.floor(rng() * 500) + 500;   // 500-1000 calls
  const rotateEveryMs = Math.floor(rng() * 30000) + 30000; // 30-60 seconds

  let decryptBody: string;
  if (useAes) {
    // v9 base: AES-CTR decrypt into plaintext (used during init only)
    decryptBody =
      `var _e=${idxName}[_n],_off=_e[0],_len=_e[1];` +
      `var _nc=new Uint8Array(16);` +
      `_nc[0]=${envVarName}&255;_nc[1]=(${envVarName}>>>8)&255;` +
      `_nc[2]=(${envVarName}>>>16)&255;_nc[3]=(${envVarName}>>>24)&255;` +
      `_nc[4]=_n&255;_nc[5]=(_n>>>8)&255;_nc[6]=(_n>>>16)&255;_nc[7]=(_n>>>24)&255;` +
      `_nc[8]=${aesSaltVar}&255;_nc[9]=(${aesSaltVar}>>>8)&255;` +
      `_nc[10]=(${aesSaltVar}>>>16)&255;_nc[11]=(${aesSaltVar}>>>24)&255;` +
      `var _r="";` +
      `for(var _blk=0;_blk<Math.ceil(_len/16);_blk++){` +
        `var _cb=new Uint8Array(16);for(var _q=0;_q<12;_q++)_cb[_q]=_nc[_q];` +
        `_cb[12]=(_blk>>>24)&255;_cb[13]=(_blk>>>16)&255;_cb[14]=(_blk>>>8)&255;_cb[15]=_blk&255;` +
        `${blockRtVar}(_cb,${rkCacheVar});` +
        `for(var ${itrName}=0;${itrName}<16&&_blk*16+${itrName}<_len;${itrName}++)` +
          `_r+=String.fromCharCode(${tblName}[_off+_blk*16+${itrName}]^_cb[${itrName}])` +
      `}` +
      `return _r`;
  } else if (effectiveEncoding === "flat") {
    decryptBody =
      `var _e=${idxName}[_n],_r="",_off=_e[0],${envKeyVarName}=${perStrEnvExpr};` +
      `for(var ${itrName}=0;${itrName}<_e[1];${itrName}++)` +
      `_r+=String.fromCharCode(${tblName}[_off+${itrName}]^${pkVarName}^_e[2]^${envKeyVarName}${skXor});` +
      `return _r`;
  } else if (effectiveEncoding === "interleaved") {
    decryptBody =
      `var _e=${idxName}[_n],_r="",_off=_e[0],${envKeyVarName}=${perStrEnvExpr};` +
      `for(var ${itrName}=0;${itrName}<_e[1];${itrName}++)` +
      `_r+=String.fromCharCode(${tblName}[(_off+${itrName})*2]^${pkVarName}^_e[2]^${envKeyVarName}${skXor});` +
      `return _r`;
  } else {
    decryptBody =
      `var _e=${idxName}[_n],_r="",_off=_e[0],${envKeyVarName}=${perStrEnvExpr};` +
      `for(var ${itrName}=0;${itrName}<_e[1];${itrName}++)` +
      `_r+=String.fromCharCode(${tblName}[_off+${itrName}]^${pkVarName}^_e[2]^${envKeyVarName}${skXor});` +
      `return _r`;
  }

  // ── ASSEMBLE RUNTIME ──
  const globalRef = hasServerKey
    ? `var _w=typeof window!=="undefined"?window:typeof globalThis!=="undefined"?globalThis:this;`
    : ``;

  // v9: AES functions (only when useAes)
  const aesRuntime = useAes
    ? generateRuntimeAes(sboxRtVar, xtimeRtVar, expandRtVar, blockRtVar)
    : ``;
  const aesKeyExpand = useAes
    ? `var ${rkCacheVar}=${expandRtVar}(${skVarName});`
    : ``;
  const aesSaltDecl = useAes
    ? `var ${aesSaltVar}=${aesBuildSalt};`
    : ``;

  // ════════════════════════════════════════════════════════════════
  // v10: Autonomous Key Chain + Self-Rewriting + Polymorphism
  // After AES decryption, strings are re-encrypted with a rotating
  // epoch key derived via HKDF (AES-based). Memory pattern changes
  // every N calls and every N seconds. Multiple decrypt variants
  // rotate at each epoch. Tripwire mesh detects tampering.
  // ════════════════════════════════════════════════════════════════

  const v10InitBlock = useAes ? [
    // Derive epoch key using AES as HKDF: AES(expandedKey, [epoch, domainSep, envFactor])
    `function ${deriveVar}(ep){` +
      `var b=new Uint8Array(16);` +
      `b[0]=ep&255;b[1]=(ep>>>8)&255;b[2]=(ep>>>16)&255;b[3]=(ep>>>24)&255;` +
      `b[4]=0xDE;b[5]=0xAD;b[6]=0xBE;b[7]=0xEF;` + // domain separator
      `b[8]=${envVarName}&255;b[9]=(${envVarName}>>>8)&255;` +
      `b[10]=(${envVarName}>>>16)&255;b[11]=(${envVarName}>>>24)&255;` +
      `b[12]=0xCA;b[13]=0xFE;b[14]=0xBA;b[15]=0xBE;` +
      `${blockRtVar}(b,${rkCacheVar});return b}`,

    // Initial AES decrypt into plaintext array
    `var _raw=[];` +
    `for(var _n=0;_n<${idxName}.length;_n++){` +
      `var _initFn=function(_n){${decryptBody}};` +
      `_raw.push(_initFn(_n))}`,

    // Self-rewriting: re-encrypt all plaintext with epoch 0 key
    `var ${epochVar}=0;` +
    `var ${epochKeyVar}=${deriveVar}(0);` +
    `var ${protectedVar}=[];` +
    `for(var _n=0;_n<_raw.length;_n++){` +
      `var _s=_raw[_n];` +
      `var _p=new Uint8Array(_s.length);` +
      `for(var _j=0;_j<_s.length;_j++)` +
        `_p[_j]=_s.charCodeAt(_j)^${epochKeyVar}[_j&15];` +
      `${protectedVar}.push(_p)}`,

    // Clear plaintext and server key from memory (hardware-bound: transient key)
    `_raw.length=0;_raw=null;` +
    `for(var _z=0;_z<${skVarName}.length;_z++)${skVarName}[_z]=0;` +
    `delete _w.__vsKey;`,

    // Rotation state
    `var ${callCntVar}=0;` +
    `var ${lastRotVar}=Date.now();`,

    // Rotation function: derive new epoch key, re-encrypt table
    `function ${rotateVar}(){` +
      `var _old=${epochKeyVar};` +
      `${epochVar}++;` +
      `${epochKeyVar}=${deriveVar}(${epochVar});` +
      `for(var _n=0;_n<${protectedVar}.length;_n++){` +
        `var _p=${protectedVar}[_n];` +
        `for(var _j=0;_j<_p.length;_j++)` +
          `_p[_j]=_p[_j]^_old[_j&15]^${epochKeyVar}[_j&15]` +
      `}` +
      `${variantIdxVar}=(${variantIdxVar}+1)%3;` +
      `${callCntVar}=0;` +
      `${lastRotVar}=Date.now();` +
      `for(var _z=0;_z<16;_z++)_old[_z]=0` +
    `}`,

    // Polymorphic decrypt variants (3 structurally different implementations)
    `var ${variantIdxVar}=0;`,

    // Variant 0: forward string concat
    `function _dv0(_i){` +
      `var _p=${protectedVar}[_i],_r="";` +
      `for(var _j=0;_j<_p.length;_j++)` +
        `_r+=String.fromCharCode(_p[_j]^${epochKeyVar}[_j&15]);` +
      `return _r}`,

    // Variant 1: Uint8Array + fromCharCode.apply (backward fill)
    `function _dv1(_i){` +
      `var _p=${protectedVar}[_i],_u=new Uint8Array(_p.length);` +
      `for(var _j=_p.length-1;_j>=0;_j--)` +
        `_u[_j]=_p[_j]^${epochKeyVar}[_j&15];` +
      `return String.fromCharCode.apply(null,_u)}`,

    // Variant 2: Array + join via charCodeAt
    `function _dv2(_i){` +
      `var _p=${protectedVar}[_i],_a=new Array(_p.length),_k=${epochKeyVar};` +
      `for(var _j=0;_j<_p.length;_j++)` +
        `_a[_j]=String.fromCharCode(_p[_j]^_k[_j&15]);` +
      `return _a.join("")}`,

    // Tripwire: integrity hash of variant 0 source
    `var ${intHashVar}=0;` +
    `var _fs=_dv0.toString();` +
    `for(var _c=0;_c<_fs.length;_c++)` +
      `${intHashVar}=(${intHashVar}*31+_fs.charCodeAt(_c))|0;`,

    // Tripwire mesh: timing + integrity + environment + stack
    `function ${tripwireVar}(){` +
      // Timing: detect debugger breakpoint (loop should take <5ms)
      `var _t0=Date.now();` +
      `for(var _i=0;_i<200;_i++){void 0}` +
      `if(Date.now()-_t0>80){` +
        `${epochKeyVar}=${deriveVar}(0xDEAD);return}` +
      // Integrity: re-hash variant 0, compare
      `var _h=0,_s=_dv0.toString();` +
      `for(var _c=0;_c<_s.length;_c++)_h=(_h*31+_s.charCodeAt(_c))|0;` +
      `if(_h!==${intHashVar}){` +
        `${epochKeyVar}=${deriveVar}(0xDEAD);return}` +
      // Memory: check protected array hasn't been swapped
      `if(!${protectedVar}||${protectedVar}.length!==${idxName}.length){` +
        `${epochKeyVar}=${deriveVar}(0xDEAD);return}` +
      // Stack: detect eval/Function wrapper
      `try{var _stk=new Error().stack||"";` +
        `if(/\\beval\\b/.test(_stk.split("\\n").slice(0,5).join("")))` +
          `${epochKeyVar}=${deriveVar}(0xDEAD)}catch(_x){}` +
    `}`,

    // Run tripwire periodically
    `setInterval(${tripwireVar},${Math.floor(rng() * 3000) + 4000});`,

    // Main dispatch: rotate + select variant
    `return function(_n){` +
      `${callCntVar}++;` +
      `if(${callCntVar}>=${rotateEveryN}||Date.now()-${lastRotVar}>=${rotateEveryMs})` +
        `${rotateVar}();` +
      `return ${variantIdxVar}===0?_dv0(_n):${variantIdxVar}===1?_dv1(_n):_dv2(_n)}`,
  ].join("\n") : null;

  const runtime = `var ${fnName}=(function(){` +
    globalRef +
    // v9: AES implementation (S-box, key expand, block encrypt)
    aesRuntime +
    // Scattered seed declarations gathered into array
    scatteredDecls.join("") +
    gatherSeeds +
    // Hash computation using selected polymorphic scheme
    scheme.generate(seeds, hashVarName, seedVarName, itrName) +
    `var ${pkVarName}=${hashVarName}%256;` +
    // v5: Environment binding checks (scattered among other code)
    envCheckLines.join("") +
    // v5: Anti-eval detection
    antiEvalCode +
    // v7: Per-string env salt
    `var ${envSaltVarName}=${envSalt};` +
    // v8/v9: Server key from global (fetched by preloader)
    skDecl +
    // v9: Expand AES key once and cache
    aesKeyExpand +
    // v9: AES build salt for nonce
    aesSaltDecl +
    // String table
    `var ${tblName}=[${tableBytes.join(",")}];` +
    // Index table
    `var ${idxName}=[${indexTable.map(e => `[${e.join(",")}]`).join(",")}];` +
    // v10: Key rotation + self-rewriting + polymorphic dispatch, OR v9 direct decrypt
    (v10InitBlock
      ? v10InitBlock
      : `return function(_n){${decryptBody}}`) +
  `})();\n`;

  // ── REPLACE PATTERNS ──
  // Pass 1: replace String.fromCharCode(...) patterns
  let result = code;
  for (const [pattern, index] of replacements) {
    const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    result = result.replace(new RegExp(escaped.replace(/\s+/g, "\\s*"), "g"), `${fnName}(${index})`);
  }

  // Pass 2: catch double-wrapped patterns from property indirection
  const outerPattern = new RegExp(
    `String\\[${fnName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\(\\d+\\)\\]\\(\\.\\.\\.\\[\\s*([\\d\\s,\\n\\t]+)\\s*\\]\\.map\\(\\(_c\\)\\s*=>\\s*_c\\s*\\^\\s*(\\d+)\\)\\)`,
    "g"
  );

  let outerMatch;
  const outerReplacements = new Map<string, number>();
  while ((outerMatch = outerPattern.exec(result)) !== null) {
    if (!outerReplacements.has(outerMatch[0])) {
      const bytes = outerMatch[1].split(",").map((s: string) => parseInt(s.trim())).filter((n: number) => !isNaN(n));
      const key = parseInt(outerMatch[2]);
      const offset = rawTableBytes.length;
      const outerIdx = entries.length + outerReplacements.size;

      if (useAes) {
        const plaintext = new Uint8Array(bytes.length);
        for (let bi = 0; bi < bytes.length; bi++) plaintext[bi] = bytes[bi] ^ key;
        const nonce = buildAesNonce(envFactor32, outerIdx, aesBuildSalt);
        const ciphertext = aesCtrEncryptBuild(plaintext, serverKey!, nonce);
        for (let bi = 0; bi < ciphertext.length; bi++) rawTableBytes.push(ciphertext[bi]);
        indexTable.push([offset, bytes.length]);
      } else {
        const secondaryKey = Math.floor(rng() * 254) + 1;
        const perStrEnvKey = (Math.imul(envFactor, outerIdx + envSalt) >>> 0) % 256;
        for (let bi = 0; bi < bytes.length; bi++) {
          const originalChar = bytes[bi] ^ key;
          let encrypted = originalChar ^ pk ^ secondaryKey ^ perStrEnvKey;
          if (hasServerKey) encrypted ^= serverKey![(offset + bi) % skLen];
          rawTableBytes.push(encrypted);
        }
        indexTable.push([offset, bytes.length, secondaryKey]);
      }
      outerReplacements.set(outerMatch[0], outerIdx);
    }
  }

  if (outerReplacements.size > 0) {
    const { encoded: expandedBytes } = encodeTable(rawTableBytes, effectiveEncoding, rng);

    const expandedRuntime = `var ${fnName}=(function(){` +
      globalRef +
      aesRuntime +
      scatteredDecls.join("") +
      gatherSeeds +
      scheme.generate(seeds, hashVarName, seedVarName, itrName) +
      `var ${pkVarName}=${hashVarName}%256;` +
      envCheckLines.join("") +
      antiEvalCode +
      `var ${envSaltVarName}=${envSalt};` +
      skDecl +
      aesKeyExpand +
      aesSaltDecl +
      `var ${tblName}=[${expandedBytes.join(",")}];` +
      `var ${idxName}=[${indexTable.map(e => `[${e.join(",")}]`).join(",")}];` +
      (v10InitBlock
        ? v10InitBlock
        : `return function(_n){${decryptBody}}`) +
    `})();\n`;

    for (const [pattern, index] of outerReplacements) {
      const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      result = result.replace(new RegExp(escaped.replace(/\s+/g, "\\s*"), "g"), `${fnName}(${index})`);
    }

    return expandedRuntime + result;
  }

  return runtime + result;
}

// ═══════════════════════════════════════════════════════════════
// Self-defense injection
// ═══════════════════════════════════════════════════════════════

function injectSelfDefense(code: string, seed: Uint8Array): string {
  const rng = createSeededRng(seed);
  for (let i = 0; i < 100; i++) rng();

  const checkVar = randName(rng, "_c");
  const mutCountVar = randName(rng, "_mc");
  const intervalMs = Math.floor(rng() * 2000) + 1000;
  const thresholdMs = Math.floor(rng() * 50) + 50;
  const timingThreshold2 = Math.floor(rng() * 30) + 20;
  const perfVar = randName(rng, "_pf");

  // Tripwire mesh: multi-signal detection triggers mutation, not crash
  const selfDefense = `(function(){` +
    // Mutation counter — after N triggers, escalate response
    `var ${mutCountVar}=0;` +
    // Debugger statement on interval
    `setInterval(function(){debugger},${intervalMs});` +
    // Performance.now timing signal (higher precision than Date.now)
    `var ${perfVar}=typeof performance!=="undefined"&&performance.now?performance:` +
      `{now:function(){return Date.now()}};` +
    // Main tripwire check
    `var ${checkVar}=function(){` +
      // Signal 1: Timing — tight loop should be <thresholdMs
      `var _t1=${perfVar}.now();` +
      `for(var _i=0;_i<100;_i++){void 0}` +
      `var _dt=${perfVar}.now()-_t1;` +
      `if(_dt>${thresholdMs}){${mutCountVar}++}` +
      // Signal 2: DevTools detection — window.outerHeight vs innerHeight gap
      `try{if(typeof window!=="undefined"&&window.outerHeight-window.innerHeight>200)` +
        `${mutCountVar}++}catch(_e){}` +
      // Signal 3: Function.toString integrity — detects monkey-patching
      `try{if(!/\\[native code\\]/.test(Function.prototype.toString.toString()))` +
        `${mutCountVar}++}catch(_e){}` +
      // Signal 4: Performance.now precision — Chrome DevTools can reduce precision
      `var _t2=${perfVar}.now(),_t3=${perfVar}.now();` +
      `if(_t3===_t2){` + // exact same timestamp = reduced precision
        `var _ct=0;for(var _q=0;_q<50;_q++){` +
          `if(${perfVar}.now()===${perfVar}.now())_ct++}` +
        `if(_ct>40)${mutCountVar}++}` +
      // Mutation response: escalate based on trigger count
      `if(${mutCountVar}>=3){` +
        `try{` +
          `var _w=typeof window!=="undefined"?window:typeof globalThis!=="undefined"?globalThis:this;` +
          // Poison decode functions by replacing with garbage-returning versions
          `var _keys=Object.keys(_w);` +
          `for(var _k=0;_k<_keys.length;_k++){` +
            `if(_keys[_k].length>2&&_keys[_k][0]==="_"){` +
              `try{_w[_keys[_k]]=null}catch(_e){}` +
            `}` +
          `}` +
          // Reset mutation counter so it doesn't spam
          `${mutCountVar}=0` +
        `}catch(_e){}` +
      `}` +
    `};` +
    `setInterval(${checkVar},${Math.floor(intervalMs * 1.5)});` +
  `})();\n`;

  return selfDefense + code;
}
