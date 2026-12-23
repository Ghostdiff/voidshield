import { randomBytes } from "node:crypto";

export interface RewriteResult {
  scrambled: Uint8Array;
  pattern: Uint8Array;
}

// Scramble code bytes in memory using a device-entropy-seeded XOR pattern
// Each rewrite produces a different pattern, so memory dumps always differ
export function scrambleInMemory(
  code: Uint8Array,
  entropy?: Uint8Array
): RewriteResult {
  const pattern = entropy ?? gatherEntropy();
  const scrambled = new Uint8Array(code.length);

  for (let i = 0; i < code.length; i++) {
    scrambled[i] = code[i] ^ pattern[i % pattern.length];
  }

  return { scrambled, pattern };
}

export function unscramble(
  scrambled: Uint8Array,
  pattern: Uint8Array
): Uint8Array {
  const code = new Uint8Array(scrambled.length);

  for (let i = 0; i < scrambled.length; i++) {
    code[i] = scrambled[i] ^ pattern[i % pattern.length];
  }

  return code;
}

// Wipe a buffer by overwriting with random data then zeros
export function secureClear(buf: Uint8Array): void {
  const noise = randomBytes(buf.length);
  buf.set(new Uint8Array(noise));
  buf.fill(0);
}

// Gather device entropy for scramble seeding
function gatherEntropy(): Uint8Array {
  const sources: number[] = [];

  // High-resolution time (nanosecond jitter)
  const hrtime = process.hrtime.bigint();
  for (let i = 0; i < 8; i++) {
    sources.push(Number((hrtime >> BigInt(i * 8)) & 0xffn));
  }

  // Memory usage jitter
  const mem = process.memoryUsage();
  sources.push(mem.heapUsed & 0xff);
  sources.push((mem.heapUsed >> 8) & 0xff);
  sources.push(mem.external & 0xff);
  sources.push((mem.rss >> 4) & 0xff);

  // Process ID + uptime
  sources.push(process.pid & 0xff);
  sources.push((process.pid >> 8) & 0xff);
  const uptime = Math.floor(process.uptime() * 1000);
  sources.push(uptime & 0xff);
  sources.push((uptime >> 8) & 0xff);

  // Pad to 32 bytes with crypto random
  while (sources.length < 32) {
    sources.push(randomBytes(1)[0]);
  }

  return new Uint8Array(sources.slice(0, 32));
}

// Execute protected code with automatic scramble/unscramble lifecycle
export function executeProtected<T>(
  scrambled: Uint8Array,
  pattern: Uint8Array,
  executor: (code: string) => T
): { result: T; newScrambled: Uint8Array; newPattern: Uint8Array } {
  // Unscramble
  const clearCode = unscramble(scrambled, pattern);

  // Execute
  const codeStr = new TextDecoder().decode(clearCode);
  const result = executor(codeStr);

  // Immediately re-scramble with NEW pattern
  const newEntropy = gatherEntropy();
  const rewritten = scrambleInMemory(clearCode, newEntropy);

  // Wipe the cleartext
  secureClear(clearCode);

  return {
    result,
    newScrambled: rewritten.scrambled,
    newPattern: rewritten.pattern,
  };
}
