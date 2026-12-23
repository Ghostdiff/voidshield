import { createHmac } from "node:crypto";

export interface FingerprintOptions {
  distributionId: string;
  spread: "low" | "medium" | "high";
}

export interface StampedCode {
  code: string;
  fingerprint: string;
}

export function fingerprint(
  code: string,
  options: FingerprintOptions
): StampedCode {
  const seed = deriveFingerprintSeed(options.distributionId);
  const rng = createSeededRng(seed);

  const spreadCount = { low: 5, medium: 20, high: 50 }[options.spread];

  let stamped = code;

  for (let i = 0; i < spreadCount; i++) {
    const technique = Math.floor(rng() * 3);
    switch (technique) {
      case 0:
        stamped = insertWhitespaceFingerprint(stamped, rng);
        break;
      case 1:
        stamped = insertVariableRename(stamped, rng);
        break;
      case 2:
        stamped = insertCommentFingerprint(stamped, rng);
        break;
    }
  }

  const fp = createHmac("sha256", "voidshield-fp")
    .update(options.distributionId)
    .digest("hex")
    .slice(0, 16);

  return { code: stamped, fingerprint: fp };
}

export function extractFingerprint(code: string, candidates: string[]): string | null {
  for (const candidate of candidates) {
    const fp = createHmac("sha256", "voidshield-fp")
      .update(candidate)
      .digest("hex")
      .slice(0, 16);

    if (matchesFingerprint(code, candidate)) {
      return candidate;
    }
  }
  return null;
}

function matchesFingerprint(code: string, distributionId: string): boolean {
  const seed = deriveFingerprintSeed(distributionId);
  const rng = createSeededRng(seed);

  // Check if the fingerprint markers are present
  // This is a simplified version — full implementation checks all spread points
  const marker = `_${Math.floor(rng() * 99999)}`;
  return code.includes(marker);
}

function insertWhitespaceFingerprint(code: string, rng: () => number): string {
  const lines = code.split("\n");
  const lineIdx = Math.floor(rng() * lines.length);
  if (lines[lineIdx]) {
    const spaces = Math.floor(rng() * 3) + 1;
    lines[lineIdx] = lines[lineIdx] + " ".repeat(spaces);
  }
  return lines.join("\n");
}

function insertVariableRename(code: string, rng: () => number): string {
  const id = `_${Math.floor(rng() * 99999)}`;
  const val = Math.floor(rng() * 1000);
  // Insert a dead variable that acts as a fingerprint marker
  const lines = code.split("\n");
  const pos = Math.floor(rng() * lines.length);
  lines.splice(pos, 0, `const ${id} = ${val};`);
  return lines.join("\n");
}

function insertCommentFingerprint(code: string, rng: () => number): string {
  const hash = Math.floor(rng() * 0xffffffff).toString(16);
  const lines = code.split("\n");
  const pos = Math.floor(rng() * lines.length);
  lines.splice(pos, 0, `// ${hash}`);
  return lines.join("\n");
}

function deriveFingerprintSeed(distributionId: string): Uint8Array {
  const hmac = createHmac("sha256", "voidshield-fp-seed");
  hmac.update(distributionId);
  return new Uint8Array(hmac.digest());
}

function createSeededRng(seed: Uint8Array): () => number {
  let h = 0;
  for (const b of seed) h = (h * 31 + b) >>> 0;
  return () => {
    h = (h * 1664525 + 1013904223) >>> 0;
    return (h >>> 0) / 0xffffffff;
  };
}
