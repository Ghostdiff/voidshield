import { createHash } from "node:crypto";

export class IntegrityChecker {
  static hash(data: Uint8Array): Uint8Array {
    return new Uint8Array(createHash("sha256").update(data).digest());
  }

  static verify(data: Uint8Array, expected: Uint8Array): boolean {
    const actual = IntegrityChecker.hash(data);
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) {
      diff |= actual[i]! ^ expected[i]!;
    }
    return diff === 0;
  }
}
