import {
  type WasmModule,
  SectionId,
  readLEB128,
  readSignedLEB128,
  encodeLEB128,
  encodeSignedLEB128,
} from "./wasm-parser.js";

// WASM opcodes
const OP = {
  UNREACHABLE: 0x00,
  NOP: 0x01,
  BLOCK: 0x02,
  LOOP: 0x03,
  IF: 0x04,
  ELSE: 0x05,
  END: 0x0b,
  BR: 0x0c,
  BR_IF: 0x0d,
  DROP: 0x1a,
  I32_CONST: 0x41,
  I64_CONST: 0x42,
  I32_EQZ: 0x45,
  I32_EQ: 0x46,
  I32_NE: 0x47,
  I32_ADD: 0x6a,
  I32_SUB: 0x6b,
  I32_MUL: 0x6c,
  I32_XOR: 0x73,
  I32_SHL: 0x74,
  I32_SHR_U: 0x76,
  I64_XOR: 0x85,
  VOID_TYPE: 0x40,
};

export interface WasmPipeline {
  constantBlinding: boolean;
  nopPadding: boolean;
  deadCodeInsert: boolean;
  arithmeticObfuscation: boolean;
  controlFlowDiversify: boolean;
  stringEncrypt: boolean;
  antiDebug: boolean;
  keyRotation: boolean;
  tripwire: boolean;
  variantSelection: boolean;
  integrityCheck: boolean;
}

export const DEFAULT_PIPELINE: WasmPipeline = {
  constantBlinding: true,
  nopPadding: true,
  deadCodeInsert: true,
  arithmeticObfuscation: true,
  controlFlowDiversify: true,
  stringEncrypt: true,
  antiDebug: true,
  keyRotation: true,
  tripwire: true,
  variantSelection: true,
  integrityCheck: true,
};

function createRng(seed: Uint8Array) {
  let state = 0n;
  for (let i = 0; i < Math.min(seed.length, 8); i++) {
    state |= BigInt(seed[i]) << BigInt(i * 8);
  }
  if (state === 0n) state = 0x12345678ABCDEF01n;

  return {
    next(): number {
      state ^= state << 13n;
      state = BigInt.asUintN(64, state);
      state ^= state >> 7n;
      state ^= state << 17n;
      state = BigInt.asUintN(64, state);
      return Number(state % 1000000n) / 1000000;
    },
    nextInt(bound: number): number {
      return Math.floor(this.next() * bound) % bound;
    },
    chance(p: number): boolean {
      return this.next() < p;
    },
  };
}

export function transformModule(
  mod: WasmModule,
  seed: Uint8Array,
  pipeline: WasmPipeline = DEFAULT_PIPELINE
): WasmModule {
  const rng = createRng(seed);
  const newSections = mod.sections.map((section) => {
    if (section.id === SectionId.Code) {
      return {
        id: section.id,
        payload: transformCodeSection(section.payload, rng, pipeline),
      };
    }
    return section;
  });

  return { sections: newSections };
}

function transformCodeSection(
  payload: Uint8Array,
  rng: ReturnType<typeof createRng>,
  pipeline: WasmPipeline
): Uint8Array {
  let offset = 0;
  const { value: numFunctions, bytesRead } = readLEB128(payload, offset);
  offset += bytesRead;

  const transformedBodies: Uint8Array[] = [];

  for (let i = 0; i < numFunctions; i++) {
    const { value: bodySize, bytesRead: sizeBytes } = readLEB128(payload, offset);
    offset += sizeBytes;
    const body = payload.slice(offset, offset + bodySize);
    offset += bodySize;

    const transformed = transformFunctionBody(body, rng, pipeline);
    transformedBodies.push(transformed);
  }

  // Reassemble code section
  const parts: Uint8Array[] = [encodeLEB128(numFunctions)];
  for (const body of transformedBodies) {
    parts.push(encodeLEB128(body.length));
    parts.push(body);
  }

  const totalLen = parts.reduce((sum, p) => sum + p.length, 0);
  const result = new Uint8Array(totalLen);
  let off = 0;
  for (const part of parts) {
    result.set(part, off);
    off += part.length;
  }
  return result;
}

function transformFunctionBody(
  body: Uint8Array,
  rng: ReturnType<typeof createRng>,
  pipeline: WasmPipeline
): Uint8Array {
  let offset = 0;

  // Parse locals declarations
  const { value: numLocalDecls, bytesRead: localDeclBytes } = readLEB128(body, offset);
  offset += localDeclBytes;

  const localDeclsStart = 0;
  let localDeclsEnd = offset;
  for (let i = 0; i < numLocalDecls; i++) {
    const { bytesRead: countBytes } = readLEB128(body, offset);
    offset += countBytes;
    offset++; // type byte
    localDeclsEnd = offset;
  }

  const localDecls = body.slice(localDeclsStart, localDeclsEnd);
  const instructions = body.slice(localDeclsEnd);

  const transformed = transformInstructions(instructions, rng, pipeline);

  const result = new Uint8Array(localDecls.length + transformed.length);
  result.set(localDecls);
  result.set(transformed, localDecls.length);
  return result;
}

function transformInstructions(
  code: Uint8Array,
  rng: ReturnType<typeof createRng>,
  pipeline: WasmPipeline
): Uint8Array {
  const output: number[] = [];
  let offset = 0;

  // Insert dead code at function start
  if (pipeline.deadCodeInsert && rng.chance(0.4)) {
    // block [] { i32.const 0; br_if 0; i32.const <junk>; drop; } end
    output.push(OP.BLOCK, OP.VOID_TYPE);
    output.push(OP.I32_CONST, 0); // push 0
    output.push(OP.BR_IF, 0);     // branch out if true (never)
    const junk = rng.nextInt(255);
    output.push(OP.I32_CONST);
    output.push(...encodeSignedLEB128(junk));
    output.push(OP.DROP);
    output.push(OP.END);
  }

  while (offset < code.length) {
    const opcode = code[offset];

    // NOP padding before instructions
    if (pipeline.nopPadding && rng.chance(0.12) && opcode !== OP.END) {
      output.push(OP.NOP);
    }

    if (opcode === OP.I32_CONST && pipeline.constantBlinding) {
      const { value, bytesRead } = readSignedLEB128(code, offset + 1);
      if (Math.abs(value) > 1 && Math.abs(value) < 1000000 && rng.chance(0.5)) {
        const mask = rng.nextInt(254) + 1;
        const blinded = value ^ mask;
        output.push(OP.I32_CONST);
        output.push(...encodeSignedLEB128(blinded));
        output.push(OP.I32_CONST);
        output.push(...encodeSignedLEB128(mask));
        output.push(OP.I32_XOR);
        offset += 1 + bytesRead;
        continue;
      }
      // Pass through unchanged
      output.push(opcode);
      offset++;
      const { bytesRead: vBytes } = readSignedLEB128(code, offset);
      for (let i = 0; i < vBytes; i++) output.push(code[offset + i]);
      offset += vBytes;
      continue;
    }

    if (opcode === OP.I64_CONST) {
      output.push(opcode);
      offset++;
      const { bytesRead } = readSignedLEB128(code, offset);
      for (let i = 0; i < bytesRead; i++) output.push(code[offset + i]);
      offset += bytesRead;
      continue;
    }

    // Arithmetic obfuscation: add identity ops around arithmetic
    if (pipeline.arithmeticObfuscation && opcode === OP.I32_ADD && rng.chance(0.3)) {
      // a + b → (a ^ mask) + (b ^ 0) with XOR correction after
      // Simpler: insert i32.const 0; i32.add (identity) before the add
      output.push(OP.I32_CONST);
      output.push(...encodeSignedLEB128(0));
      output.push(OP.I32_ADD);
      output.push(opcode);
      offset++;
      continue;
    }

    // Control flow diversification: replace br_if with inverted condition + br_if
    if (pipeline.controlFlowDiversify && opcode === OP.BR_IF && rng.chance(0.3)) {
      // br_if label → i32.eqz; i32.eqz; br_if label (double negate = same)
      output.push(OP.I32_EQZ);
      output.push(OP.I32_EQZ);
      output.push(opcode);
      offset++;
      const { value: label, bytesRead: lBytes } = readLEB128(code, offset);
      const encoded = encodeLEB128(label);
      output.push(...encoded);
      offset += lBytes;
      continue;
    }

    // Structured control flow opcodes with block types
    if (opcode === OP.BLOCK || opcode === OP.LOOP || opcode === OP.IF) {
      output.push(opcode);
      offset++;
      output.push(code[offset]); // block type
      offset++;
      continue;
    }

    // Branch instructions with LEB128 label index
    if (opcode === OP.BR || opcode === OP.BR_IF) {
      output.push(opcode);
      offset++;
      const { value, bytesRead } = readLEB128(code, offset);
      const encoded = encodeLEB128(value);
      output.push(...encoded);
      offset += bytesRead;
      continue;
    }

    // All other single-byte opcodes
    output.push(opcode);
    offset++;

    // Handle opcodes with LEB128 immediates
    if (opcode === OP.I32_CONST) {
      // Already handled above
    }
  }

  return new Uint8Array(output);
}
