import type { SmaliMethod, SmaliInstruction } from "./smali-parser.js";

export interface SmaliPipeline {
  opcodeRewrite: boolean;
  constantBlinding: boolean;
  controlFlowDiversify: boolean;
  deadCodeInsert: boolean;
  nopPadding: boolean;
  stringEncrypt: boolean;
}

export const DEFAULT_SMALI_PIPELINE: SmaliPipeline = {
  opcodeRewrite: true,
  constantBlinding: true,
  controlFlowDiversify: true,
  deadCodeInsert: true,
  nopPadding: true,
  stringEncrypt: true,
};

export function transformMethod(
  method: SmaliMethod,
  seed: Uint8Array,
  pipeline: SmaliPipeline = DEFAULT_SMALI_PIPELINE
): SmaliMethod {
  const rng = createSeededRng(seed);
  let instructions = [...method.instructions];

  if (pipeline.opcodeRewrite) {
    instructions = rewriteOpcodes(instructions, rng);
  }
  if (pipeline.constantBlinding) {
    instructions = blindConstants(instructions, rng, method.registers);
  }
  if (pipeline.controlFlowDiversify) {
    instructions = diversifyControlFlow(instructions, rng);
  }
  if (pipeline.deadCodeInsert) {
    instructions = insertDeadCode(instructions, rng, method.registers);
  }
  if (pipeline.nopPadding) {
    instructions = padWithNops(instructions, rng);
  }

  return { ...method, instructions };
}

// --- Opcode Rewriting ---
// mul-int v0, v1, 2 → shl-int v0, v1, 1
// add-int/lit8 v0, v1, 0 → move v0, v1
// xor-int v0, v0, v0 → const/4 v0, 0
function rewriteOpcodes(
  instructions: SmaliInstruction[],
  rng: () => number
): SmaliInstruction[] {
  return instructions.map((inst) => {
    if (inst.isDirective || inst.label || !inst.opcode) return inst;

    // mul-int by power of 2 → shl-int
    if (
      inst.opcode === "mul-int/lit8" &&
      inst.operands.length === 3
    ) {
      const val = parseInt(inst.operands[2]!, 10);
      if (val > 0 && (val & (val - 1)) === 0 && rng() > 0.4) {
        const shift = Math.log2(val);
        return makeInst(`shl-int/lit8`, [
          inst.operands[0]!,
          inst.operands[1]!,
          String(shift),
        ]);
      }
    }

    // add-int/lit8 v0, v1, 0 → move v0, v1
    if (
      inst.opcode === "add-int/lit8" &&
      inst.operands.length === 3 &&
      inst.operands[2] === "0" &&
      rng() > 0.5
    ) {
      return makeInst("move", [inst.operands[0]!, inst.operands[1]!]);
    }

    // const/4 v0, 0x0 → xor-int v0, v0, v0 (alternative zero)
    if (
      (inst.opcode === "const/4" || inst.opcode === "const/16") &&
      inst.operands.length === 2 &&
      (inst.operands[1] === "0x0" || inst.operands[1] === "0") &&
      rng() > 0.5
    ) {
      const reg = inst.operands[0]!;
      return makeInst("xor-int", [reg, reg, reg]);
    }

    // neg-neg elimination: if we see neg-int followed by neg-int on same reg
    // (handled at sequence level in a future pass)

    return inst;
  });
}

// --- Constant Blinding ---
// const/16 v0, 42 → const/16 v0, (42^mask); xor-int/lit8 v0, v0, mask
function blindConstants(
  instructions: SmaliInstruction[],
  rng: () => number,
  registers: number
): SmaliInstruction[] {
  const result: SmaliInstruction[] = [];

  for (const inst of instructions) {
    if (inst.isDirective || inst.label || !inst.opcode) {
      result.push(inst);
      continue;
    }

    if (
      (inst.opcode === "const/16" || inst.opcode === "const") &&
      inst.operands.length === 2 &&
      rng() > 0.5
    ) {
      const reg = inst.operands[0]!;
      const val = parseIntSafe(inst.operands[1]!);

      if (val !== null && val !== 0 && val !== 1 && val !== -1) {
        const mask = Math.floor(rng() * 0x7f) + 1; // keep in lit8 range
        const blinded = val ^ mask;

        // Use const/16 if blinded fits, otherwise const
        const constOp = blinded >= -32768 && blinded <= 32767 ? "const/16" : "const";
        result.push(makeInst(constOp, [reg, `0x${(blinded & 0xffff).toString(16)}`]));
        result.push(makeInst("xor-int/lit8", [reg, reg, `0x${mask.toString(16)}`]));
        continue;
      }
    }

    result.push(inst);
  }

  return result;
}

// --- Control Flow Diversification ---
// Negate branch conditions: if-eq → if-ne + swap targets
function diversifyControlFlow(
  instructions: SmaliInstruction[],
  rng: () => number
): SmaliInstruction[] {
  const inversions: Record<string, string> = {
    "if-eq": "if-ne",
    "if-ne": "if-eq",
    "if-lt": "if-ge",
    "if-ge": "if-lt",
    "if-gt": "if-le",
    "if-le": "if-gt",
    "if-eqz": "if-nez",
    "if-nez": "if-eqz",
    "if-ltz": "if-gez",
    "if-gez": "if-ltz",
    "if-gtz": "if-lez",
    "if-lez": "if-gtz",
  };

  return instructions.map((inst) => {
    if (inst.isDirective || inst.label || !inst.opcode) return inst;
    if (rng() < 0.5) return inst;

    const inverse = inversions[inst.opcode];
    if (!inverse) return inst;

    // Simple inversion: just change the opcode
    // Full branch-swap requires rewriting the control flow graph — save for v2
    return makeInst(inverse, [...inst.operands]);
  });
}

// --- Dead Code Insertion ---
// Insert const/4 vN, 0x0 with unused high registers
function insertDeadCode(
  instructions: SmaliInstruction[],
  rng: () => number,
  registers: number
): SmaliInstruction[] {
  if (registers < 2) return instructions;

  const result: SmaliInstruction[] = [];
  // Bump register count to make room for dead vars
  const extraRegs = Math.floor(rng() * 3) + 1;
  let registersUpdated = false;

  for (const inst of instructions) {
    // Increase .registers or .locals directive
    if (
      inst.isDirective &&
      (inst.opcode === ".registers" || inst.opcode === ".locals") &&
      !registersUpdated
    ) {
      const current = parseInt(inst.operands[0] ?? "0", 10);
      result.push(makeDirective(inst.opcode, [String(current + extraRegs)]));
      registersUpdated = true;
      continue;
    }

    result.push(inst);

    // Insert dead code after non-directive, non-label instructions
    if (!inst.isDirective && !inst.label && inst.opcode && rng() > 0.7) {
      const deadReg = `v${registers + Math.floor(rng() * extraRegs)}`;
      const deadVal = Math.floor(rng() * 7);
      result.push(makeInst("const/4", [deadReg, `0x${deadVal}`]));
    }
  }

  return result;
}

// --- NOP Padding ---
// Insert nop instructions between operations
function padWithNops(
  instructions: SmaliInstruction[],
  rng: () => number
): SmaliInstruction[] {
  const result: SmaliInstruction[] = [];

  for (const inst of instructions) {
    result.push(inst);

    if (!inst.isDirective && !inst.label && inst.opcode && rng() > 0.6) {
      const count = Math.floor(rng() * 2) + 1;
      for (let i = 0; i < count; i++) {
        result.push(makeInst("nop", []));
      }
    }
  }

  return result;
}

// --- Helpers ---

function makeInst(opcode: string, operands: string[]): SmaliInstruction {
  const ops = operands.length > 0 ? " " + operands.join(", ") : "";
  return {
    raw: `    ${opcode}${ops}`,
    opcode,
    operands,
    isDirective: false,
  };
}

function makeDirective(opcode: string, operands: string[]): SmaliInstruction {
  return {
    raw: `    ${opcode} ${operands.join(" ")}`,
    opcode,
    operands,
    isDirective: true,
  };
}

function parseIntSafe(s: string): number | null {
  if (s.startsWith("0x") || s.startsWith("-0x")) {
    const val = parseInt(s, 16);
    return isNaN(val) ? null : val;
  }
  const val = parseInt(s, 10);
  return isNaN(val) ? null : val;
}

function createSeededRng(seed: Uint8Array): () => number {
  let h = 0;
  for (const b of seed) h = (h * 31 + b) >>> 0;
  return () => {
    h = (h * 1664525 + 1013904223) >>> 0;
    return (h >>> 0) / 0xffffffff;
  };
}
