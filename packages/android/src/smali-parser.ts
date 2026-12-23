export interface SmaliInstruction {
  raw: string;
  opcode: string;
  operands: string[];
  label?: string;
  comment?: string;
  isDirective: boolean;
}

export interface SmaliMethod {
  signature: string;
  accessFlags: string;
  registers: number;
  instructions: SmaliInstruction[];
  raw: string[];
}

export interface SmaliClass {
  header: string[];
  className: string;
  methods: SmaliMethod[];
  fields: string[];
  tail: string[];
}

export function parseSmaliClass(source: string): SmaliClass {
  const lines = source.split("\n");
  const header: string[] = [];
  const methods: SmaliMethod[] = [];
  const fields: string[] = [];
  const tail: string[] = [];

  let className = "";
  let inMethod = false;
  let currentMethod: SmaliMethod | null = null;
  let methodLines: string[] = [];

  for (const line of lines) {
    const trimmed = line.trim();

    if (trimmed.startsWith(".class ")) {
      className = trimmed.split(/\s+/).pop() ?? "";
      header.push(line);
      continue;
    }

    if (trimmed.startsWith(".field ")) {
      fields.push(line);
      continue;
    }

    if (trimmed.startsWith(".method ")) {
      inMethod = true;
      const parts = trimmed.replace(".method ", "").split(/\s+/);
      const sig = parts.pop() ?? "";
      const flags = parts.join(" ");
      currentMethod = {
        signature: sig,
        accessFlags: flags,
        registers: 0,
        instructions: [],
        raw: [],
      };
      methodLines = [line];
      continue;
    }

    if (trimmed === ".end method" && currentMethod) {
      methodLines.push(line);
      currentMethod.raw = methodLines;
      currentMethod.instructions = parseMethodBody(methodLines);
      methods.push(currentMethod);
      currentMethod = null;
      inMethod = false;
      continue;
    }

    if (inMethod) {
      methodLines.push(line);
      if (trimmed.startsWith(".registers ") || trimmed.startsWith(".locals ")) {
        const count = parseInt(trimmed.split(/\s+/)[1] ?? "0", 10);
        if (currentMethod) {
          currentMethod.registers = count;
        }
      }
      continue;
    }

    if (methods.length === 0 && fields.length === 0) {
      header.push(line);
    } else {
      tail.push(line);
    }
  }

  return { header, className, methods, fields, tail };
}

function parseMethodBody(lines: string[]): SmaliInstruction[] {
  const instructions: SmaliInstruction[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith(".method") || trimmed === ".end method") {
      continue;
    }

    // Directive lines (.registers, .locals, .param, .annotation, etc.)
    if (trimmed.startsWith(".")) {
      instructions.push({
        raw: line,
        opcode: trimmed.split(/\s+/)[0]!,
        operands: trimmed.split(/\s+/).slice(1),
        isDirective: true,
      });
      continue;
    }

    // Label lines (:cond_0, :goto_0, etc.)
    if (trimmed.startsWith(":")) {
      instructions.push({
        raw: line,
        opcode: "",
        operands: [],
        label: trimmed,
        isDirective: false,
      });
      continue;
    }

    // Comment lines
    if (trimmed.startsWith("#")) {
      instructions.push({
        raw: line,
        opcode: "",
        operands: [],
        comment: trimmed,
        isDirective: false,
      });
      continue;
    }

    // Actual instructions
    let commentPart: string | undefined;
    let codePart = trimmed;
    const commentIdx = trimmed.indexOf("#");
    if (commentIdx !== -1) {
      codePart = trimmed.slice(0, commentIdx).trim();
      commentPart = trimmed.slice(commentIdx);
    }

    const parts = codePart.split(/[\s,]+/).filter(Boolean);
    const opcode = parts[0] ?? "";
    const operands = parts.slice(1);

    instructions.push({
      raw: line,
      opcode,
      operands,
      comment: commentPart,
      isDirective: false,
    });
  }

  return instructions;
}

export function serializeSmaliClass(cls: SmaliClass): string {
  const parts: string[] = [];

  parts.push(...cls.header);
  if (cls.fields.length > 0) {
    parts.push("");
    parts.push(...cls.fields);
  }

  for (const method of cls.methods) {
    parts.push("");
    parts.push(...serializeMethod(method));
  }

  if (cls.tail.length > 0) {
    parts.push(...cls.tail);
  }

  return parts.join("\n");
}

function serializeMethod(method: SmaliMethod): string[] {
  const lines: string[] = [];
  const flags = method.accessFlags ? method.accessFlags + " " : "";
  lines.push(`.method ${flags}${method.signature}`);

  for (const inst of method.instructions) {
    if (inst.label) {
      lines.push(`    ${inst.label}`);
    } else if (inst.comment && !inst.opcode) {
      lines.push(`    ${inst.comment}`);
    } else if (inst.isDirective) {
      lines.push(`    ${inst.opcode} ${inst.operands.join(" ")}`.trimEnd());
    } else if (inst.opcode) {
      const ops = inst.operands.length > 0 ? " " + inst.operands.join(", ") : "";
      const comment = inst.comment ? " " + inst.comment : "";
      lines.push(`    ${inst.opcode}${ops}${comment}`);
    }
  }

  lines.push(".end method");
  return lines;
}
