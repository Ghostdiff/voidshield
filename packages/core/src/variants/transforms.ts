// AST transform pipeline for generating structurally different but
// semantically equivalent code variants.
// Uses `any` for AST nodes — SWC's union types don't model deep mutation well.

export interface TransformPipeline {
  expressionRewrite: boolean;
  constantBlinding: boolean;
  controlFlowDiversify: boolean;
  deadCodeInsert: boolean;
  blockReorder: boolean;
}

export const DEFAULT_PIPELINE: TransformPipeline = {
  expressionRewrite: true,
  constantBlinding: true,
  controlFlowDiversify: true,
  deadCodeInsert: true,
  blockReorder: true,
};

type AstNode = any;

export function applyTransforms(
  ast: AstNode,
  seed: Uint8Array,
  pipeline: TransformPipeline = DEFAULT_PIPELINE
): AstNode {
  const rng = createSeededRng(seed);
  return walkAndTransform(ast, rng, pipeline);
}

const SKIP_KEYS = new Set(["span", "loc", "start", "end"]);

function walkAndTransform(
  node: AstNode,
  rng: () => number,
  pipeline: TransformPipeline
): AstNode {
  if (!node || typeof node !== "object") return node;

  if (Array.isArray(node)) {
    return node.map((n) => walkAndTransform(n, rng, pipeline));
  }

  if (!node.type) return node;

  // Bottom-up: recurse first, then transform — prevents exponential
  // blowup from transforms creating nodes that get re-transformed
  let result = { ...node };

  for (const key of Object.keys(result)) {
    if (SKIP_KEYS.has(key)) continue;
    const val = result[key];
    if (val && typeof val === "object") {
      result[key] = walkAndTransform(val, rng, pipeline);
    }
  }

  if (pipeline.expressionRewrite) {
    result = rewriteExpression(result, rng);
  }
  if (pipeline.constantBlinding) {
    result = blindConstant(result, rng);
  }
  if (pipeline.controlFlowDiversify) {
    result = diversifyControlFlow(result, rng);
  }
  if (pipeline.deadCodeInsert) {
    result = insertDeadCode(result, rng);
  }
  if (pipeline.blockReorder) {
    result = reorderBlock(result, rng);
  }

  if (result.ctxt === undefined) {
    result.ctxt = 0;
  }

  return result;
}

// --- Expression Rewriting ---
// x * 2 → x + x | x << 1
// a + b → b + a (commutative swap)
function rewriteExpression(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "BinaryExpression") return node;

  // x * 2 → x + x or x << 1
  if (node.operator === "*" && node.right?.type === "NumericLiteral" && node.right.value === 2) {
    const choice = Math.floor(rng() * 3);
    if (choice === 0) {
      return { ...node, operator: "+", right: structuredClone(node.left) };
    }
    if (choice === 1) {
      return {
        ...node,
        operator: "<<",
        right: synth({ type: "NumericLiteral", value: 1, span: node.right.span }),
      };
    }
  }

  // Commutative swap: a + b → b + a
  if (isCommutative(node.operator) && rng() > 0.5) {
    return { ...node, left: node.right, right: node.left };
  }

  return node;
}

// --- Constant Blinding ---
// 42 → (0x55 ^ 0x7F)   mask changes per variant
function blindConstant(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "NumericLiteral") return node;

  const val = node.value;
  if (!Number.isInteger(val) || val === 0 || val === 1) return node;
  if (rng() < 0.5) return node; // only blind ~50% of constants

  const mask = Math.floor(rng() * 0xffff);
  const blinded = (val ^ mask) >>> 0;

  return synth({
    type: "BinaryExpression",
    operator: "^",
    left: synth({ type: "NumericLiteral", value: blinded, span: node.span }),
    right: synth({ type: "NumericLiteral", value: mask, span: node.span }),
    span: node.span,
  });
}

// --- Control Flow Diversification ---
// Negate condition and swap branches
function diversifyControlFlow(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "IfStatement") return node;
  if (!node.alternate) return node;
  if (rng() < 0.5) return node;

  return {
    ...node,
    test: synth({
      type: "UnaryExpression",
      operator: "!",
      argument: node.test,
      prefix: true,
      span: node.test.span,
    }),
    consequent: node.alternate,
    alternate: node.consequent,
  };
}

// --- Dead Code Insertion ---
// Insert const _vXXXXX = NNN; at random positions in blocks
function insertDeadCode(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "BlockStatement") return node;
  if (rng() < 0.3) return node; // skip some blocks

  const stmts = [...node.stmts];
  const insertCount = Math.floor(rng() * 3) + 1;

  for (let i = 0; i < insertCount; i++) {
    const pos = Math.floor(rng() * (stmts.length + 1));
    const deadVar = `_v${Math.floor(rng() * 99999)}`;
    const deadVal = Math.floor(rng() * 1000);

    const deadStmt = synth({
      type: "VariableDeclaration",
      kind: "const" as const,
      declare: false,
      declarations: [
        synth({
          type: "VariableDeclarator",
          id: synth({
            type: "Identifier",
            value: deadVar,
            optional: false,
            span: node.span,
          }),
          init: synth({
            type: "NumericLiteral",
            value: deadVal,
            span: node.span,
          }),
          definite: false,
          span: node.span,
        }),
      ],
      span: node.span,
    });

    stmts.splice(pos, 0, deadStmt);
  }

  return { ...node, stmts };
}

// --- Block Reordering ---
// Shuffle independent statements within blocks
function reorderBlock(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "BlockStatement") return node;
  if (!node.stmts || node.stmts.length < 2) return node;

  const stmts = [...node.stmts];

  // Fisher-Yates-ish shuffle with dependency awareness
  for (let i = stmts.length - 1; i > 0; i--) {
    const prev = stmts[i - 1];
    const curr = stmts[i];

    // Only swap if both are variable declarations (safe to reorder)
    if (
      prev?.type === "VariableDeclaration" &&
      curr?.type === "VariableDeclaration" &&
      rng() > 0.5
    ) {
      stmts[i] = prev;
      stmts[i - 1] = curr;
    }
  }

  return { ...node, stmts };
}

// --- Helpers ---

function synth(props: Record<string, unknown>): AstNode {
  return { ctxt: 0, ...props };
}

function createSeededRng(seed: Uint8Array): () => number {
  let h = 0;
  for (const b of seed) h = (h * 31 + b) >>> 0;
  return () => {
    h = (h * 1664525 + 1013904223) >>> 0;
    return (h >>> 0) / 0xffffffff;
  };
}

function isCommutative(op: string): boolean {
  return op === "+" || op === "*" || op === "|" || op === "&" || op === "^";
}
