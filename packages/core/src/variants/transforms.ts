// AST transform pipeline for generating structurally different but
// semantically equivalent code variants.
// Uses `any` for AST nodes — SWC's union types don't model deep mutation well.

export interface TransformPipeline {
  expressionRewrite: boolean;
  constantBlinding: boolean;
  controlFlowDiversify: boolean;
  deadCodeInsert: boolean;
  blockReorder: boolean;
  nopPadding: boolean;
  stringEncrypt: boolean;
  antiDebug: boolean;
  identifierRename: boolean;
  controlFlowFlatten: boolean;
  propertyIndirection: boolean;
  memberKeyMangle: boolean;
  runtimeDecrypt: boolean;
  selfDefend: boolean;
}

export const DEFAULT_PIPELINE: TransformPipeline = {
  expressionRewrite: true,
  constantBlinding: true,
  controlFlowDiversify: true,
  deadCodeInsert: true,
  blockReorder: true,
  nopPadding: true,
  stringEncrypt: true,
  antiDebug: true,
  identifierRename: true,
  controlFlowFlatten: true,
  propertyIndirection: true,
  memberKeyMangle: true,
  runtimeDecrypt: true,
  selfDefend: true,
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

export function applyModuleTransforms(
  body: AstNode[],
  seed: Uint8Array,
  pipeline: TransformPipeline = DEFAULT_PIPELINE
): AstNode[] {
  const rng = createSeededRng(seed);
  // Advance RNG past the per-node phase to avoid correlation
  for (let i = 0; i < 1000; i++) rng();

  let result: AstNode = { type: "Module", body, span: { start: 0, end: 0 } };

  if (pipeline.controlFlowFlatten) {
    result = flattenControlFlow(result, rng);
  }
  if (pipeline.propertyIndirection) {
    result = applyPropertyIndirection(result, rng);
  }
  if (pipeline.memberKeyMangle) {
    result = mangleMemberKeys(result, rng);
  }
  if (pipeline.identifierRename) {
    result = renameIdentifiers(result, rng);
  }
  // Re-encrypt strings created by property indirection and member mangling
  if (pipeline.stringEncrypt) {
    result = walkAndEncryptStrings(result, rng);
  }

  return result.body;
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
  if (pipeline.nopPadding) {
    result = insertNopPadding(result, rng);
  }
  if (pipeline.stringEncrypt) {
    result = encryptStringLiteral(result, rng);
  }
  if (pipeline.antiDebug) {
    result = injectAntiDebugNode(result, rng);
  }

  if (result.ctxt === undefined) {
    result.ctxt = 0;
  }

  return result;
}

// --- Expression Rewriting ---
function rewriteExpression(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "BinaryExpression") return node;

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

  if (isCommutative(node.operator) && rng() > 0.5) {
    return { ...node, left: node.right, right: node.left };
  }

  return node;
}

// --- Constant Blinding ---
function blindConstant(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "NumericLiteral") return node;

  const val = node.value;
  if (!Number.isInteger(val) || val === 0 || val === 1) return node;
  if (rng() < 0.5) return node;

  const mask = Math.floor(rng() * 0xffff);
  const blinded = (val ^ mask) >>> 0;

  return synth({
    type: "ParenthesisExpression",
    expression: synth({
      type: "BinaryExpression",
      operator: "^",
      left: synth({ type: "NumericLiteral", value: blinded, span: node.span }),
      right: synth({ type: "NumericLiteral", value: mask, span: node.span }),
      span: node.span,
    }),
    span: node.span,
  });
}

// --- Control Flow Diversification ---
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
function insertDeadCode(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "BlockStatement") return node;
  if (rng() < 0.3) return node;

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
function reorderBlock(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "BlockStatement") return node;
  if (!node.stmts || node.stmts.length < 2) return node;

  const stmts = [...node.stmts];

  for (let i = stmts.length - 1; i > 0; i--) {
    const prev = stmts[i - 1];
    const curr = stmts[i];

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

// --- NOP Padding ---
function insertNopPadding(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "BlockStatement") return node;
  if (!node.stmts || node.stmts.length < 1) return node;

  const stmts = [...node.stmts];
  for (let i = stmts.length - 1; i >= 0; i--) {
    if (rng() < 0.15) {
      const nopStmt = synth({
        type: "ExpressionStatement",
        expression: synth({
          type: "UnaryExpression",
          operator: "void",
          argument: synth({ type: "NumericLiteral", value: 0, span: node.span }),
          prefix: true,
          span: node.span,
        }),
        span: node.span,
      });
      stmts.splice(i, 0, nopStmt);
    }
  }

  return { ...node, stmts };
}

// --- String Encryption ---
function encryptStringLiteral(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "StringLiteral") return node;
  const val = node.value as string;
  if (!val || val.length === 0 || val.length > 200) return node;
  if (val.length === 1) return node;

  const key = Math.floor(rng() * 254) + 1;
  const encrypted: number[] = [];
  for (let i = 0; i < val.length; i++) {
    encrypted.push(val.charCodeAt(i) ^ key);
  }

  return synth({
    type: "CallExpression",
    callee: synth({
      type: "MemberExpression",
      object: synth({ type: "Identifier", value: "String", span: node.span }),
      property: synth({ type: "Identifier", value: "fromCharCode", span: node.span }),
      computed: false,
      span: node.span,
    }),
    arguments: [{
      spread: node.span,
      expression: synth({
        type: "CallExpression",
        callee: synth({
          type: "MemberExpression",
          object: synth({
            type: "ArrayExpression",
            elements: encrypted.map((b) => ({
              spread: null,
              expression: synth({ type: "NumericLiteral", value: b, span: node.span }),
            })),
            span: node.span,
          }),
          property: synth({ type: "Identifier", value: "map", span: node.span }),
          computed: false,
          span: node.span,
        }),
        arguments: [{
          spread: null,
          expression: synth({
            type: "ArrowFunctionExpression",
            params: [synth({ type: "Identifier", value: "_c", optional: false, span: node.span })],
            body: synth({
              type: "BinaryExpression",
              operator: "^",
              left: synth({ type: "Identifier", value: "_c", span: node.span }),
              right: synth({ type: "NumericLiteral", value: key, span: node.span }),
              span: node.span,
            }),
            async: false,
            generator: false,
            span: node.span,
          }),
        }],
        span: node.span,
      }),
    }],
    span: node.span,
  });
}

// --- Anti-Debug Injection ---
function injectAntiDebugNode(node: AstNode, rng: () => number): AstNode {
  if (node.type !== "BlockStatement") return node;
  if (rng() < 0.85) return node;

  const checkVar = `_vst${Math.floor(rng() * 99999)}`;
  const antiDebugStmts = [
    synth({
      type: "VariableDeclaration",
      kind: "const" as const,
      declare: false,
      declarations: [synth({
        type: "VariableDeclarator",
        id: synth({ type: "Identifier", value: checkVar, optional: false, span: node.span }),
        init: synth({
          type: "CallExpression",
          callee: synth({
            type: "MemberExpression",
            object: synth({ type: "Identifier", value: "performance", span: node.span }),
            property: synth({ type: "Identifier", value: "now", span: node.span }),
            computed: false,
            span: node.span,
          }),
          arguments: [],
          span: node.span,
        }),
        definite: false,
        span: node.span,
      })],
      span: node.span,
    }),
  ];

  const stmts = [...antiDebugStmts, ...node.stmts];
  return { ...node, stmts };
}

// =====================================================================
// WHOLE-AST TRANSFORMS (run after per-node walk)
// =====================================================================

const GLOBALS = new Set([
  "undefined", "NaN", "Infinity", "globalThis", "window", "self",
  "document", "navigator", "location", "history", "screen",
  "console", "Math", "JSON", "Date", "RegExp", "Error", "TypeError",
  "RangeError", "SyntaxError", "ReferenceError", "URIError", "EvalError",
  "Promise", "Symbol", "Map", "Set", "WeakMap", "WeakSet", "Proxy", "Reflect",
  "Array", "Object", "String", "Number", "Boolean", "Function",
  "parseInt", "parseFloat", "isNaN", "isFinite", "encodeURI", "decodeURI",
  "encodeURIComponent", "decodeURIComponent", "eval", "setTimeout", "setInterval",
  "clearTimeout", "clearInterval", "requestAnimationFrame", "cancelAnimationFrame",
  "fetch", "XMLHttpRequest", "WebSocket", "Worker", "Blob", "URL", "URLSearchParams",
  "FormData", "Headers", "Request", "Response", "AbortController",
  "performance", "crypto", "btoa", "atob", "alert", "confirm", "prompt",
  "require", "module", "exports", "__dirname", "__filename",
  "process", "Buffer", "global", "queueMicrotask",
  "this", "arguments", "super", "new", "import",
  "Uint8Array", "Uint16Array", "Uint32Array", "Int8Array", "Int16Array", "Int32Array",
  "Float32Array", "Float64Array", "ArrayBuffer", "DataView", "SharedArrayBuffer",
  "Atomics", "BigInt", "BigInt64Array", "BigUint64Array",
  "Intl", "TextEncoder", "TextDecoder", "MutationObserver",
  "HTMLElement", "Element", "Node", "Event", "EventTarget",
  "CustomEvent", "MessageChannel", "MessagePort",
  "_c", "__result",
]);

// --- Identifier Renaming ---
// Renames all user-defined identifiers to _0xHHHH
function renameIdentifiers(ast: AstNode, rng: () => number): AstNode {
  const nameMap = new Map<string, string>();
  let counter = 0;

  function genName(): string {
    counter++;
    const hex = Math.floor(rng() * 0xfffffff).toString(16).padStart(7, "0");
    return `_0x${hex}`;
  }

  // Pass 1: collect all binding declarations
  function collectBindings(node: AstNode): void {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) { node.forEach(collectBindings); return; }

    // Variable declarations: var/let/const x = ...
    if (node.type === "VariableDeclarator" && node.id?.type === "Identifier") {
      const name = node.id.value;
      if (!GLOBALS.has(name) && !nameMap.has(name)) {
        nameMap.set(name, genName());
      }
    }

    // Function declarations: function foo() {}
    if (node.type === "FunctionDeclaration" && node.identifier?.type === "Identifier") {
      const name = node.identifier.value;
      if (!GLOBALS.has(name) && !nameMap.has(name)) {
        nameMap.set(name, genName());
      }
    }

    // Function expression params
    if (
      (node.type === "FunctionDeclaration" || node.type === "FunctionExpression" ||
       node.type === "ArrowFunctionExpression") && node.params
    ) {
      for (const p of node.params) {
        if (p?.type === "Identifier" && !GLOBALS.has(p.value) && !nameMap.has(p.value)) {
          nameMap.set(p.value, genName());
        }
        // Destructuring patterns — handle Identifier inside
        collectBindings(p);
      }
    }

    // Class declarations: class Foo {}
    if (node.type === "ClassDeclaration" && node.identifier?.type === "Identifier") {
      const name = node.identifier.value;
      if (!GLOBALS.has(name) && !nameMap.has(name)) {
        nameMap.set(name, genName());
      }
    }

    // Class expression
    if (node.type === "ClassExpression" && node.identifier?.type === "Identifier") {
      const name = node.identifier.value;
      if (!GLOBALS.has(name) && !nameMap.has(name)) {
        nameMap.set(name, genName());
      }
    }

    // Catch clause parameter
    if (node.type === "CatchClause" && node.param?.type === "Identifier") {
      const name = node.param.value;
      if (!GLOBALS.has(name) && !nameMap.has(name)) {
        nameMap.set(name, genName());
      }
    }

    for (const key of Object.keys(node)) {
      if (SKIP_KEYS.has(key)) continue;
      const val = node[key];
      if (val && typeof val === "object") collectBindings(val);
    }
  }

  // Pass 2: rename all Identifier references
  function renameRefs(node: AstNode, parentKey?: string): AstNode {
    if (!node || typeof node !== "object") return node;

    if (Array.isArray(node)) {
      return node.map((n) => renameRefs(n));
    }

    if (!node.type) {
      const result: any = {};
      for (const key of Object.keys(node)) {
        if (SKIP_KEYS.has(key)) { result[key] = node[key]; continue; }
        result[key] = renameRefs(node[key], key);
      }
      return result;
    }

    // Don't rename property names in MemberExpression (obj.prop — prop stays)
    // But DO rename the object side
    if (node.type === "MemberExpression") {
      return {
        ...node,
        object: renameRefs(node.object),
        property: node.computed ? renameRefs(node.property) : node.property,
      };
    }

    // Don't rename keys in object properties/methods
    if (node.type === "KeyValueProperty" || node.type === "GetterProperty" || node.type === "SetterProperty") {
      return { ...node, key: node.key, value: renameRefs(node.value) };
    }

    // Method definitions — don't rename the method key
    if (node.type === "ClassMethod" || node.type === "ClassProperty") {
      const result = { ...node, key: node.key };
      for (const key of Object.keys(node)) {
        if (key === "key" || SKIP_KEYS.has(key)) continue;
        const val = node[key];
        if (val && typeof val === "object") result[key] = renameRefs(val);
      }
      return result;
    }

    // Rename this Identifier if it's in the map
    if (node.type === "Identifier" && nameMap.has(node.value)) {
      return { ...node, value: nameMap.get(node.value) };
    }

    // Recurse
    const result = { ...node };
    for (const key of Object.keys(result)) {
      if (SKIP_KEYS.has(key)) continue;
      const val = result[key];
      if (val && typeof val === "object") {
        result[key] = renameRefs(val, key);
      }
    }
    return result;
  }

  collectBindings(ast);
  return renameRefs(ast);
}

// --- Control Flow Flattening ---
// Converts sequential statements in function bodies to switch-dispatch
function flattenControlFlow(ast: AstNode, rng: () => number): AstNode {
  if (!ast || typeof ast !== "object") return ast;
  if (Array.isArray(ast)) return ast.map((n) => flattenControlFlow(n, rng));
  if (!ast.type) return ast;

  // Recurse first
  const result: any = { ...ast };
  for (const key of Object.keys(result)) {
    if (SKIP_KEYS.has(key)) continue;
    const val = result[key];
    if (val && typeof val === "object") {
      result[key] = flattenControlFlow(val, rng);
    }
  }

  // Flatten function/method bodies with enough statements
  // SWC uses "BlockStatement" for arrow functions, "FunctionBody" for function declarations
  const isFlattableContainer =
    (result.type === "FunctionDeclaration" || result.type === "FunctionExpression" ||
     result.type === "ArrowFunctionExpression") &&
    (result.body?.type === "BlockStatement" || result.body?.type === "FunctionBody") &&
    result.body?.stmts;
  const isClassMethod = result.type === "ClassMethod" &&
    (result.function?.body?.type === "BlockStatement" || result.function?.body?.type === "FunctionBody") &&
    result.function?.body?.stmts;

  const bodyBlock = isClassMethod ? result.function?.body : result.body;

  if (
    (isFlattableContainer || isClassMethod) &&
    bodyBlock?.stmts?.length >= 3 &&
    rng() < 0.85
  ) {
    const stmts = bodyBlock.stmts;

    // Count flattenable statements — most types work except try/catch
    const flattenable = stmts.filter((s: AstNode) =>
      s.type === "VariableDeclaration" ||
      s.type === "ExpressionStatement" ||
      s.type === "IfStatement" ||
      s.type === "ReturnStatement" ||
      s.type === "ThrowStatement" ||
      s.type === "ForStatement" ||
      s.type === "ForInStatement" ||
      s.type === "ForOfStatement" ||
      s.type === "WhileStatement" ||
      s.type === "SwitchStatement"
    );
    if (flattenable.length < 3 || flattenable.length < stmts.length * 0.5) {
      return result;
    }

    const sp = bodyBlock.span;
    const stateVar = `_s${Math.floor(rng() * 99999)}`;

    // Convert const/let to var to avoid TDZ errors from reordering
    for (let i = 0; i < stmts.length; i++) {
      if (stmts[i].type === "VariableDeclaration" &&
          (stmts[i].kind === "const" || stmts[i].kind === "let")) {
        stmts[i] = { ...stmts[i], kind: "var" };
      }
    }

    // Create order array and shuffle it
    const order: number[] = [];
    for (let i = 0; i < stmts.length; i++) order.push(i);
    // Fisher-Yates shuffle
    for (let i = order.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [order[i], order[j]] = [order[j], order[i]];
    }
    const reverseMap: number[] = new Array(stmts.length);
    for (let i = 0; i < order.length; i++) reverseMap[order[i]] = i;

    // Build switch cases
    const cases: AstNode[] = order.map((origIdx, shuffledIdx) => {
      const stmt = stmts[origIdx];
      const isLast = origIdx === stmts.length - 1;

      const body: AstNode[] = [stmt];

      if (!isLast) {
        // Set state to next original statement's shuffled index
        const nextShuffled = reverseMap[origIdx + 1];
        body.push(synth({
          type: "ExpressionStatement",
          expression: synth({
            type: "AssignmentExpression",
            operator: "=",
            left: synth({ type: "Identifier", value: stateVar, optional: false, span: sp }),
            right: synth({ type: "NumericLiteral", value: nextShuffled, span: sp }),
            span: sp,
          }),
          span: sp,
        }));
      } else {
        // Last statement: set state to exit value
        body.push(synth({
          type: "ExpressionStatement",
          expression: synth({
            type: "AssignmentExpression",
            operator: "=",
            left: synth({ type: "Identifier", value: stateVar, optional: false, span: sp }),
            right: synth({ type: "NumericLiteral", value: order.length, span: sp }),
            span: sp,
          }),
          span: sp,
        }));
      }

      // break
      body.push(synth({ type: "BreakStatement", label: null, span: sp }));

      return synth({
        type: "SwitchCase",
        test: synth({ type: "NumericLiteral", value: shuffledIdx, span: sp }),
        consequent: body,
        span: sp,
      });
    });

    // var _sXXXXX = <index of original statement 0 in shuffled order>
    const initState = reverseMap[0];

    const dispatchBody: AstNode[] = [
      // var _s = initState
      synth({
        type: "VariableDeclaration",
        kind: "var" as const,
        declare: false,
        declarations: [synth({
          type: "VariableDeclarator",
          id: synth({ type: "Identifier", value: stateVar, optional: false, span: sp }),
          init: synth({ type: "NumericLiteral", value: initState, span: sp }),
          definite: false,
          span: sp,
        })],
        span: sp,
      }),
      // while(_s < N) { switch(_s) { ... } }
      synth({
        type: "WhileStatement",
        test: synth({
          type: "BinaryExpression",
          operator: "<",
          left: synth({ type: "Identifier", value: stateVar, optional: false, span: sp }),
          right: synth({ type: "NumericLiteral", value: order.length, span: sp }),
          span: sp,
        }),
        body: synth({
          type: "BlockStatement",
          stmts: [synth({
            type: "SwitchStatement",
            discriminant: synth({ type: "Identifier", value: stateVar, optional: false, span: sp }),
            bodyCtxt: 0,
            cases,
            span: sp,
          })],
          span: sp,
        }),
        span: sp,
      }),
    ];

    if (isClassMethod) {
      result.function = { ...result.function, body: { ...bodyBlock, stmts: dispatchBody } };
    } else {
      result.body = { ...bodyBlock, stmts: dispatchBody };
    }
  }

  return result;
}

// --- Property Indirection ---
// obj.prop → obj["prop"] to hide member names from simple grep
function applyPropertyIndirection(ast: AstNode, rng: () => number): AstNode {
  if (!ast || typeof ast !== "object") return ast;
  if (Array.isArray(ast)) return ast.map((n) => applyPropertyIndirection(n, rng));
  if (!ast.type) return ast;

  const result: any = { ...ast };
  for (const key of Object.keys(result)) {
    if (SKIP_KEYS.has(key)) continue;
    const val = result[key];
    if (val && typeof val === "object") {
      result[key] = applyPropertyIndirection(val, rng);
    }
  }

  // Convert obj.prop to obj["prop"]
  if (
    result.type === "MemberExpression" &&
    result.property?.type === "Identifier" &&
    rng() < 0.7
  ) {
    const propName = result.property.value;
    if (propName.length >= 2 && propName !== "__proto__") {
      return {
        ...result,
        property: synth({
          type: "Computed",
          expression: synth({
            type: "StringLiteral",
            value: propName,
            raw: `"${propName}"`,
            span: result.property.span,
          }),
          span: result.property.span,
        }),
      };
    }
  }

  return result;
}

// --- Post-module String Encryption Pass ---
// Encrypts StringLiterals created by property indirection and member mangling
function walkAndEncryptStrings(node: AstNode, rng: () => number): AstNode {
  if (!node || typeof node !== "object") return node;
  if (Array.isArray(node)) return node.map((n) => walkAndEncryptStrings(n, rng));
  if (!node.type) {
    const r: any = {};
    for (const key of Object.keys(node)) {
      if (SKIP_KEYS.has(key)) { r[key] = node[key]; continue; }
      r[key] = walkAndEncryptStrings(node[key], rng);
    }
    return r;
  }

  const result = { ...node };
  for (const key of Object.keys(result)) {
    if (SKIP_KEYS.has(key)) continue;
    const val = result[key];
    if (val && typeof val === "object") {
      result[key] = walkAndEncryptStrings(val, rng);
    }
  }

  return encryptStringLiteral(result, rng);
}

// --- Member Key Mangling ---
// Renames class method keys, class property keys, and this.prop access consistently
const KEEP_KEYS = new Set([
  "constructor", "toString", "valueOf", "toJSON", "hasOwnProperty",
  "length", "prototype", "name", "apply", "call", "bind",
  "then", "catch", "finally", "next", "return", "throw",
  "get", "set", "delete", "has", "size", "clear", "entries", "keys", "values",
  "forEach", "map", "filter", "reduce", "find", "findIndex", "some", "every",
  "includes", "indexOf", "lastIndexOf", "push", "pop", "shift", "unshift",
  "splice", "slice", "concat", "join", "sort", "reverse", "flat", "flatMap",
  "fill", "copyWithin", "at",
  "charCodeAt", "codePointAt", "startsWith", "endsWith", "trim", "trimStart",
  "trimEnd", "padStart", "padEnd", "repeat", "replace", "replaceAll", "split",
  "substring", "toLowerCase", "toUpperCase", "normalize", "match", "matchAll",
  "search", "localeCompare",
  "toFixed", "toPrecision", "toExponential",
  "observe", "disconnect", "takeRecords",
  "addEventListener", "removeEventListener", "dispatchEvent",
  "appendChild", "removeChild", "insertBefore", "replaceChild",
  "createElement", "createTextNode", "getElementById", "getElementsByClassName",
  "getElementsByTagName", "querySelector", "querySelectorAll",
  "getAttribute", "setAttribute", "removeAttribute", "hasAttribute",
  "classList", "className", "innerHTML", "outerHTML", "textContent", "innerText",
  "style", "children", "childNodes", "parentNode", "parentElement",
  "firstChild", "lastChild", "nextSibling", "previousSibling",
  "firstElementChild", "lastElementChild", "prepend", "append", "before", "after",
  "tagName", "nodeName", "nodeType", "nodeValue",
  "value", "type", "checked", "selected", "disabled", "readOnly",
  "href", "src", "alt", "title", "placeholder", "action", "method",
  "target", "rel", "id", "role",
  "width", "height", "top", "left", "right", "bottom",
  "scrollTop", "scrollLeft", "scrollWidth", "scrollHeight",
  "clientWidth", "clientHeight", "offsetWidth", "offsetHeight",
  "getBoundingClientRect", "contains", "closest", "matches",
  "preventDefault", "stopPropagation", "stopImmediatePropagation",
  "log", "warn", "error", "info", "debug", "trace", "table", "dir",
  "now", "getTime", "toISOString", "toLocaleDateString",
  "resolve", "reject", "all", "race", "allSettled", "any",
  "parse", "stringify",
  "sqrt", "abs", "floor", "ceil", "round", "min", "max", "pow", "random",
  "sin", "cos", "tan", "log", "log2", "log10", "exp", "PI", "E",
  "freeze", "assign", "create", "defineProperty", "getOwnPropertyDescriptor",
  "getPrototypeOf", "setPrototypeOf",
  "isArray", "from", "of",
  "supports", "integrity", "referrerPolicy", "crossOrigin", "credentials",
  "ep", "addedNodes", "relList",
  "background", "color", "display", "visibility", "opacity",
]);

function mangleMemberKeys(ast: AstNode, rng: () => number): AstNode {
  const keyMap = new Map<string, string>();
  let counter = 0;

  function genKey(): string {
    counter++;
    const hex = Math.floor(rng() * 0xfffffff).toString(16).padStart(7, "0");
    return `_m${hex}`;
  }

  // Pass 1: Collect class member keys from ClassDeclaration/ClassExpression
  function collectClassKeys(node: AstNode): void {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) { node.forEach(collectClassKeys); return; }

    if (node.type === "ClassDeclaration" || node.type === "ClassExpression") {
      const members = node.body || [];
      for (const member of members) {
        if (!member) continue;
        if (member.type === "ClassMethod" || member.type === "ClassProperty") {
          const key = member.key;
          if (key?.type === "Identifier" && !KEEP_KEYS.has(key.value) && !GLOBALS.has(key.value)) {
            if (!keyMap.has(key.value)) {
              keyMap.set(key.value, genKey());
            }
          }
        }
      }
    }

    for (const key of Object.keys(node)) {
      if (SKIP_KEYS.has(key)) continue;
      const val = node[key];
      if (val && typeof val === "object") collectClassKeys(val);
    }
  }

  // Pass 2: Rename class member keys AND this.prop access
  function renameKeys(node: AstNode): AstNode {
    if (!node || typeof node !== "object") return node;
    if (Array.isArray(node)) return node.map(renameKeys);
    if (!node.type) {
      const r: any = {};
      for (const key of Object.keys(node)) {
        if (SKIP_KEYS.has(key)) { r[key] = node[key]; continue; }
        r[key] = renameKeys(node[key]);
      }
      return r;
    }

    // Rename class method/property keys
    if (node.type === "ClassMethod" || node.type === "ClassProperty") {
      const r = { ...node };
      if (r.key?.type === "Identifier" && keyMap.has(r.key.value)) {
        r.key = { ...r.key, value: keyMap.get(r.key.value) };
      }
      for (const key of Object.keys(r)) {
        if (key === "key" || SKIP_KEYS.has(key)) continue;
        const val = r[key];
        if (val && typeof val === "object") r[key] = renameKeys(val);
      }
      return r;
    }

    // Rename this.prop and obj.prop where prop is in keyMap
    if (node.type === "MemberExpression") {
      const obj = renameKeys(node.object);
      let prop = node.property;
      if (prop?.type === "Identifier" && keyMap.has(prop.value)) {
        prop = { ...prop, value: keyMap.get(prop.value) };
      } else if (prop?.type === "Computed" && prop.expression?.type === "StringLiteral" && keyMap.has(prop.expression.value)) {
        prop = { ...prop, expression: { ...prop.expression, value: keyMap.get(prop.expression.value), raw: `"${keyMap.get(prop.expression.value)}"` } };
      } else {
        prop = node.computed ? renameKeys(prop) : prop;
      }
      return { ...node, object: obj, property: prop };
    }

    // DON'T rename object literal keys — they may be part of a public API
    // (e.g., window.calc = { digit: ... } must stay "digit" for HTML onclick)
    if (node.type === "KeyValueProperty" || node.type === "GetterProperty" || node.type === "SetterProperty") {
      return { ...node, key: node.key, value: renameKeys(node.value) };
    }

    // Don't rename standalone string literals — they could be public API references

    const r = { ...node };
    for (const key of Object.keys(r)) {
      if (SKIP_KEYS.has(key)) continue;
      const val = r[key];
      if (val && typeof val === "object") r[key] = renameKeys(val);
    }
    return r;
  }

  collectClassKeys(ast);
  if (keyMap.size === 0) return ast;
  return renameKeys(ast);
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
