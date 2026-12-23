import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseSmaliClass, serializeSmaliClass } from "./smali-parser.js";

const SAMPLE_SMALI = `.class public Lcom/example/Calc;
.super Ljava/lang/Object;
.source "Calc.java"

.field private value:I

.method public constructor <init>()V
    .registers 1

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static compute(II)I
    .registers 5

    mul-int/lit8 v0, p0, 2
    sub-int v1, p1, v2
    const/16 v2, 10
    if-le v0, v2, :cond_0
    add-int v3, v0, v1
    return v3
    :cond_0
    return v1
.end method

.method public getValue()I
    .registers 2

    iget v0, p0, Lcom/example/Calc;->value:I
    return v0
.end method
`;

describe("smali parser", () => {
  it("parses class name", () => {
    const cls = parseSmaliClass(SAMPLE_SMALI);
    assert.equal(cls.className, "Lcom/example/Calc;");
  });

  it("finds all methods", () => {
    const cls = parseSmaliClass(SAMPLE_SMALI);
    assert.equal(cls.methods.length, 3);
  });

  it("parses method signatures", () => {
    const cls = parseSmaliClass(SAMPLE_SMALI);
    const sigs = cls.methods.map((m) => m.signature);
    assert.ok(sigs.includes("<init>()V"));
    assert.ok(sigs.includes("compute(II)I"));
    assert.ok(sigs.includes("getValue()I"));
  });

  it("parses registers count", () => {
    const cls = parseSmaliClass(SAMPLE_SMALI);
    const compute = cls.methods.find((m) => m.signature === "compute(II)I");
    assert.equal(compute!.registers, 5);
  });

  it("parses instructions", () => {
    const cls = parseSmaliClass(SAMPLE_SMALI);
    const compute = cls.methods.find((m) => m.signature === "compute(II)I");
    const opcodes = compute!.instructions
      .filter((i) => i.opcode && !i.isDirective && !i.label)
      .map((i) => i.opcode);
    assert.ok(opcodes.includes("mul-int/lit8"));
    assert.ok(opcodes.includes("sub-int"));
    assert.ok(opcodes.includes("const/16"));
    assert.ok(opcodes.includes("if-le"));
    assert.ok(opcodes.includes("return"));
  });

  it("parses labels", () => {
    const cls = parseSmaliClass(SAMPLE_SMALI);
    const compute = cls.methods.find((m) => m.signature === "compute(II)I");
    const labels = compute!.instructions.filter((i) => i.label);
    assert.equal(labels.length, 1);
    assert.equal(labels[0]!.label, ":cond_0");
  });

  it("parses fields", () => {
    const cls = parseSmaliClass(SAMPLE_SMALI);
    assert.equal(cls.fields.length, 1);
    assert.ok(cls.fields[0]!.includes("value:I"));
  });

  it("round-trips serialization", () => {
    const cls = parseSmaliClass(SAMPLE_SMALI);
    const output = serializeSmaliClass(cls);
    // Re-parse to verify structural integrity
    const reparsed = parseSmaliClass(output);
    assert.equal(reparsed.className, cls.className);
    assert.equal(reparsed.methods.length, cls.methods.length);
    assert.equal(reparsed.fields.length, cls.fields.length);
  });
});
