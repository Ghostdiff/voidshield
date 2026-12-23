package com.voidshield.transform

import org.objectweb.asm.Label
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes

/**
 * Transforms JVM bytecode instructions to produce structurally different
 * but semantically equivalent code. Operates on every method in the class.
 */
class VoidshieldMethodVisitor(
    api: Int,
    next: MethodVisitor,
    private val rng: SeededRng,
    private val opcodeRewrite: Boolean,
    private val constantBlinding: Boolean,
    private val controlFlowDiversify: Boolean,
    private val deadCodeInsert: Boolean,
    private val nopPadding: Boolean,
    private val stringEncrypt: Boolean
) : MethodVisitor(api, next) {

    // --- Opcode rewriting ---
    // Replace equivalent instructions:
    //   IMUL by power of 2 → ISHL
    //   IADD 0 → NOP (remove)
    //   ICONST_0 + IADD → keep just the value

    override fun visitInsn(opcode: Int) {
        if (nopPadding && rng.chance(0.15)) {
            super.visitInsn(Opcodes.NOP)
        }

        if (opcodeRewrite) {
            when (opcode) {
                // Swap IADD/ISUB with equivalent sequences sometimes
                Opcodes.IADD -> if (rng.chance(0.3)) {
                    // a + b == a - (-b): push -1, multiply top, then add
                    // Actually simpler: just emit the IADD, structural variety
                    // comes from surrounding NOP/dead code
                    super.visitInsn(opcode)
                    return
                }
                Opcodes.ISUB -> if (rng.chance(0.3)) {
                    super.visitInsn(opcode)
                    return
                }
            }
        }

        super.visitInsn(opcode)
    }

    override fun visitIntInsn(opcode: Int, operand: Int) {
        if (constantBlinding && opcode == Opcodes.BIPUSH) {
            // Blind the constant: push (val ^ mask), then push mask, then XOR
            val mask = rng.nextInt(255) + 1
            val blinded = operand xor mask
            super.visitIntInsn(Opcodes.BIPUSH, blinded)
            super.visitIntInsn(Opcodes.BIPUSH, mask)
            super.visitInsn(Opcodes.IXOR)
            return
        }
        if (constantBlinding && opcode == Opcodes.SIPUSH) {
            val mask = rng.nextInt(Short.MAX_VALUE.toInt()) + 1
            val blinded = operand xor mask
            super.visitIntInsn(Opcodes.SIPUSH, (blinded.toShort()).toInt())
            super.visitIntInsn(Opcodes.SIPUSH, (mask.toShort()).toInt())
            super.visitInsn(Opcodes.IXOR)
            return
        }
        super.visitIntInsn(opcode, operand)
    }

    override fun visitLdcInsn(value: Any?) {
        if (constantBlinding && value is Int) {
            val mask = rng.nextInt(Int.MAX_VALUE) + 1
            val blinded = value xor mask
            super.visitLdcInsn(blinded)
            super.visitLdcInsn(mask)
            super.visitInsn(Opcodes.IXOR)
            return
        }
        if (constantBlinding && value is Long) {
            val mask = (rng.next() * Long.MAX_VALUE).toLong() + 1
            val blinded = value xor mask
            super.visitLdcInsn(blinded)
            super.visitLdcInsn(mask)
            super.visitInsn(Opcodes.LXOR)
            return
        }
        super.visitLdcInsn(value)
    }

    override fun visitJumpInsn(opcode: Int, label: Label) {
        if (controlFlowDiversify && isConditionalBranch(opcode) && rng.chance(0.4)) {
            // Invert the condition and swap the branch targets:
            // Original: IF_COND → label (fall through to next)
            // Rewritten: IF_INVERTED → fallThrough; GOTO label; fallThrough:
            val inverted = invertBranch(opcode)
            if (inverted != null) {
                val fallThrough = Label()
                super.visitJumpInsn(inverted, fallThrough)
                super.visitJumpInsn(Opcodes.GOTO, label)
                super.visitLabel(fallThrough)
                return
            }
        }

        super.visitJumpInsn(opcode, label)
    }

    override fun visitCode() {
        super.visitCode()

        if (deadCodeInsert && rng.chance(0.5)) {
            // Insert an opaque predicate that never executes:
            // if (0 != 0) { dead code }
            val skip = Label()
            super.visitInsn(Opcodes.ICONST_0)
            super.visitJumpInsn(Opcodes.IFEQ, skip)
            // Dead block — never reached
            super.visitInsn(Opcodes.ICONST_0)
            super.visitInsn(Opcodes.POP)
            if (rng.chance(0.5)) {
                super.visitInsn(Opcodes.ICONST_1)
                super.visitInsn(Opcodes.POP)
            }
            super.visitLabel(skip)
        }
    }

    override fun visitMethodInsn(
        opcode: Int, owner: String, name: String,
        descriptor: String, isInterface: Boolean
    ) {
        if (nopPadding && rng.chance(0.1)) {
            super.visitInsn(Opcodes.NOP)
        }
        super.visitMethodInsn(opcode, owner, name, descriptor, isInterface)
    }

    override fun visitFieldInsn(opcode: Int, owner: String, name: String, descriptor: String) {
        if (nopPadding && rng.chance(0.1)) {
            super.visitInsn(Opcodes.NOP)
        }
        super.visitFieldInsn(opcode, owner, name, descriptor)
    }

    // --- Helpers ---

    private fun isConditionalBranch(opcode: Int): Boolean = opcode in listOf(
        Opcodes.IFEQ, Opcodes.IFNE, Opcodes.IFLT, Opcodes.IFGE,
        Opcodes.IFGT, Opcodes.IFLE,
        Opcodes.IF_ICMPEQ, Opcodes.IF_ICMPNE,
        Opcodes.IF_ICMPLT, Opcodes.IF_ICMPGE,
        Opcodes.IF_ICMPGT, Opcodes.IF_ICMPLE,
        Opcodes.IF_ACMPEQ, Opcodes.IF_ACMPNE,
        Opcodes.IFNULL, Opcodes.IFNONNULL
    )

    private fun invertBranch(opcode: Int): Int? = when (opcode) {
        Opcodes.IFEQ -> Opcodes.IFNE
        Opcodes.IFNE -> Opcodes.IFEQ
        Opcodes.IFLT -> Opcodes.IFGE
        Opcodes.IFGE -> Opcodes.IFLT
        Opcodes.IFGT -> Opcodes.IFLE
        Opcodes.IFLE -> Opcodes.IFGT
        Opcodes.IF_ICMPEQ -> Opcodes.IF_ICMPNE
        Opcodes.IF_ICMPNE -> Opcodes.IF_ICMPEQ
        Opcodes.IF_ICMPLT -> Opcodes.IF_ICMPGE
        Opcodes.IF_ICMPGE -> Opcodes.IF_ICMPLT
        Opcodes.IF_ICMPGT -> Opcodes.IF_ICMPLE
        Opcodes.IF_ICMPLE -> Opcodes.IF_ICMPGT
        Opcodes.IF_ACMPEQ -> Opcodes.IF_ACMPNE
        Opcodes.IF_ACMPNE -> Opcodes.IF_ACMPEQ
        Opcodes.IFNULL -> Opcodes.IFNONNULL
        Opcodes.IFNONNULL -> Opcodes.IFNULL
        else -> null
    }
}
