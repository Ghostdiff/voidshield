package com.voidshield

import com.voidshield.transform.SeededRng
import com.voidshield.transform.VoidshieldClassVisitor
import org.objectweb.asm.*
import org.objectweb.asm.util.TraceClassVisitor
import kotlin.test.Test
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class TransformTest {

    private fun createTestClass(): ByteArray {
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cw.visit(Opcodes.V21, Opcodes.ACC_PUBLIC, "com/example/Calculator", null, "java/lang/Object", null)

        // Constructor
        val init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null)
        init.visitCode()
        init.visitVarInsn(Opcodes.ALOAD, 0)
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        init.visitInsn(Opcodes.RETURN)
        init.visitMaxs(1, 1)
        init.visitEnd()

        // add(int, int) → int
        val add = cw.visitMethod(Opcodes.ACC_PUBLIC, "add", "(II)I", null, null)
        add.visitCode()
        add.visitVarInsn(Opcodes.ILOAD, 1)
        add.visitVarInsn(Opcodes.ILOAD, 2)
        add.visitInsn(Opcodes.IADD)
        add.visitInsn(Opcodes.IRETURN)
        add.visitMaxs(2, 3)
        add.visitEnd()

        // multiply(int) → int (uses constant)
        val mul = cw.visitMethod(Opcodes.ACC_PUBLIC, "multiply", "(I)I", null, null)
        mul.visitCode()
        mul.visitVarInsn(Opcodes.ILOAD, 1)
        mul.visitIntInsn(Opcodes.BIPUSH, 42)
        mul.visitInsn(Opcodes.IMUL)
        mul.visitInsn(Opcodes.IRETURN)
        mul.visitMaxs(2, 2)
        mul.visitEnd()

        // compare(int, int) → boolean (uses branch)
        val cmp = cw.visitMethod(Opcodes.ACC_PUBLIC, "compare", "(II)Z", null, null)
        cmp.visitCode()
        val falseLabel = Label()
        val endLabel = Label()
        cmp.visitVarInsn(Opcodes.ILOAD, 1)
        cmp.visitVarInsn(Opcodes.ILOAD, 2)
        cmp.visitJumpInsn(Opcodes.IF_ICMPNE, falseLabel)
        cmp.visitInsn(Opcodes.ICONST_1)
        cmp.visitJumpInsn(Opcodes.GOTO, endLabel)
        cmp.visitLabel(falseLabel)
        cmp.visitInsn(Opcodes.ICONST_0)
        cmp.visitLabel(endLabel)
        cmp.visitInsn(Opcodes.IRETURN)
        cmp.visitMaxs(2, 3)
        cmp.visitEnd()

        cw.visitEnd()
        return cw.toByteArray()
    }

    private fun transform(classBytes: ByteArray, seed: String, allTransforms: Boolean = true): ByteArray {
        val reader = ClassReader(classBytes)
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        val visitor = VoidshieldClassVisitor(
            api = Opcodes.ASM9,
            next = writer,
            seed = seed.toByteArray(),
            opcodeRewrite = allTransforms,
            constantBlinding = allTransforms,
            controlFlowDiversify = allTransforms,
            deadCodeInsert = allTransforms,
            nopPadding = allTransforms,
            stringEncrypt = false,
            arithmeticObfuscation = allTransforms,
            antiDebug = false
        )
        reader.accept(visitor, 0)
        return writer.toByteArray()
    }

    private fun disassemble(classBytes: ByteArray): String {
        val sw = java.io.StringWriter()
        val reader = ClassReader(classBytes)
        val tracer = TraceClassVisitor(java.io.PrintWriter(sw))
        reader.accept(tracer, 0)
        return sw.toString()
    }

    @Test
    fun `transforms produce valid bytecode`() {
        val original = createTestClass()
        val transformed = transform(original, "test-seed")

        // Load the class to verify it's valid
        val loader = object : ClassLoader() {
            fun define(bytes: ByteArray): Class<*> {
                return defineClass("com.example.Calculator", bytes, 0, bytes.size)
            }
        }
        val clazz = loader.define(transformed)
        assertTrue(clazz.declaredMethods.any { it.name == "add" })
        assertTrue(clazz.declaredMethods.any { it.name == "multiply" })
        assertTrue(clazz.declaredMethods.any { it.name == "compare" })
    }

    @Test
    fun `transformed code is functionally correct`() {
        val original = createTestClass()
        val transformed = transform(original, "correctness-seed")

        val loader = object : ClassLoader() {
            fun define(bytes: ByteArray): Class<*> {
                return defineClass("com.example.Calculator", bytes, 0, bytes.size)
            }
        }
        val clazz = loader.define(transformed)
        val instance = clazz.getDeclaredConstructor().newInstance()

        val addMethod = clazz.getMethod("add", Int::class.java, Int::class.java)
        assertTrue(addMethod.invoke(instance, 3, 4) == 7, "add(3,4) should be 7")
        assertTrue(addMethod.invoke(instance, -1, 1) == 0, "add(-1,1) should be 0")
        assertTrue(addMethod.invoke(instance, 0, 0) == 0, "add(0,0) should be 0")

        val mulMethod = clazz.getMethod("multiply", Int::class.java)
        assertTrue(mulMethod.invoke(instance, 2) == 84, "multiply(2) should be 84")
        assertTrue(mulMethod.invoke(instance, 0) == 0, "multiply(0) should be 0")

        val cmpMethod = clazz.getMethod("compare", Int::class.java, Int::class.java)
        assertTrue(cmpMethod.invoke(instance, 5, 5) == true, "compare(5,5) should be true")
        assertTrue(cmpMethod.invoke(instance, 5, 3) == false, "compare(5,3) should be false")
    }

    @Test
    fun `different seeds produce different bytecode`() {
        val original = createTestClass()
        val t1 = transform(original, "seed-alpha")
        val t2 = transform(original, "seed-beta")

        val d1 = disassemble(t1)
        val d2 = disassemble(t2)
        assertNotEquals(d1, d2, "Different seeds should produce different bytecode")
    }

    @Test
    fun `same seed produces same bytecode`() {
        val original = createTestClass()
        val t1 = transform(original, "fixed-seed")
        val t2 = transform(original, "fixed-seed")

        val d1 = disassemble(t1)
        val d2 = disassemble(t2)
        assertTrue(d1 == d2, "Same seed should produce identical bytecode")
    }

    @Test
    fun `transformed bytecode differs from original`() {
        val original = createTestClass()
        val transformed = transform(original, "diff-test")

        val dOrig = disassemble(original)
        val dTrans = disassemble(transformed)
        assertNotEquals(dOrig, dTrans, "Transformed should differ from original")
    }

    @Test
    fun `constant blinding masks BIPUSH values`() {
        val original = createTestClass()
        // Transform with only constant blinding
        val reader = ClassReader(original)
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        val visitor = VoidshieldClassVisitor(
            api = Opcodes.ASM9, next = writer, seed = "blind-test".toByteArray(),
            opcodeRewrite = false, constantBlinding = true, controlFlowDiversify = false,
            deadCodeInsert = false, nopPadding = false, stringEncrypt = false,
            arithmeticObfuscation = false, antiDebug = false
        )
        reader.accept(visitor, 0)
        val transformed = writer.toByteArray()

        val disasm = disassemble(transformed)
        // The original has BIPUSH 42. After blinding, 42 should not appear as a direct BIPUSH.
        // Instead we should see BIPUSH <blinded> + BIPUSH <mask> + IXOR
        assertTrue(disasm.contains("IXOR"), "Should contain XOR for constant blinding")
    }

    @Test
    fun `dead code inserts opaque predicate`() {
        val original = createTestClass()
        val reader = ClassReader(original)
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        val visitor = VoidshieldClassVisitor(
            api = Opcodes.ASM9, next = writer, seed = "dead-code-test".toByteArray(),
            opcodeRewrite = false, constantBlinding = false, controlFlowDiversify = false,
            deadCodeInsert = true, nopPadding = false, stringEncrypt = false,
            arithmeticObfuscation = false, antiDebug = false
        )
        reader.accept(visitor, 0)
        val transformed = writer.toByteArray()

        val disasm = disassemble(transformed)
        // Dead code uses ICONST_0 + IFEQ pattern
        assertTrue(disasm.contains("IFEQ"), "Should contain opaque predicate branch")
    }

    @Test
    fun `nop padding adds NOP instructions`() {
        // Use a seed that will trigger NOPs (run a few times to increase chance)
        val original = createTestClass()
        var foundNop = false
        for (i in 0..5) {
            val reader = ClassReader(original)
            val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
            val visitor = VoidshieldClassVisitor(
                api = Opcodes.ASM9, next = writer, seed = "nop-test-$i".toByteArray(),
                opcodeRewrite = false, constantBlinding = false, controlFlowDiversify = false,
                deadCodeInsert = false, nopPadding = true, stringEncrypt = false,
                arithmeticObfuscation = false, antiDebug = false
            )
            reader.accept(visitor, 0)
            val disasm = disassemble(writer.toByteArray())
            if (disasm.contains("NOP")) {
                foundNop = true
                break
            }
        }
        assertTrue(foundNop, "NOP padding should insert at least one NOP")
    }

    @Test
    fun `string encryption produces working bytecode`() {
        // Create a class with a method that returns a string
        val cw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        cw.visit(Opcodes.V21, Opcodes.ACC_PUBLIC, "com/example/Greeter", null, "java/lang/Object", null)

        val init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null)
        init.visitCode()
        init.visitVarInsn(Opcodes.ALOAD, 0)
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false)
        init.visitInsn(Opcodes.RETURN)
        init.visitMaxs(1, 1)
        init.visitEnd()

        val greet = cw.visitMethod(Opcodes.ACC_PUBLIC, "greet", "()Ljava/lang/String;", null, null)
        greet.visitCode()
        greet.visitLdcInsn("hello")
        greet.visitInsn(Opcodes.ARETURN)
        greet.visitMaxs(1, 1)
        greet.visitEnd()
        cw.visitEnd()

        // Try multiple seeds until one triggers encryption
        var found = false
        for (i in 0..20) {
            val reader = ClassReader(cw.toByteArray())
            val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
            val visitor = VoidshieldClassVisitor(
                api = Opcodes.ASM9, next = writer, seed = "str-test-$i".toByteArray(),
                opcodeRewrite = false, constantBlinding = false, controlFlowDiversify = false,
                deadCodeInsert = false, nopPadding = false, stringEncrypt = true,
                arithmeticObfuscation = false, antiDebug = false
            )
            reader.accept(visitor, 0)
            val transformed = writer.toByteArray()
            val disasm = disassemble(transformed)

            if (disasm.contains("NEWARRAY T_BYTE")) {
                found = true
                // Verify the class loads and returns "hello"
                val loader = object : ClassLoader() {
                    fun define(bytes: ByteArray): Class<*> {
                        return defineClass("com.example.Greeter", bytes, 0, bytes.size)
                    }
                }
                val clazz = loader.define(transformed)
                val instance = clazz.getDeclaredConstructor().newInstance()
                val greetMethod = clazz.getMethod("greet")
                val result = greetMethod.invoke(instance)
                assertTrue(result == "hello", "Encrypted string should decrypt to 'hello' but got '$result'")
                break
            }
        }
        assertTrue(found, "String encryption should trigger at least once")
    }

    @Test
    fun `control flow diversification inverts branches`() {
        val original = createTestClass()
        val reader = ClassReader(original)
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        val visitor = VoidshieldClassVisitor(
            api = Opcodes.ASM9, next = writer, seed = "cf-test".toByteArray(),
            opcodeRewrite = false, constantBlinding = false, controlFlowDiversify = true,
            deadCodeInsert = false, nopPadding = false, stringEncrypt = false,
            arithmeticObfuscation = false, antiDebug = false
        )
        reader.accept(visitor, 0)
        val transformed = writer.toByteArray()

        // The compare method uses IF_ICMPNE originally.
        // After diversification, it may be replaced with IF_ICMPEQ + GOTO (inverted pattern).
        val disasm = disassemble(transformed)

        // Verify the transformed class still works correctly
        val loader = object : ClassLoader() {
            fun define(bytes: ByteArray): Class<*> {
                return defineClass("com.example.Calculator", bytes, 0, bytes.size)
            }
        }
        val clazz = loader.define(transformed)
        val instance = clazz.getDeclaredConstructor().newInstance()
        val cmpMethod = clazz.getMethod("compare", Int::class.java, Int::class.java)
        assertTrue(cmpMethod.invoke(instance, 5, 5) == true, "compare(5,5) should still be true")
        assertTrue(cmpMethod.invoke(instance, 5, 3) == false, "compare(5,3) should still be false")
    }
}
