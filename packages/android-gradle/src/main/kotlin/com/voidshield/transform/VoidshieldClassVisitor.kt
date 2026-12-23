package com.voidshield.transform

import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes

class VoidshieldClassVisitor(
    api: Int,
    next: ClassVisitor,
    private val seed: ByteArray,
    private val opcodeRewrite: Boolean,
    private val constantBlinding: Boolean,
    private val controlFlowDiversify: Boolean,
    private val deadCodeInsert: Boolean,
    private val nopPadding: Boolean,
    private val stringEncrypt: Boolean,
    private val arithmeticObfuscation: Boolean,
    private val antiDebug: Boolean = true
) : ClassVisitor(api, next) {

    private var className: String = ""

    override fun visit(
        version: Int, access: Int, name: String, signature: String?,
        superName: String?, interfaces: Array<out String>?
    ) {
        className = name
        super.visit(version, access, name, signature, superName, interfaces)
    }

    override fun visitMethod(
        access: Int, name: String, descriptor: String,
        signature: String?, exceptions: Array<out String>?
    ): MethodVisitor? {
        val mv = super.visitMethod(access, name, descriptor, signature, exceptions) ?: return null

        // Skip abstract, native, and bridge methods
        if (access and Opcodes.ACC_ABSTRACT != 0) return mv
        if (access and Opcodes.ACC_NATIVE != 0) return mv
        if (access and Opcodes.ACC_BRIDGE != 0) return mv

        // Per-method seed: class seed + method name + descriptor
        val methodSeed = java.security.MessageDigest.getInstance("SHA-256").let {
            it.update(seed)
            it.update(name.toByteArray())
            it.update(descriptor.toByteArray())
            it.digest()
        }

        return VoidshieldMethodVisitor(
            api = api,
            next = mv,
            rng = SeededRng(methodSeed),
            opcodeRewrite = opcodeRewrite,
            constantBlinding = constantBlinding,
            controlFlowDiversify = controlFlowDiversify,
            deadCodeInsert = deadCodeInsert,
            nopPadding = nopPadding,
            stringEncrypt = stringEncrypt,
            arithmeticObfuscation = arithmeticObfuscation,
            antiDebug = antiDebug
        )
    }
}
