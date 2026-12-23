package com.voidshield.gradle

import com.android.build.api.instrumentation.AsmClassVisitorFactory
import com.android.build.api.instrumentation.ClassContext
import com.android.build.api.instrumentation.ClassData
import com.android.build.api.instrumentation.InstrumentationParameters
import com.voidshield.transform.VoidshieldClassVisitor
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Optional
import org.objectweb.asm.ClassVisitor

interface VoidshieldParams : InstrumentationParameters {
    @get:Input @get:Optional val seed: Property<String>
    @get:Input val excludePatterns: ListProperty<String>
    @get:Input val opcodeRewrite: Property<Boolean>
    @get:Input val constantBlinding: Property<Boolean>
    @get:Input val controlFlowDiversify: Property<Boolean>
    @get:Input val deadCodeInsert: Property<Boolean>
    @get:Input val nopPadding: Property<Boolean>
    @get:Input val stringEncrypt: Property<Boolean>
    @get:Input val arithmeticObfuscation: Property<Boolean>
}

abstract class VoidshieldClassVisitorFactory :
    AsmClassVisitorFactory<VoidshieldParams> {

    override fun createClassVisitor(
        classContext: ClassContext,
        nextClassVisitor: ClassVisitor
    ): ClassVisitor {
        val params = parameters.get()
        val className = classContext.currentClassData.className

        val seedBytes = deriveSeed(params.seed.orNull ?: "", className)

        return VoidshieldClassVisitor(
            api = instrumentationContext.apiVersion.get(),
            next = nextClassVisitor,
            seed = seedBytes,
            opcodeRewrite = params.opcodeRewrite.get(),
            constantBlinding = params.constantBlinding.get(),
            controlFlowDiversify = params.controlFlowDiversify.get(),
            deadCodeInsert = params.deadCodeInsert.get(),
            nopPadding = params.nopPadding.get(),
            stringEncrypt = params.stringEncrypt.get(),
            arithmeticObfuscation = params.arithmeticObfuscation.get()
        )
    }

    override fun isInstrumentable(classData: ClassData): Boolean {
        val className = classData.className
        val params = parameters.get()

        // Never transform Android framework, support libraries, or generated code
        if (className.startsWith("android.") ||
            className.startsWith("androidx.") ||
            className.startsWith("com.google.android.") ||
            className.startsWith("kotlin.") ||
            className.startsWith("kotlinx.") ||
            className.contains(".R$") ||
            className.endsWith(".R") ||
            className.endsWith(".BuildConfig") ||
            className.contains(".databinding.")
        ) return false

        // Check user exclusion patterns
        val excluded = params.excludePatterns.get().any { pattern ->
            matchesPattern(className, pattern)
        }

        return !excluded
    }

    private fun deriveSeed(baseSeed: String, className: String): ByteArray {
        val input = if (baseSeed.isEmpty()) {
            System.currentTimeMillis().toString() + className
        } else {
            baseSeed + className
        }
        return java.security.MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
    }

    private fun matchesPattern(className: String, pattern: String): Boolean {
        val regex = pattern
            .replace(".", "\\.")
            .replace("**", "§§")
            .replace("*", "[^.]*")
            .replace("§§", ".*")
        return Regex(regex).matches(className)
    }
}
