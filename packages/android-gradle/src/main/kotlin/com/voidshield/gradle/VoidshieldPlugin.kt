package com.voidshield.gradle

import com.android.build.api.instrumentation.FramesComputationMode
import com.android.build.api.instrumentation.InstrumentationScope
import com.android.build.api.variant.AndroidComponentsExtension
import org.gradle.api.Plugin
import org.gradle.api.Project

class VoidshieldPlugin : Plugin<Project> {
    override fun apply(project: Project) {
        val ext = project.extensions.create("voidshield", VoidshieldExtension::class.java).apply {
            seed.convention("")
            exclude.convention(emptyList())
            opcodeRewrite.convention(true)
            constantBlinding.convention(true)
            controlFlowDiversify.convention(true)
            deadCodeInsert.convention(true)
            nopPadding.convention(true)
            stringEncrypt.convention(true)
            arithmeticObfuscation.convention(true)
            releaseOnly.convention(true)
        }

        project.plugins.withId("com.android.application") {
            registerTransform(project, ext)
        }
        project.plugins.withId("com.android.library") {
            registerTransform(project, ext)
        }
    }

    private fun registerTransform(project: Project, ext: VoidshieldExtension) {
        val androidComponents = project.extensions.getByType(AndroidComponentsExtension::class.java)

        androidComponents.onVariants { variant ->
            val isRelease = variant.buildType == "release"
            if (ext.releaseOnly.get() && !isRelease) return@onVariants

            variant.instrumentation.transformClassesWith(
                VoidshieldClassVisitorFactory::class.java,
                InstrumentationScope.ALL
            ) { params ->
                params.seed.set(ext.seed)
                params.excludePatterns.set(ext.exclude)
                params.opcodeRewrite.set(ext.opcodeRewrite)
                params.constantBlinding.set(ext.constantBlinding)
                params.controlFlowDiversify.set(ext.controlFlowDiversify)
                params.deadCodeInsert.set(ext.deadCodeInsert)
                params.nopPadding.set(ext.nopPadding)
                params.stringEncrypt.set(ext.stringEncrypt)
                params.arithmeticObfuscation.set(ext.arithmeticObfuscation)
            }

            variant.instrumentation.setAsmFramesComputationMode(
                FramesComputationMode.COMPUTE_FRAMES_FOR_INSTRUMENTED_METHODS
            )
        }
    }
}
