package com.voidshield.gradle

import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property

interface VoidshieldExtension {
    /** Seed for deterministic transforms. Default: random per build. */
    val seed: Property<String>

    /** Class name patterns to exclude from transformation (e.g., "com.analytics.**"). */
    val exclude: ListProperty<String>

    /** Enable opcode rewriting (e.g., mul → shift). Default: true. */
    val opcodeRewrite: Property<Boolean>

    /** Enable constant blinding (XOR masking). Default: true. */
    val constantBlinding: Property<Boolean>

    /** Enable control flow diversification (branch restructuring). Default: true. */
    val controlFlowDiversify: Property<Boolean>

    /** Enable dead code insertion. Default: true. */
    val deadCodeInsert: Property<Boolean>

    /** Enable NOP padding. Default: true. */
    val nopPadding: Property<Boolean>

    /** Enable string encryption. Default: true. */
    val stringEncrypt: Property<Boolean>

    /** Enable arithmetic obfuscation (mul → shift). Default: true. */
    val arithmeticObfuscation: Property<Boolean>

    /** Only apply to release builds. Default: true. */
    val releaseOnly: Property<Boolean>
}
