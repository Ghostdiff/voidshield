package com.voidshield.runtime

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class VoidshieldRuntime(
    private val masterSecret: ByteArray,
    private val onThreat: ((ThreatLevel, List<String>) -> Unit)? = null
) {
    private val keyChain = KeyChain(masterSecret)
    private val tripwire = TripwireMonitor()
    private val selector = VariantSelector()
    private val integrityChecker = IntegrityChecker()

    fun check(): ThreatReport {
        val report = tripwire.check()
        if (report.level != ThreatLevel.NONE) {
            onThreat?.invoke(report.level, report.signals)
            if (tripwire.shouldRotate()) {
                keyChain.rotate()
                tripwire.reset()
            }
        }
        if (keyChain.shouldRotate()) {
            keyChain.rotate()
        }
        return report
    }

    fun currentKey(): ByteArray = keyChain.currentKey()

    fun <T> selectVariant(variants: List<T>): T = selector.select(variants)

    fun verifyIntegrity(data: ByteArray, expected: ByteArray): Boolean =
        integrityChecker.verify(data, expected)

    fun computeHash(data: ByteArray): ByteArray =
        integrityChecker.hash(data)
}

class KeyChain(masterSecret: ByteArray) {
    private var currentSlot = 0
    private var key: ByteArray
    private var rotationCount = 0
    private val hmac: Mac

    init {
        hmac = Mac.getInstance("HmacSHA256")
        hmac.init(SecretKeySpec(masterSecret, "HmacSHA256"))
        key = deriveKey(0)
    }

    fun currentKey(): ByteArray = key.copyOf()

    fun rotate() {
        currentSlot++
        rotationCount++
        key = deriveKey(currentSlot)
    }

    fun shouldRotate(): Boolean = rotationCount == 0 ||
        (System.currentTimeMillis() / 60_000) % 5 == 0L

    private fun deriveKey(slot: Int): ByteArray {
        val input = "voidshield:slot:$slot".toByteArray()
        return hmac.doFinal(input)
    }
}

enum class ThreatLevel { NONE, LOW, MEDIUM, HIGH }

data class ThreatReport(
    val level: ThreatLevel,
    val signals: List<String>,
    val timestamp: Long = System.currentTimeMillis()
)

class TripwireMonitor {
    private var escalationCount = 0

    fun check(): ThreatReport {
        val signals = mutableListOf<String>()

        if (detectDebuggerTiming()) signals.add("timing_anomaly")
        if (detectDebugger()) signals.add("debugger_attached")
        if (detectEmulator()) signals.add("emulator_detected")
        if (detectIntegrity()) signals.add("integrity_violation")

        val level = when (signals.size) {
            0 -> ThreatLevel.NONE
            1 -> ThreatLevel.LOW
            2 -> ThreatLevel.MEDIUM
            else -> ThreatLevel.HIGH
        }

        if (level != ThreatLevel.NONE) escalationCount++

        return ThreatReport(level, signals)
    }

    fun shouldRotate(): Boolean = escalationCount >= 3

    fun reset() { escalationCount = 0 }

    private fun detectDebuggerTiming(): Boolean {
        val start = System.nanoTime()
        @Suppress("unused")
        var dummy = 0
        for (i in 0 until 1000) dummy += i
        val elapsed = (System.nanoTime() - start) / 1_000_000
        return elapsed > 50
    }

    private fun detectDebugger(): Boolean = try {
        val debugClass = Class.forName("android.os.Debug")
        val method = debugClass.getMethod("isDebuggerConnected")
        method.invoke(null) as Boolean
    } catch (_: Throwable) { false }

    private fun detectEmulator(): Boolean = try {
        val buildClass = Class.forName("android.os.Build")
        val brand = buildClass.getField("BRAND").get(null) as String
        val model = buildClass.getField("MODEL").get(null) as String
        val product = buildClass.getField("PRODUCT").get(null) as String
        brand.startsWith("generic") || model.contains("Emulator") ||
            product.contains("sdk") || product.contains("emulator")
    } catch (_: Throwable) { false }

    private fun detectIntegrity(): Boolean = try {
        val stackTrace = Thread.currentThread().stackTrace
        stackTrace.any { it.className.contains("frida") || it.className.contains("xposed") }
    } catch (_: Throwable) { false }
}

class VariantSelector {
    private var lastIndex = -1
    private val useCounts = mutableMapOf<Int, Int>()

    fun <T> select(variants: List<T>): T {
        require(variants.isNotEmpty()) { "no variants available" }
        if (variants.size == 1) return variants[0]

        val candidates = variants.indices.filter { it != lastIndex }
        val pool = candidates.ifEmpty { variants.indices.toList() }

        val minUse = pool.minOf { useCounts.getOrDefault(it, 0) }
        val leastUsed = pool.filter { useCounts.getOrDefault(it, 0) == minUse }

        val chosen = leastUsed.random()
        lastIndex = chosen
        useCounts[chosen] = (useCounts[chosen] ?: 0) + 1

        return variants[chosen]
    }
}

class IntegrityChecker {
    fun hash(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun verify(data: ByteArray, expected: ByteArray): Boolean {
        val actual = hash(data)
        if (actual.size != expected.size) return false
        var diff = 0
        for (i in actual.indices) diff = diff or (actual[i].toInt() xor expected[i].toInt())
        return diff == 0
    }
}
