package com.voidshield

import com.voidshield.transform.SeededRng
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class SeededRngTest {
    @Test
    fun `deterministic with same seed`() {
        val seed = "test-seed".toByteArray()
        val rng1 = SeededRng(seed.copyOf())
        val rng2 = SeededRng(seed.copyOf())
        repeat(100) {
            assertEquals(rng1.next(), rng2.next())
        }
    }

    @Test
    fun `different seeds give different sequences`() {
        val rng1 = SeededRng("seed-a".toByteArray())
        val rng2 = SeededRng("seed-b".toByteArray())
        // At least some values should differ
        val diffs = (0 until 20).count { rng1.next() != rng2.next() }
        assertTrue(diffs > 10, "Expected most values to differ, got $diffs/20")
    }

    @Test
    fun `nextInt stays in bounds`() {
        val rng = SeededRng("bound-test".toByteArray())
        repeat(1000) {
            val v = rng.nextInt(10)
            assertTrue(v in 0..9, "Value $v out of bounds")
        }
    }

    @Test
    fun `values are in 0 to 1 range`() {
        val rng = SeededRng("range-test".toByteArray())
        repeat(1000) {
            val v = rng.next()
            assertTrue(v >= 0.0 && v < 1.0, "Value $v out of range")
        }
    }
}
