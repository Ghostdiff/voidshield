package com.voidshield.transform

/** Simple seeded PRNG for deterministic transforms. */
class SeededRng(seed: ByteArray) {
    private var state: Long

    init {
        var s = 0L
        for (i in seed.indices.take(8)) {
            s = s or ((seed[i].toLong() and 0xFF) shl (i * 8))
        }
        if (s == 0L) s = 0x12345678ABCDEF01L
        state = s
    }

    /** Returns a value in [0, 1). */
    fun next(): Double {
        // xorshift64
        state = state xor (state shl 13)
        state = state xor (state shr 7)
        state = state xor (state shl 17)
        return (state.toULong().toDouble()) / ULong.MAX_VALUE.toDouble()
    }

    /** Returns a random int in [0, bound). */
    fun nextInt(bound: Int): Int {
        return (next() * bound).toInt().coerceIn(0, bound - 1)
    }

    /** Returns true with given probability. */
    fun chance(probability: Double): Boolean = next() < probability
}
