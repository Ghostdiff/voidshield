package com.voidshield.runtime

import java.util.Base64

object StringDecryptor {
    @JvmStatic
    fun decrypt(encoded: String, key: Int): String {
        val encrypted = Base64.getDecoder().decode(encoded)
        val decrypted = ByteArray(encrypted.size) { i ->
            (encrypted[i].toInt() xor key).toByte()
        }
        return String(decrypted, Charsets.UTF_8)
    }
}
