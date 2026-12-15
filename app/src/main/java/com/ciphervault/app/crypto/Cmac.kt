package com.ciphervault.app.crypto

/** AES-CMAC (RFC 4493), avec clé AES-128/192/256. Tag de 128 bits. */
object Cmac {

    /** Multiplication par x dans GF(2^128) (polynôme 0x87). */
    private fun dbl(b: ByteArray): ByteArray {
        require(b.size == 16) { "Le bloc CMAC doit faire 16 octets" }
        val out = ByteArray(16)
        val carry = (b[0].toInt() and 0x80) != 0
        for (i in 0 until 16) {
            val next = if (i < 15) (b[i + 1].toInt() shr 7) and 1 else 0
            out[i] = (((b[i].toInt() shl 1) and 0xFF) or next).toByte()
        }
        if (carry) out[15] = (out[15].toInt() xor 0x87).toByte()
        return out
    }

    fun compute(message: ByteArray, key: AesKey): ByteArray {
        // Sous-clés : L = AES_K(0^128), K1 = 2L, K2 = 2K1
        val l = key.encryptBlock(ByteArray(16))
        val k1 = dbl(l)
        val k2 = dbl(k1)

        val n = maxOf(1, (message.size + 15) / 16)
        val complete = message.isNotEmpty() && message.size % 16 == 0

        val last: ByteArray = if (complete) {
            xorBytes(message.copyOfRange((n - 1) * 16, n * 16), k1)
        } else {
            val remainder = message.copyOfRange((n - 1) * 16, message.size)
            val padded = ByteArray(16)
            remainder.copyInto(padded)
            padded[remainder.size] = 0x80.toByte()
            xorBytes(padded, k2)
        }

        var x = ByteArray(16)
        for (i in 0 until n - 1) {
            x = key.encryptBlock(xorBytes(x, message.copyOfRange(i * 16, (i + 1) * 16)))
        }
        return key.encryptBlock(xorBytes(x, last))
    }

    /** Comparaison en temps constant. */
    fun verify(tag: ByteArray, expected: ByteArray): Boolean {
        if (tag.size != expected.size) return false
        var diff = 0
        for (i in tag.indices) diff = diff or (tag[i].toInt() xor expected[i].toInt())
        return diff == 0
    }
}
