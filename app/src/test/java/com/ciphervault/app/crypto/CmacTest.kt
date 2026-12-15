package com.ciphervault.app.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class CmacTest {

    private val key = AesKey("2b7e151628aed2a6abf7158809cf4f3c".hexToBytes())

    private val msg64 = (
        "6bc1bee22e409f96e93d7e117393172a" +
        "ae2d8a571e03ac9c9eb76fac45af8e51" +
        "30c81c46a35ce411e5fbc1191a0a52ef" +
        "f69f2445df4f9b17ad2b417be66c3710"
    ).hexToBytes()

    @Test
    fun rfc4493_message_vide() {
        assertEquals("bb1d6929e95937287fa37d129b756746", Cmac.compute(ByteArray(0), key).toHex())
    }

    @Test
    fun rfc4493_16_octets() {
        assertEquals("070a16b46b4d4144f79bdd9dd04a287c", Cmac.compute(msg64.copyOfRange(0, 16), key).toHex())
    }

    @Test
    fun rfc4493_40_octets() {
        assertEquals("dfa66747de9ae63030ca32611497c827", Cmac.compute(msg64.copyOfRange(0, 40), key).toHex())
    }

    @Test
    fun rfc4493_64_octets() {
        assertEquals("51f0bebf7e3b9d92fc49741779363cfe", Cmac.compute(msg64, key).toHex())
    }

    @Test
    fun detecte_modification_et_mauvaise_cle_en_128_192_256() {
        val rnd = SecureRandom()
        for (taille in listOf(16, 24, 32)) {
            val k = AesKey(ByteArray(taille).also { rnd.nextBytes(it) })
            val autre = AesKey(ByteArray(taille).also { rnd.nextBytes(it) })
            val m = "Message original a authentifier".toByteArray()
            val tag = Cmac.compute(m, k)

            assertEquals(16, tag.size)
            assertTrue(Cmac.verify(tag, Cmac.compute(m, k)))

            val modifie = m.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            assertFalse(Cmac.verify(tag, Cmac.compute(modifie, k)))
            assertFalse(Cmac.verify(tag, Cmac.compute(m, autre)))
        }
    }
}
