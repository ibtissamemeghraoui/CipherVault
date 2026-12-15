package com.ciphervault.app.crypto  // <-- adapte si ton package est différent

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.SecureRandom

class AesTest {

    @Test
    fun sbox_table_egale_au_calcul_mathematique() {
        Aes.checkSbox()
    }

    @Test
    fun fips197_annexe_B() {
        val key = AesKey("2b7e151628aed2a6abf7158809cf4f3c".hexToBytes())
        val pt = "3243f6a8885a308d313198a2e0370734".hexToBytes()
        assertEquals("3925841d02dc09fbdc118597196a0b32", key.encryptBlock(pt).toHex())
    }

    @Test
    fun fips197_annexe_C_toutes_tailles() {
        val pt = "00112233445566778899aabbccddeeff".hexToBytes()
        val cas = listOf(
            Pair("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
            Pair("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
            Pair("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
        )
        for ((k, attendu) in cas) {
            val key = AesKey(k.hexToBytes())
            val c = key.encryptBlock(pt)
            assertEquals(attendu, c.toHex())
            assertArrayEquals(pt, key.decryptBlock(c))
        }
    }

    @Test
    fun cbc_identique_a_javax_crypto() {
        val rnd = SecureRandom()
        for (taille in listOf(16, 24, 32)) {
            for (longueur in listOf(0, 5, 16, 40, 1000)) {
                val k = ByteArray(taille).also { rnd.nextBytes(it) }
                val iv = ByteArray(16).also { rnd.nextBytes(it) }
                val data = ByteArray(longueur).also { rnd.nextBytes(it) }

                val ours = Cbc.encrypt(data, AesKey(k), iv)

                val ref = Cipher.getInstance("AES/CBC/PKCS5Padding")
                ref.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "AES"), IvParameterSpec(iv))
                assertArrayEquals("AES-${taille * 8}, $longueur octets", ref.doFinal(data), ours)

                assertArrayEquals(data, Cbc.decrypt(ours, AesKey(k), iv))
            }
        }
    }
}
