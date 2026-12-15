package com.ciphervault.app.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.spec.MGF1ParameterSpec
import java.security.spec.RSAPrivateKeySpec
import java.security.spec.RSAPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

class HybridTest {

    companion object {
        // Générées une seule fois pour tous les tests (peut prendre quelques secondes)
        val key: RsaKey by lazy { Rsa.generateKeys(2048) }
        val otherKey: RsaKey by lazy { Rsa.generateKeys(2048) }
    }

    private val oaepSpec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)

    private fun mustFail(nom: String, block: () -> Unit) {
        try {
            block()
            fail("$nom : accepté alors que ça devait être refusé")
        } catch (e: CryptoException) {
            // attendu
        }
    }

    @Test
    fun rsa_cles_coherentes() {
        assertEquals(2048, key.n.bitLength())
        val m = BigInteger(2000, java.security.SecureRandom())
        assertEquals(m, m.modPow(key.e, key.n).modPow(key.d!!, key.n))
    }

    @Test
    fun oaep_notre_chiffre_lu_par_javax() {
        val msg = ByteArray(64) { it.toByte() }
        val c = Rsa.oaepEncrypt(msg, key.publicOnly())
        val priv = KeyFactory.getInstance("RSA").generatePrivate(RSAPrivateKeySpec(key.n, key.d))
        val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        cipher.init(Cipher.DECRYPT_MODE, priv, oaepSpec)
        assertArrayEquals(msg, cipher.doFinal(c))
    }

    @Test
    fun oaep_chiffre_javax_lu_par_nous() {
        val msg = ByteArray(48) { (it * 3).toByte() }
        val pub = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(key.n, key.e))
        val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        cipher.init(Cipher.ENCRYPT_MODE, pub, oaepSpec)
        assertArrayEquals(msg, Rsa.oaepDecrypt(cipher.doFinal(msg), key))
    }

    @Test
    fun hybride_rotation_128_192_256() {
        val rot = Rotator()
        val attendu = listOf(16, 24, 32, 16, 24, 32)
        for (i in attendu.indices) {
            val msg = "Message secret #$i".toByteArray()
            val p = Hybrid.encrypt(msg, key.publicOnly(), rot.next())
            assertEquals(attendu[i], p.size)
            assertArrayEquals(msg, Hybrid.decrypt(p, key))
        }
    }

    @Test
    fun hybride_attaques_refusees() {
        val p = Hybrid.encrypt("donnee sensible".toByteArray(), key.publicOnly(), 2)

        mustFail("mauvaise clé privée RSA") { Hybrid.decrypt(p, otherKey) }
        mustFail("texte chiffré modifié") {
            Hybrid.decrypt(p.copy(ct = p.ct.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }), key)
        }
        mustFail("clés RSA modifiées") {
            Hybrid.decrypt(p.copy(rsaKeys = p.rsaKeys.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }), key)
        }
        mustFail("en-tête falsifié (taille forcée à 128 bits)") { Hybrid.decrypt(p.copy(size = 16), key) }
        mustFail("numéro de message falsifié") { Hybrid.decrypt(p.copy(seq = p.seq + 1), key) }
        mustFail("rejeu d'un ancien paquet") { Hybrid.decrypt(p, key, seqMin = p.seq + 1) }
    }
}
