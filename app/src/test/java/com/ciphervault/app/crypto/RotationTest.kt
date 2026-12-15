package com.ciphervault.app.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.fail
import org.junit.Test

class RotationTest {

    companion object {
        // Générées une seule fois (peut prendre quelques secondes)
        val oldKey: RsaKey by lazy { Rsa.generateKeys(2048) }
        val newKey: RsaKey by lazy { Rsa.generateKeys(2048) }
    }

    @Test
    fun la_rotation_garde_le_contenu_et_change_l_enveloppe() {
        val msg = "contenu confidentiel du coffre".toByteArray()
        for (seq in 0..2) {                                   // AES-128, 192 puis 256
            val p = Hybrid.encrypt(msg, oldKey.publicOnly(), seq)
            val r = Rotation.rewrap(p, oldKey, newKey.publicOnly())

            // le contenu chiffré n'a pas bougé
            assertArrayEquals(p.ct, r.ct)
            assertArrayEquals(p.iv, r.iv)
            assertArrayEquals(p.tag, r.tag)
            assertEquals(p.size, r.size)
            assertEquals(p.seq, r.seq)
            // l'enveloppe RSA, elle, est nouvelle
            assertFalse(p.rsaKeys.contentEquals(r.rsaKeys))

            // la nouvelle clé déchiffre, l'ancienne ne peut plus
            assertArrayEquals(msg, Hybrid.decrypt(r, newKey))
            try {
                Hybrid.decrypt(r, oldKey)
                fail("L'ancienne clé ne devrait plus fonctionner")
            } catch (e: CryptoException) {
                // attendu
            }
        }
    }

    @Test
    fun rotation_avec_une_mauvaise_ancienne_cle_est_refusee() {
        val p = Hybrid.encrypt("secret".toByteArray(), oldKey.publicOnly(), 1)
        try {
            Rotation.rewrap(p, newKey, newKey.publicOnly())   // newKey n'est pas la bonne clé d'origine
            fail("La rotation aurait dû être refusée")
        } catch (e: CryptoException) {
            // attendu
        }
    }
}
