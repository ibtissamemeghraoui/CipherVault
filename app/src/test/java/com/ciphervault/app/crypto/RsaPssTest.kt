package com.ciphervault.app.crypto

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAPrivateKeySpec
import java.security.spec.RSAPublicKeySpec

class RsaPssTest {

    companion object {
        // Générées une seule fois (peut prendre quelques secondes)
        val key: RsaKey by lazy { Rsa.generateKeys(2048) }
        val otherKey: RsaKey by lazy { Rsa.generateKeys(2048) }
    }

    private val pssSpec = PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)
    private val message = "paquet chiffré + en-tête à signer".toByteArray()

    @Test
    fun signature_valide_et_refus_des_modifications() {
        val sig = RsaPss.sign(message, key)
        assertTrue(RsaPss.verify(message, sig, key.publicOnly()))

        // message modifié
        val modifie = message.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFalse(RsaPss.verify(modifie, sig, key.publicOnly()))

        // signature modifiée
        val sigAbimee = sig.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
        assertFalse(RsaPss.verify(message, sigAbimee, key.publicOnly()))

        // mauvais expéditeur
        assertFalse(RsaPss.verify(message, sig, otherKey.publicOnly()))
    }

    @Test
    fun deux_signatures_du_meme_message_sont_differentes_mais_valides() {
        // le sel aléatoire rend la signature probabiliste
        val a = RsaPss.sign(message, key)
        val b = RsaPss.sign(message, key)
        assertFalse(a.contentEquals(b))
        assertTrue(RsaPss.verify(message, a, key.publicOnly()))
        assertTrue(RsaPss.verify(message, b, key.publicOnly()))
    }

    @Test
    fun notre_signature_est_acceptee_par_java() {
        val sig = RsaPss.sign(message, key)
        val pub = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(key.n, key.e))
        val verifieur = Signature.getInstance("RSASSA-PSS")
        verifieur.setParameter(pssSpec)
        verifieur.initVerify(pub)
        verifieur.update(message)
        assertTrue(verifieur.verify(sig))
    }

    @Test
    fun la_signature_de_java_est_acceptee_par_nous() {
        val priv = KeyFactory.getInstance("RSA").generatePrivate(RSAPrivateKeySpec(key.n, key.d))
        val signeur = Signature.getInstance("RSASSA-PSS")
        signeur.setParameter(pssSpec)
        signeur.initSign(priv)
        signeur.update(message)
        val sig = signeur.sign()
        assertTrue(RsaPss.verify(message, sig, key.publicOnly()))
    }
}

