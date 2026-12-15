package com.ciphervault.app.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.SecureRandom

class SharingTest {

    companion object {
        // Trois personnes : générées une seule fois (quelques secondes chacune)
        val alice: RsaKey by lazy { Rsa.generateKeys(2048) }
        val bob: RsaKey by lazy { Rsa.generateKeys(2048) }
        val eve: RsaKey by lazy { Rsa.generateKeys(2048) }
    }

    private var counter = 0
    private val seq: () -> Int = { counter++ }

    /** Bob connaît seulement Alice. */
    private val bobContacts: (String) -> RsaKey? = { fp ->
        if (fp == Fingerprint.of(alice)) alice.publicOnly() else null
    }

    private val content = ByteArray(5000).also { SecureRandom().nextBytes(it) }

    private fun mustFail(nom: String, block: () -> Unit) {
        try {
            block()
            fail("$nom : accepté alors que ça devait être refusé")
        } catch (e: CryptoException) {
            // attendu
        }
    }

    private fun flip(b: ByteArray, i: Int): ByteArray = b.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }

    private fun shareAliceToBob() = Sharing.createShare(alice, "Alice", bob.publicOnly(), "contrat.pdf", content, seq)

    // ---------------------------------------------------------------- identité

    @Test
    fun empreinte_au_bon_format() {
        assertTrue(Fingerprint.of(alice).matches(Regex("[0-9a-f]{4}( [0-9a-f]{4}){3}")))
        assertFalse(Fingerprint.of(alice) == Fingerprint.of(bob))
    }

    @Test
    fun identite_aller_retour() {
        val (name, key) = Sharing.decodeIdentity(Sharing.encodeIdentity("Alice", alice.publicOnly()))
        assertEquals("Alice", name)
        assertEquals(alice.n, key.n)
        assertEquals(alice.e, key.e)
        assertEquals(Fingerprint.of(alice), Fingerprint.of(key))
    }

    @Test
    fun cle_publique_trop_faible_refusee() {
        val faible = RsaKey(BigInteger.probablePrime(512, SecureRandom()), BigInteger.valueOf(65537))
        mustFail("clé de 512 bits") { Sharing.decodeIdentity(Sharing.encodeIdentity("Faible", faible)) }
        mustFail("fichier quelconque") { Sharing.decodeIdentity(ByteArray(100) { it.toByte() }) }
    }

    // ---------------------------------------------------------------- partage

    @Test
    fun partage_alice_vers_bob_aller_retour() {
        val share = shareAliceToBob()
        val r = Sharing.openShare(share, bob, bobContacts)
        assertEquals("contrat.pdf", r.fileName)
        assertArrayEquals(content, r.data)
        assertEquals("Alice", r.senderName)
        assertEquals(Fingerprint.of(alice), r.senderFingerprint)
        assertEquals(16, r.shareId.size)
    }

    @Test
    fun deux_partages_ont_des_identifiants_differents() {
        val a = Sharing.openShare(shareAliceToBob(), bob, bobContacts)
        val b = Sharing.openShare(shareAliceToBob(), bob, bobContacts)
        assertFalse(a.shareId.contentEquals(b.shareId))
    }

    @Test
    fun expediteur_inconnu_refuse() {
        mustFail("expéditeur inconnu") { Sharing.openShare(shareAliceToBob(), bob) { null } }
    }

    @Test
    fun mauvais_destinataire_refuse() {
        // Eve intercepte le fichier de Bob : elle connaît Alice, mais le fichier n'est pas pour elle
        val share = shareAliceToBob()
        mustFail("mauvais destinataire") { Sharing.openShare(share, eve, bobContacts) }
    }

    @Test
    fun partage_usurpe_par_eve_refuse() {
        // Eve fabrique un partage pour Bob en se faisant passer pour Alice : sa signature est celle d'Eve
        val faux = Sharing.createShare(eve, "Alice", bob.publicOnly(), "virus.exe", content, seq)
        mustFail("usurpation d'identité") { Sharing.openShare(faux, bob, bobContacts) }
    }

    @Test
    fun fausse_signature_refusee() {
        // Eve reprend le corps d'un vrai partage d'Alice et le re-signe avec sa propre clé
        val vrai = shareAliceToBob()
        val sigLen = ByteBuffer.wrap(vrai, vrai.size - 4, 4).int
        val body = vrai.copyOfRange(0, vrai.size - 4 - sigLen)
        val sigEve = RsaPss.sign(body, eve)
        val faux = body + sigEve + ByteBuffer.allocate(4).putInt(sigEve.size).array()
        mustFail("signature d'Eve") { Sharing.openShare(faux, bob, bobContacts) }
    }

    @Test
    fun toute_modification_d_un_bit_est_refusee() {
        val share = shareAliceToBob()
        val positions = listOf(0, 7, 30, share.size / 3, share.size / 2, share.size - 200, share.size - 2)
        for (p in positions) {
            mustFail("bit modifié à la position $p") { Sharing.openShare(flip(share, p), bob, bobContacts) }
        }
    }

    @Test
    fun fichier_tronque_ou_quelconque_refuse() {
        val share = shareAliceToBob()
        mustFail("fichier tronqué") { Sharing.openShare(share.copyOf(share.size - 50), bob, bobContacts) }
        mustFail("fichier trop court") { Sharing.openShare(ByteArray(10), bob, bobContacts) }
        mustFail("octets aléatoires") { Sharing.openShare(ByteArray(2000).also { SecureRandom().nextBytes(it) }, bob, bobContacts) }
    }
}

