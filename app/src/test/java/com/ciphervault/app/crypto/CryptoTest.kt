package com.ciphervault.app.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAPrivateKeySpec
import java.security.spec.RSAPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * Tests de la cryptographie « maison » de CipherVault, comparée aux implémentations de référence de Java
 * et aux vecteurs de test officiels (RFC 4493 pour AES-CMAC).
 * Lancer : clic droit sur ce fichier > Run 'CryptoTest' (tests unitaires locaux, sans émulateur).
 */
class CryptoTest {

    private val rnd = SecureRandom()
    private fun random(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }

    private fun mustFail(what: String, block: () -> Unit) {
        try {
            block()
        } catch (e: CryptoException) {
            return
        }
        fail("$what aurait dû être refusé")
    }

    // ------------------------------------------------------------------ AES / CBC

    @Test
    fun sboxIsValid() {
        Aes.checkSbox()
    }

    @Test
    fun aesMatchesJavax() {
        for (size in intArrayOf(16, 24, 32)) {
            repeat(50) {
                val key = random(size)
                val block = random(16)
                val reference = Cipher.getInstance("AES/ECB/NoPadding").apply {
                    init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
                }.doFinal(block)
                val mine = AesKey(key)
                assertArrayEquals("AES-${size * 8} chiffrement", reference, mine.encryptBlock(block))
                assertArrayEquals("AES-${size * 8} déchiffrement", block, mine.decryptBlock(reference))
            }
        }
    }

    @Test
    fun cbcMatchesJavax() {
        for (size in intArrayOf(16, 24, 32)) {
            for (len in intArrayOf(0, 1, 15, 16, 17, 31, 32, 100)) {
                val key = random(size)
                val iv = random(16)
                val data = random(len)
                val reference = Cipher.getInstance("AES/CBC/PKCS5Padding").apply {
                    init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
                }.doFinal(data)
                val ct = Cbc.encrypt(data, AesKey(key), iv)
                assertArrayEquals("CBC AES-${size * 8} longueur $len", reference, ct)
                assertArrayEquals("CBC déchiffrement longueur $len", data, Cbc.decrypt(ct, AesKey(key), iv))
            }
        }
    }

    // ------------------------------------------------------------------ AES-CMAC (RFC 4493)

    @Test
    fun cmacRfc4493() {
        val key = AesKey("2b7e151628aed2a6abf7158809cf4f3c".hexToBytes())
        val full = ("6bc1bee22e409f96e93d7e117393172a" + "ae2d8a571e03ac9c9eb76fac45af8e51" +
                "30c81c46a35ce411e5fbc1191a0a52ef" + "f69f2445df4f9b17ad2b417be66c3710").hexToBytes()
        assertEquals("CMAC message vide", "bb1d6929e95937287fa37d129b756746", Cmac.compute(ByteArray(0), key).toHex())
        assertEquals("CMAC 16 octets", "070a16b46b4d4144f79bdd9dd04a287c", Cmac.compute(full.copyOf(16), key).toHex())
        assertEquals("CMAC 40 octets", "dfa66747de9ae63030ca32611497c827", Cmac.compute(full.copyOf(40), key).toHex())
        assertEquals("CMAC 64 octets", "51f0bebf7e3b9d92fc49741779363cfe", Cmac.compute(full, key).toHex())
    }

    // ------------------------------------------------------------------ RSA : compatibilité avec Java

    private val keyA: RsaKey by lazy { Rsa.generateKeys(2048) }
    private val keyB: RsaKey by lazy { Rsa.generateKeys(2048) }

    private fun javaPublic(k: RsaKey) = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(k.n, k.e))
    private fun javaPrivate(k: RsaKey) = KeyFactory.getInstance("RSA").generatePrivate(RSAPrivateKeySpec(k.n, k.d))

    private val oaepSpec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
    private val pssSpec = PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)

    @Test
    fun rsaKeyIsConsistent() {
        assertEquals("taille de n", 2048, keyA.n.bitLength())
        assertEquals("n = p * q", keyA.n, keyA.p!!.multiply(keyA.q!!))
        val m = BigInteger(1000, rnd)
        assertEquals("déchiffrement brut", m, m.modPow(keyA.e, keyA.n).modPow(keyA.d!!, keyA.n))
    }

    @Test
    fun oaepInteropWithJavax() {
        val msg = random(48)
        // chiffré par toi, déchiffré par Java
        val ct = Rsa.oaepEncrypt(msg, keyA.publicOnly())
        val javaDec = Cipher.getInstance("RSA/ECB/OAEPPadding").apply { init(Cipher.DECRYPT_MODE, javaPrivate(keyA), oaepSpec) }
        assertArrayEquals("OAEP toi -> Java", msg, javaDec.doFinal(ct))
        // chiffré par Java, déchiffré par toi
        val javaEnc = Cipher.getInstance("RSA/ECB/OAEPPadding").apply { init(Cipher.ENCRYPT_MODE, javaPublic(keyA), oaepSpec) }
        assertArrayEquals("OAEP Java -> toi", msg, Rsa.oaepDecrypt(javaEnc.doFinal(msg), keyA))
        // une modification est refusée
        val bad = ct.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
        mustFail("OAEP modifié") { Rsa.oaepDecrypt(bad, keyA) }
    }

    @Test
    fun pssInteropWithJavax() {
        val msg = random(1000)
        // signé par toi, vérifié par Java
        val sig = RsaPss.sign(msg, keyA)
        val javaVerify = Signature.getInstance("RSASSA-PSS").apply {
            setParameter(pssSpec); initVerify(javaPublic(keyA)); update(msg)
        }
        assertTrue("PSS toi -> Java", javaVerify.verify(sig))
        // signé par Java, vérifié par toi
        val javaSig = Signature.getInstance("RSASSA-PSS").apply {
            setParameter(pssSpec); initSign(javaPrivate(keyA)); update(msg)
        }.sign()
        assertTrue("PSS Java -> toi", RsaPss.verify(msg, javaSig, keyA.publicOnly()))
        // un bit modifié est refusé
        val badMsg = msg.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFalse("PSS message modifié", RsaPss.verify(badMsg, sig, keyA.publicOnly()))
        val badSig = sig.copyOf().also { it[5] = (it[5].toInt() xor 1).toByte() }
        assertFalse("PSS signature modifiée", RsaPss.verify(msg, badSig, keyA.publicOnly()))
        assertFalse("PSS mauvaise clé", RsaPss.verify(msg, sig, keyB.publicOnly()))
    }

    // ------------------------------------------------------------------ chiffrement hybride

    @Test
    fun hybridRoundTripAndTamper() {
        for (seq in 0..5) {
            for (len in intArrayOf(0, 1, 1000)) {
                val msg = random(len)
                val p = Hybrid.encrypt(msg, keyA.publicOnly(), seq)
                assertEquals("taille de clé pour seq $seq", Hybrid.expectedSize(seq), p.size)
                assertArrayEquals("aller-retour seq $seq longueur $len", msg, Hybrid.decrypt(p, keyA))
            }
        }
        val msg = random(200)
        val p = Hybrid.encrypt(msg, keyA.publicOnly(), 1)
        mustFail("texte chiffré modifié") { Hybrid.decrypt(p.copy(ct = p.ct.copyOf().also { it[3] = (it[3].toInt() xor 1).toByte() }), keyA) }
        mustFail("IV modifié") { Hybrid.decrypt(p.copy(iv = p.iv.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }), keyA) }
        mustFail("tag modifié") { Hybrid.decrypt(p.copy(tag = p.tag.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }), keyA) }
        mustFail("numéro de message modifié") { Hybrid.decrypt(p.copy(seq = 2), keyA) }
        mustFail("mauvaise clé privée") { Hybrid.decrypt(p, keyB) }
    }

    @Test
    fun rotationKeepsData() {
        val msg = random(500)
        val p = Hybrid.encrypt(msg, keyA.publicOnly(), 7)
        val rewrapped = Rotation.rewrap(p, keyA, keyB.publicOnly())
        assertArrayEquals("après rotation, lisible avec la nouvelle clé", msg, Hybrid.decrypt(rewrapped, keyB))
        mustFail("ancienne clé après rotation") { Hybrid.decrypt(rewrapped, keyA) }
    }

    // ------------------------------------------------------------------ partage signé

    @Test
    fun sharingRoundTripAndTamper() {
        val data = random(3000)
        var seq = 0
        val share = Sharing.createShare(keyA, "Alice", keyB.publicOnly(), "doc.pdf", data) { seq++ }
        val lookup: (String) -> RsaKey? = { fp -> if (fp == Fingerprint.of(keyA)) keyA.publicOnly() else null }

        val content = Sharing.openShare(share, keyB, lookup)
        assertEquals("nom du fichier", "doc.pdf", content.fileName)
        assertArrayEquals("contenu", data, content.data)
        assertEquals("empreinte expéditeur", Fingerprint.of(keyA), content.senderFingerprint)

        for (pos in intArrayOf(10, share.size / 3, share.size / 2, share.size - 200)) {
            val bad = share.copyOf().also { it[pos] = (it[pos].toInt() xor 1).toByte() }
            mustFail("partage modifié à l'octet $pos") { Sharing.openShare(bad, keyB, lookup) }
        }
        mustFail("expéditeur inconnu") { Sharing.openShare(share, keyB) { null } }
        mustFail("mauvais destinataire") { Sharing.openShare(share, keyA, lookup) }
    }

    @Test
    fun identityRoundTrip() {
        val (name, key) = Sharing.decodeIdentity(Sharing.encodeIdentity("Alice", keyA.publicOnly()))
        assertEquals("nom", "Alice", name)
        assertEquals("n", keyA.n, key.n)
        assertEquals("e", keyA.e, key.e)
        mustFail("identité tronquée") { Sharing.decodeIdentity(Sharing.encodeIdentity("Alice", keyA.publicOnly()).copyOf(20)) }
    }

    // ------------------------------------------------------------------ Shamir et journal

    @Test
    fun shamirThreshold() {
        val secret = random(32)
        val shares = Shamir.split(secret, 5, 3)
        assertArrayEquals("3 parts (1,2,3)", secret, Shamir.combine(listOf(shares[0], shares[1], shares[2])))
        assertArrayEquals("3 parts (2,4,5)", secret, Shamir.combine(listOf(shares[1], shares[3], shares[4])))
        assertArrayEquals("5 parts", secret, Shamir.combine(shares))
        assertFalse("2 parts ne suffisent pas", secret.contentEquals(Shamir.combine(listOf(shares[0], shares[1]))))
        val decoded = Share.decode(shares[2].encode())
        assertEquals("encodage x", shares[2].x, decoded.x)
        assertArrayEquals("encodage y", shares[2].y, decoded.y)
        mustFail("part avec faute de frappe") { Share.decode(shares[2].encode().replace('a', 'b').replace('0', '1')) }
    }

    @Test
    fun auditChainDetectsTamper() {
        val key = AesKey(random(16))
        val records = ArrayList<AuditRecord>()
        for (i in 0 until 6) records.add(AuditChain.next(key, records, 1000L + i, "événement $i"))
        assertTrue("chaîne intacte", AuditChain.verify(key, records).ok)

        val changed = records.toMutableList()
        changed[3] = AuditRecord(changed[3].index, changed[3].time, "événement modifié", changed[3].tag)
        val verdict = AuditChain.verify(key, changed)
        assertFalse("ligne modifiée détectée", verdict.ok)
        assertEquals("première ligne incohérente", 3L, verdict.brokenAt)

        val removed = records.toMutableList().also { it.removeAt(2) }
        assertFalse("ligne supprimée détectée", AuditChain.verify(key, removed).ok)
        assertFalse("mauvaise clé d'audit", AuditChain.verify(AesKey(random(16)), records).ok)
    }
}
