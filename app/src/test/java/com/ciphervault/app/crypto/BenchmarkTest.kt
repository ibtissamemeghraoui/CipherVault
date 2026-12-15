package com.ciphervault.app.crypto


import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAPrivateCrtKeySpec
import java.security.spec.RSAPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * Benchmark : cryptographie maison de CipherVault contre l'implémentation de Java (javax.crypto).
 * Lancer : clic droit sur ce fichier > Run 'BenchmarkTest', puis lire le tableau dans la fenêtre Run.
 * Les temps sont ceux de ton PC (JVM). Sur un téléphone, ils seront plus élevés.
 * Ce test n'a aucune assertion : il mesure, il ne vérifie rien (la justesse est vérifiée par les autres tests).
 */
class BenchmarkTest {

    private val rnd = SecureRandom()
    private fun random(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }

    /** Temps moyen en millisecondes. Une exécution d'échauffement est faite avant la mesure. */
    private fun bench(runs: Int, warmup: Boolean = true, block: () -> Unit): Double {
        if (warmup) block()
        val t0 = System.nanoTime()
        repeat(runs) { block() }
        return (System.nanoTime() - t0) / 1e6 / runs
    }

    private val rows = ArrayList<String>()

    private fun row(label: String, ours: Double, java: Double) {
        val ratio = ours / java
        rows.add("| %-34s | %10.2f ms | %10.2f ms | x%8.1f |".format(label, ours, java, ratio))
    }

    @Test
    fun benchmark() {
        // ---------------- AES-CBC sur 1 Mo
        val data = random(1_000_000)
        val iv = random(16)
        for (size in intArrayOf(16, 32)) {
            val key = random(size)
            val ours = bench(runs = 3) { Cbc.encrypt(data, AesKey(key), iv) }
            val java = bench(runs = 20) {
                Cipher.getInstance("AES/CBC/PKCS5Padding").apply {
                    init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
                }.doFinal(data)
            }
            row("AES-${size * 8}-CBC chiffrement 1 Mo", ours, java)
        }

        // ---------------- AES-CMAC sur 1 Mo (Java n'a pas de CMAC standard : on compare avec HMAC-SHA256)
        val cmacKey = random(16)
        val ourCmac = bench(runs = 3) { Cmac.compute(data, AesKey(cmacKey)) }
        val javaHmac = bench(runs = 20) {
            javax.crypto.Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(cmacKey, "HmacSHA256")) }.doFinal(data)
        }
        row("AES-CMAC 1 Mo (Java : HMAC-SHA256)", ourCmac, javaHmac)

        // ---------------- RSA-2048 : génération de clés
        val ourKeygen = bench(runs = 3, warmup = false) { Rsa.generateKeys(2048) }
        val javaKeygen = bench(runs = 3, warmup = false) {
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        }
        row("RSA-2048 génération de clés", ourKeygen, javaKeygen)

        // ---------------- RSA-2048 : OAEP et PSS avec la même paire de clés des deux côtés
        val key = Rsa.generateKeys(2048)
        val kf = KeyFactory.getInstance("RSA")
        val javaPub = kf.generatePublic(RSAPublicKeySpec(key.n, key.e))
        val p = key.p!!
        val q = key.q!!
        val d = key.d!!
        val javaPriv = kf.generatePrivate(
            RSAPrivateCrtKeySpec(
                key.n, key.e, d, p, q,
                d.mod(p.subtract(BigInteger.ONE)), d.mod(q.subtract(BigInteger.ONE)), q.modInverse(p),
            )
        )

        val oaepSpec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
        val msg = random(48)
        val pub = key.publicOnly()

        val ourEnc = bench(runs = 30) { Rsa.oaepEncrypt(msg, pub) }
        val javaEnc = bench(runs = 200) {
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").apply {
                init(Cipher.ENCRYPT_MODE, javaPub, oaepSpec)
            }.doFinal(msg)
        }
        row("RSA-OAEP chiffrement (clé publique)", ourEnc, javaEnc)

        val ct = Rsa.oaepEncrypt(msg, pub)
        val ourDec = bench(runs = 10) { Rsa.oaepDecrypt(ct, key) }
        val javaDec = bench(runs = 50) {
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").apply {
                init(Cipher.DECRYPT_MODE, javaPriv, oaepSpec)
            }.doFinal(ct)
        }
        row("RSA-OAEP déchiffrement (clé privée)", ourDec, javaDec)

        val pssSpec = PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)
        val ourSign = bench(runs = 10) { RsaPss.sign(msg, key) }
        val javaSign = bench(runs = 50) {
            Signature.getInstance("RSASSA-PSS").apply {
                setParameter(pssSpec); initSign(javaPriv); update(msg)
            }.sign()
        }
        row("RSA-PSS signature", ourSign, javaSign)

        val sig = RsaPss.sign(msg, key)
        val ourVerify = bench(runs = 30) { RsaPss.verify(msg, sig, pub) }
        val javaVerify = bench(runs = 200) {
            Signature.getInstance("RSASSA-PSS").apply {
                setParameter(pssSpec); initVerify(javaPub); update(msg)
            }.verify(sig)
        }
        row("RSA-PSS vérification", ourVerify, javaVerify)

        // ---------------- Résultat (à copier dans le README)
        println()
        println("| Opération                          | CipherVault   | Java          | Écart     |")
        println("|------------------------------------|---------------|---------------|-----------|")
        rows.forEach { println(it) }
        println()
    }
}