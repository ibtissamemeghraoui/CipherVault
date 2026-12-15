package com.ciphervault.app.crypto

import java.security.SecureRandom

/** Paquet chiffré. Tout ce qui est ici peut être stocké / transmis (aucune clé en clair). */
data class HybridPacket(
    val seq: Int,
    val size: Int,              // taille de clé en octets : 16, 24 ou 32
    val rsaKeys: ByteArray,     // clé AES + clé CMAC, chiffrées par RSA-OAEP
    val iv: ByteArray,
    val ct: ByteArray,
    val tag: ByteArray,
)

/** Compteur de messages. La taille du message n est SIZES[n % 3] : 128 -> 192 -> 256 -> 128... */
class Rotator(private var counter: Int = 0) {
    fun next(): Int = counter++
    fun current(): Int = counter
}

object Hybrid {
    val SIZES = intArrayOf(16, 24, 32)
    private val rnd = SecureRandom()

    fun expectedSize(seq: Int): Int = SIZES[seq % SIZES.size]

    /** En-tête = numéro de message (4 octets) + taille de clé (1 octet). Authentifié par CMAC. */
    fun header(seq: Int, size: Int): ByteArray =
        byteArrayOf((seq ushr 24).toByte(), (seq ushr 16).toByte(), (seq ushr 8).toByte(), seq.toByte(), size.toByte())

    private fun random(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }

    fun encrypt(message: ByteArray, pub: RsaKey, seq: Int): HybridPacket {
        val size = expectedSize(seq)
        val aesBytes = random(size)
        val cmacBytes = random(size)
        val iv = random(16)
        val hdr = header(seq, size)
        val ct = Cbc.encrypt(message, AesKey(aesBytes), iv)
        val tag = Cmac.compute(hdr + iv + ct, AesKey(cmacBytes))      // en-tête + IV + chiffré
        val rsaKeys = Rsa.oaepEncrypt(aesBytes + cmacBytes, pub)
        return HybridPacket(seq, size, rsaKeys, iv, ct, tag)
    }

    /** seqMin : plus petit numéro accepté (anti-rejeu). */
    fun decrypt(p: HybridPacket, priv: RsaKey, seqMin: Int = 0): ByteArray {
        val keys = Rsa.oaepDecrypt(p.rsaKeys, priv)
        if (keys.size != 32 && keys.size != 48 && keys.size != 64) throw CryptoException("Clés récupérées invalides")
        val size = keys.size / 2
        val aesKey = AesKey(keys.copyOfRange(0, size))
        val cmacKey = AesKey(keys.copyOfRange(size, keys.size))

        // 1) intégrité + authenticité AVANT tout déchiffrement
        val tag = Cmac.compute(header(p.seq, p.size) + p.iv + p.ct, cmacKey)
        if (!Cmac.verify(tag, p.tag)) throw CryptoException("AES-CMAC invalide : données modifiées (rien n'est déchiffré)")
        // 2) la rotation doit être respectée
        if (p.size != size || size != expectedSize(p.seq)) throw CryptoException("Taille de clé incohérente avec la rotation 128/192/256")
        // 3) anti-rejeu
        if (p.seq < seqMin) throw CryptoException("Numéro de message trop ancien (rejeu ?)")
        return Cbc.decrypt(p.ct, aesKey, p.iv)
    }
}
