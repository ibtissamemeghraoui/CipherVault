package com.ciphervault.app.crypto

import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/** Clé RSA. Publique = (n, e). Privée = (n, d) + p, q pour accélérer avec le CRT. */
class RsaKey(
    val n: BigInteger,
    val e: BigInteger,
    val d: BigInteger? = null,
    val p: BigInteger? = null,
    val q: BigInteger? = null,
) {
    val k: Int = (n.bitLength() + 7) / 8          // taille de n en octets
    fun publicOnly() = RsaKey(n, e)
}

object Rsa {
    private val rnd = SecureRandom()
    private val TWO: BigInteger = BigInteger.valueOf(2)   // BigInteger.TWO n'existe que depuis Android 13 (API 33)
    const val H_LEN = 32                           // SHA-256

    private val SMALL_PRIMES: List<Int> =
        (2 until 1000).filter { x -> (2..Math.sqrt(x.toDouble()).toInt()).none { x % it == 0 } }

    // ---------- nombres premiers ----------
    fun millerRabin(n: BigInteger, rounds: Int = 40): Boolean {
        if (n < TWO) return false
        for (sp in SMALL_PRIMES) {
            val b = BigInteger.valueOf(sp.toLong())
            if (n == b) return true
            if (n.mod(b).signum() == 0) return false
        }
        val nMinus1 = n.subtract(BigInteger.ONE)
        var d = nMinus1
        var s = 0
        while (!d.testBit(0)) { d = d.shiftRight(1); s++ }
        repeat(rounds) {
            var a: BigInteger
            do { a = BigInteger(n.bitLength(), rnd) } while (a < TWO || a > n.subtract(TWO))
            var x = a.modPow(d, n)
            if (x == BigInteger.ONE || x == nMinus1) return@repeat
            var composite = true
            for (i in 0 until s - 1) {
                x = x.modPow(TWO, n)
                if (x == nMinus1) { composite = false; break }
            }
            if (composite) return false
        }
        return true
    }

    fun generatePrime(bits: Int): BigInteger {
        while (true) {
            // 2 bits de poids fort à 1 (pour que p*q ait exactement 2*bits bits) et impair
            val p = BigInteger(bits, rnd).setBit(bits - 1).setBit(bits - 2).setBit(0)
            if (millerRabin(p)) return p
        }
    }

    fun generateKeys(bits: Int = 2048, e: BigInteger = BigInteger.valueOf(65537)): RsaKey {
        require(bits >= 2048 && bits % 2 == 0) { "Taille RSA : paire et >= 2048 bits" }
        val minGap = BigInteger.ONE.shiftLeft(bits / 2 - 100)
        while (true) {
            val p = generatePrime(bits / 2)
            val q = generatePrime(bits / 2)
            if (p == q || p.subtract(q).abs() < minGap) continue
            val p1 = p.subtract(BigInteger.ONE)
            val q1 = q.subtract(BigInteger.ONE)
            val lam = p1.multiply(q1).divide(p1.gcd(q1))       // ppcm(p-1, q-1)
            if (e.gcd(lam) != BigInteger.ONE) continue
            val n = p.multiply(q)
            if (n.bitLength() != bits) continue
            return RsaKey(n, e, e.modInverse(lam), p, q)
        }
    }

    // ---------- opérations brutes ----------
    private fun rsaPrivate(c: BigInteger, key: RsaKey): BigInteger {
        val p = key.p!!; val q = key.q!!; val d = key.d!!
        val dp = d.mod(p.subtract(BigInteger.ONE))
        val dq = d.mod(q.subtract(BigInteger.ONE))
        val qinv = q.modInverse(p)
        val m1 = c.mod(p).modPow(dp, p)
        val m2 = c.mod(q).modPow(dq, q)
        val h = qinv.multiply(m1.subtract(m2)).mod(p)
        return m2.add(h.multiply(q))
    }

    /** Entier -> exactement `len` octets (big-endian). */
    private fun i2osp(x: BigInteger, len: Int): ByteArray {
        var b = x.toByteArray()
        if (b.size > 1 && b[0].toInt() == 0) b = b.copyOfRange(1, b.size)
        if (b.size > len) throw CryptoException("Entier trop grand")
        val out = ByteArray(len)
        b.copyInto(out, len - b.size)
        return out
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    // ---------- OAEP avec SHA-256 (RFC 8017, section 7.1) ----------
    private fun mgf1(seed: ByteArray, length: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for (c in 0 until (length + H_LEN - 1) / H_LEN) {
            out.write(sha256(seed + byteArrayOf((c ushr 24).toByte(), (c ushr 16).toByte(), (c ushr 8).toByte(), c.toByte())))
        }
        return out.toByteArray().copyOf(length)
    }

    fun oaepEncrypt(message: ByteArray, pub: RsaKey, label: ByteArray = ByteArray(0)): ByteArray {
        val k = pub.k
        val max = k - 2 * H_LEN - 2
        if (message.size > max) throw CryptoException("Message trop long pour RSA-OAEP : max $max octets")
        val lHash = sha256(label)
        val db = lHash + ByteArray(k - message.size - 2 * H_LEN - 2) + byteArrayOf(1) + message
        val seed = ByteArray(H_LEN).also { rnd.nextBytes(it) }
        val maskedDb = xorBytes(db, mgf1(seed, k - H_LEN - 1))
        val maskedSeed = xorBytes(seed, mgf1(maskedDb, H_LEN))
        val em = byteArrayOf(0) + maskedSeed + maskedDb
        val c = BigInteger(1, em).modPow(pub.e, pub.n)
        return i2osp(c, k)
    }

    fun oaepDecrypt(cipher: ByteArray, priv: RsaKey, label: ByteArray = ByteArray(0)): ByteArray {
        val k = priv.k
        val error = CryptoException("Déchiffrement RSA-OAEP impossible (mauvaise clé ou données modifiées)")
        if (cipher.size != k || k < 2 * H_LEN + 2) throw error
        val c = BigInteger(1, cipher)
        if (c >= priv.n) throw error
        val em = i2osp(rsaPrivate(c, priv), k)
        val y = em[0].toInt()
        val maskedSeed = em.copyOfRange(1, 1 + H_LEN)
        val maskedDb = em.copyOfRange(1 + H_LEN, em.size)
        val seed = xorBytes(maskedSeed, mgf1(maskedDb, H_LEN))
        val db = xorBytes(maskedDb, mgf1(seed, k - H_LEN - 1))
        val lHash = db.copyOfRange(0, H_LEN)
        val rest = db.copyOfRange(H_LEN, db.size)
        var i = 0
        while (i < rest.size && rest[i].toInt() == 0) i++
        val ok = y == 0 && MessageDigest.isEqual(lHash, sha256(label)) && i < rest.size && rest[i].toInt() == 1
        if (!ok) throw error
        return rest.copyOfRange(i + 1, rest.size)
    }
}
