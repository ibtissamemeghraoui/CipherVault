package com.ciphervault.app.crypto

import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Signature RSA-PSS (RFC 8017, section 8.1) avec SHA-256, MGF1-SHA256 et sel de 32 octets.
 * - sign : avec la clé PRIVÉE de l'expéditeur
 * - verify : avec la clé PUBLIQUE de l'expéditeur
 * Prouve que le message vient bien du propriétaire de la clé et n'a pas été modifié.
 */
object RsaPss {
    private val rnd = SecureRandom()
    private const val H_LEN = 32
    private const val S_LEN = 32

    fun sign(message: ByteArray, priv: RsaKey): ByteArray {
        if (priv.d == null || priv.p == null || priv.q == null) throw CryptoException("Clé privée absente")
        val emBits = priv.n.bitLength() - 1
        val em = encode(message, emBits)
        val s = privateOp(BigInteger(1, em), priv)
        return i2osp(s, priv.k)
    }

    fun verify(message: ByteArray, signature: ByteArray, pub: RsaKey): Boolean {
        if (signature.size != pub.k) return false
        val s = BigInteger(1, signature)
        if (s >= pub.n) return false
        val m = s.modPow(pub.e, pub.n)
        val emBits = pub.n.bitLength() - 1
        val emLen = (emBits + 7) / 8
        val em = try { i2osp(m, emLen) } catch (e: CryptoException) { return false }
        return decodeAndVerify(message, em, emBits)
    }

    // ----- EMSA-PSS-ENCODE -----
    private fun encode(message: ByteArray, emBits: Int): ByteArray {
        val emLen = (emBits + 7) / 8
        if (emLen < H_LEN + S_LEN + 2) throw CryptoException("Clé RSA trop petite pour PSS")
        val mHash = sha256(message)
        val salt = ByteArray(S_LEN).also { rnd.nextBytes(it) }
        val h = sha256(ByteArray(8) + mHash + salt)
        val db = ByteArray(emLen - S_LEN - H_LEN - 2) + byteArrayOf(1) + salt
        val masked = xorBytes(db, mgf1(h, emLen - H_LEN - 1))
        masked[0] = (masked[0].toInt() and (0xFF shr (8 * emLen - emBits))).toByte()
        return masked + h + byteArrayOf(0xBC.toByte())
    }

    // ----- EMSA-PSS-VERIFY -----
    private fun decodeAndVerify(message: ByteArray, em: ByteArray, emBits: Int): Boolean {
        val emLen = (emBits + 7) / 8
        if (em.size != emLen || emLen < H_LEN + S_LEN + 2) return false
        if (em[emLen - 1] != 0xBC.toByte()) return false

        val masked = em.copyOfRange(0, emLen - H_LEN - 1)
        val h = em.copyOfRange(emLen - H_LEN - 1, emLen - 1)
        val unusedBits = 8 * emLen - emBits
        if (unusedBits > 0 && (((masked[0].toInt() and 0xFF) shr (8 - unusedBits)) != 0)) return false

        val db = xorBytes(masked, mgf1(h, emLen - H_LEN - 1))
        db[0] = (db[0].toInt() and (0xFF shr unusedBits)).toByte()
        val zeros = emLen - H_LEN - S_LEN - 2
        for (i in 0 until zeros) if (db[i].toInt() != 0) return false
        if (db[zeros].toInt() != 1) return false

        val salt = db.copyOfRange(db.size - S_LEN, db.size)
        val expected = sha256(ByteArray(8) + sha256(message) + salt)
        return MessageDigest.isEqual(expected, h)
    }

    // ----- outils -----
    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun mgf1(seed: ByteArray, length: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for (c in 0 until (length + H_LEN - 1) / H_LEN) {
            out.write(sha256(seed + byteArrayOf((c ushr 24).toByte(), (c ushr 16).toByte(), (c ushr 8).toByte(), c.toByte())))
        }
        return out.toByteArray().copyOf(length)
    }

    /** Opération privée RSA avec le théorème des restes chinois. */
    private fun privateOp(c: BigInteger, key: RsaKey): BigInteger {
        val p = key.p!!
        val q = key.q!!
        val d = key.d!!
        val dp = d.mod(p.subtract(BigInteger.ONE))
        val dq = d.mod(q.subtract(BigInteger.ONE))
        val qinv = q.modInverse(p)
        val m1 = c.mod(p).modPow(dp, p)
        val m2 = c.mod(q).modPow(dq, q)
        val h = qinv.multiply(m1.subtract(m2)).mod(p)
        return m2.add(h.multiply(q))
    }

    private fun i2osp(x: BigInteger, len: Int): ByteArray {
        var b = x.toByteArray()
        if (b.size > 1 && b[0].toInt() == 0) b = b.copyOfRange(1, b.size)
        if (b.size > len) throw CryptoException("Entier trop grand")
        val out = ByteArray(len)
        b.copyInto(out, len - b.size)
        return out
    }
}

