package com.ciphervault.app.crypto

import java.security.MessageDigest
import java.security.SecureRandom

/** Une part du secret. x = numéro de la part (1..255), y = valeurs du polynôme, une par octet du secret. */
class Share(val x: Int, val y: ByteArray) {

    /** Texte à confier à une personne, ex. : CV1-03-9f2a...-b41c (la fin est un contrôle anti-faute de frappe). */
    fun encode(): String = "CV1-%02x-%s-%s".format(x, y.toHex(), checksum(x, y))

    companion object {
        private fun checksum(x: Int, y: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(byteArrayOf(x.toByte()) + y).copyOf(2).toHex()

        fun decode(text: String): Share {
            val error = CryptoException("Part invalide : vérifie qu'elle est recopiée sans faute")
            val parts = text.trim().lowercase().split("-")
            if (parts.size != 4 || parts[0] != "cv1") throw error
            try {
                val x = parts[1].toInt(16)
                val y = parts[2].hexToBytes()
                if (x !in 1..255 || y.isEmpty() || checksum(x, y) != parts[3]) throw error
                return Share(x, y)
            } catch (e: CryptoException) {
                throw e
            } catch (e: Exception) {
                throw error
            }
        }
    }
}

/**
 * Partage de secret de Shamir sur le corps GF(2^8) (le même que dans l'AES).
 * Chaque octet du secret est le terme constant d'un polynôme aléatoire de degré k-1 ;
 * la part numéro x contient la valeur du polynôme en x. Avec k parts on retrouve le secret (interpolation de Lagrange),
 * avec k-1 parts on n'apprend strictement rien.
 */
object Shamir {
    private val rnd = SecureRandom()

    private val INV: IntArray = IntArray(256).also { inv ->
        for (a in 1..255) {
            for (b in 1..255) {
                if (Aes.gfMul(a, b) == 1) { inv[a] = b; break }
            }
        }
    }

    fun split(secret: ByteArray, n: Int, k: Int): List<Share> {
        require(secret.isNotEmpty()) { "Le secret est vide" }
        require(k in 2..n && n <= 255) { "Il faut 2 <= k <= n <= 255" }

        // coeffs[i][0] = octet i du secret ; coeffs[i][1..k-1] = aléatoires
        val coeffs = Array(secret.size) { i ->
            IntArray(k).also { c ->
                c[0] = secret[i].toInt() and 0xFF
                for (j in 1 until k) c[j] = rnd.nextInt(256)
            }
        }
        return (1..n).map { x ->
            val y = ByteArray(secret.size) { i ->
                var acc = 0
                for (j in k - 1 downTo 0) acc = Aes.gfMul(acc, x) xor coeffs[i][j]   // méthode de Horner
                acc.toByte()
            }
            Share(x, y)
        }
    }

    /** Reconstruit le secret à partir d'au moins k parts. Avec trop peu de parts, le résultat est faux (sans erreur). */
    fun combine(shares: List<Share>): ByteArray {
        if (shares.size < 2) throw CryptoException("Il faut au moins 2 parts")
        val xs = shares.map { it.x }
        if (xs.toSet().size != xs.size) throw CryptoException("Deux parts identiques ont été fournies")
        val len = shares[0].y.size
        if (shares.any { it.y.size != len }) throw CryptoException("Les parts ne correspondent pas au même secret")

        return ByteArray(len) { i ->
            var acc = 0
            for (j in shares.indices) {
                var num = 1
                var den = 1
                for (m in shares.indices) {
                    if (m != j) {
                        num = Aes.gfMul(num, xs[m])
                        den = Aes.gfMul(den, xs[j] xor xs[m])
                    }
                }
                val lagrange = Aes.gfMul(num, INV[den])
                acc = acc xor Aes.gfMul(shares[j].y[i].toInt() and 0xFF, lagrange)
            }
            acc.toByte()
        }
    }
}

