package com.ciphervault.app.crypto  // <-- adapte si ton package est différent

class CryptoException(message: String) : Exception(message)

// ---------- utilitaires octets ----------
fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "Hex de longueur impaire" }
    return ByteArray(length / 2) { substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

fun xorBytes(a: ByteArray, b: ByteArray): ByteArray {
    require(a.size == b.size) { "Les deux séquences doivent avoir la même longueur" }
    return ByteArray(a.size) { (a[it].toInt() xor b[it].toInt()).toByte() }
}

// ---------- S-box et arithmétique GF(2^8) ----------
object Aes {
    private const val SBOX_HEX =
        "637c777bf26b6fc53001672bfed7ab76" +
        "ca82c97dfa5947f0add4a2af9ca472c0" +
        "b7fd9326363ff7cc34a5e5f171d83115" +
        "04c723c31896059a071280e2eb27b275" +
        "09832c1a1b6e5aa0523bd6b329e32f84" +
        "53d100ed20fcb15b6acbbe394a4c58cf" +
        "d0efaafb434d338545f9027f503c9fa8" +
        "51a3408f929d38f5bcb6da2110fff3d2" +
        "cd0c13ec5f974417c4a77e3d645d1973" +
        "60814fdc222a908846eeb814de5e0bdb" +
        "e0323a0a4906245cc2d3ac629195e479" +
        "e7c8376d8dd54ea96c56f4ea657aae08" +
        "ba78252e1ca6b4c6e8dd741f4bbd8b8a" +
        "703eb5664803f60e613557b986c11d9e" +
        "e1f8981169d98e949b1e87e9ce5528df" +
        "8ca1890dbfe6426841992d0fb054bb16"

    val SBOX: IntArray = IntArray(256) { SBOX_HEX.substring(2 * it, 2 * it + 2).toInt(16) }
    val INV_SBOX: IntArray = IntArray(256).also { inv -> for (i in 0..255) inv[SBOX[i]] = i }

    fun gfMul(a0: Int, b0: Int): Int {
        var a = a0
        var b = b0
        var r = 0
        while (b != 0) {
            if ((b and 1) != 0) r = r xor a
            a = a shl 1
            if ((a and 0x100) != 0) a = a xor 0x11B
            b = b shr 1
        }
        return r
    }

    private fun gfInv(a: Int): Int {
        if (a == 0) return 0
        for (b in 1..255) if (gfMul(a, b) == 1) return b
        throw IllegalStateException("pas d'inverse")
    }

    /** Calcule la S-box mathématiquement : inverse dans GF(2^8) + transformation affine. */
    fun sboxValue(byte: Int): Int {
        val b = gfInv(byte)
        val c = 0x63
        var out = 0
        for (i in 0..7) {
            val bit = ((b shr i) xor (b shr ((i + 4) % 8)) xor (b shr ((i + 5) % 8)) xor
                    (b shr ((i + 6) % 8)) xor (b shr ((i + 7) % 8)) xor (c shr i)) and 1
            out = out or (bit shl i)
        }
        return out
    }

    /** Vérifie que la table SBOX = le calcul mathématique, et que c'est une permutation. */
    fun checkSbox() {
        for (x in 0..255) {
            check(sboxValue(x) == SBOX[x]) { "S-box incorrecte à l'indice $x" }
        }
        check(SBOX.toSet().size == 256) { "La S-box doit être une permutation de 0..255" }
    }

    // Tables de multiplication précalculées (rapide sur téléphone)
    private fun table(m: Int) = IntArray(256) { gfMul(it, m) }
    internal val M2 = table(2)
    internal val M3 = table(3)
    internal val M9 = table(9)
    internal val M11 = table(11)
    internal val M13 = table(13)
    internal val M14 = table(14)
}

// ---------- AES : une clé = expansion faite UNE seule fois ----------
class AesKey(key: ByteArray) {
    val nr: Int
    val roundKeys: Array<ByteArray>

    init {
        require(key.size == 16 || key.size == 24 || key.size == 32) { "La clé doit faire 16, 24 ou 32 octets" }
        val nk = key.size / 4
        nr = nk + 6
        val w = ArrayList<ByteArray>()
        for (i in 0 until nk) w.add(key.copyOfRange(4 * i, 4 * i + 4))
        for (i in nk until 4 * (nr + 1)) {
            var t = w[i - 1]
            if (i % nk == 0) {
                t = xorBytes(subWord(rotWord(t)), rcon(i / nk))
            } else if (nk > 6 && i % nk == 4) {
                t = subWord(t)
            }
            w.add(xorBytes(w[i - nk], t))
        }
        roundKeys = Array(nr + 1) { r ->
            ByteArray(16).also { rk -> for (c in 0..3) w[4 * r + c].copyInto(rk, 4 * c) }
        }
    }

    fun encryptBlock(block: ByteArray, trace: MutableList<String>? = null): ByteArray {
        require(block.size == 16) { "Le bloc doit faire 16 octets" }
        fun log(r: Int, name: String, v: ByteArray) {
            trace?.add("round[%2d].%s %s".format(r, name, v.toHex()))
        }
        log(0, "input", block)
        log(0, "k_sch", roundKeys[0])
        var state = xorBytes(block, roundKeys[0])
        for (rnd in 1 until nr) {
            log(rnd, "start", state)
            state = subBytes(state); log(rnd, "s_box", state)
            state = shiftRows(state); log(rnd, "s_row", state)
            state = mixColumns(state); log(rnd, "m_col", state)
            log(rnd, "k_sch", roundKeys[rnd])
            state = xorBytes(state, roundKeys[rnd])
        }
        log(nr, "start", state)
        state = subBytes(state); log(nr, "s_box", state)
        state = shiftRows(state); log(nr, "s_row", state)
        log(nr, "k_sch", roundKeys[nr])
        state = xorBytes(state, roundKeys[nr])
        log(nr, "output", state)
        return state
    }

    fun decryptBlock(block: ByteArray): ByteArray {
        require(block.size == 16) { "Le bloc à déchiffrer doit faire 16 octets" }
        var state = xorBytes(block, roundKeys[nr])
        for (rnd in nr - 1 downTo 1) {
            state = invShiftRows(state)
            state = invSubBytes(state)
            state = xorBytes(state, roundKeys[rnd])
            state = invMixColumns(state)
        }
        state = invShiftRows(state)
        state = invSubBytes(state)
        return xorBytes(state, roundKeys[0])
    }

    // ----- transformations -----
    private fun u(b: Byte) = b.toInt() and 0xFF

    private fun subBytes(b: ByteArray) = ByteArray(b.size) { Aes.SBOX[u(b[it])].toByte() }
    private fun invSubBytes(b: ByteArray) = ByteArray(b.size) { Aes.INV_SBOX[u(b[it])].toByte() }
    private fun subWord(w: ByteArray) = subBytes(w)
    private fun rotWord(w: ByteArray) = byteArrayOf(w[1], w[2], w[3], w[0])

    private fun rcon(i: Int): ByteArray {
        var x = 1
        repeat(i - 1) { x = Aes.gfMul(x, 2) }
        return byteArrayOf(x.toByte(), 0, 0, 0)
    }

    private fun shiftRows(b: ByteArray): ByteArray {
        val out = ByteArray(16)
        for (r in 0..3) for (c in 0..3) out[r + 4 * c] = b[r + 4 * ((c + r) % 4)]
        return out
    }

    private fun invShiftRows(b: ByteArray): ByteArray {
        val out = ByteArray(16)
        for (r in 0..3) for (c in 0..3) out[r + 4 * c] = b[r + 4 * ((c - r + 4) % 4)]
        return out
    }

    private fun mixColumns(b: ByteArray): ByteArray {
        val out = ByteArray(16)
        for (c in 0..3) {
            val a0 = u(b[4 * c]); val a1 = u(b[4 * c + 1]); val a2 = u(b[4 * c + 2]); val a3 = u(b[4 * c + 3])
            out[4 * c]     = (Aes.M2[a0] xor Aes.M3[a1] xor a2 xor a3).toByte()
            out[4 * c + 1] = (a0 xor Aes.M2[a1] xor Aes.M3[a2] xor a3).toByte()
            out[4 * c + 2] = (a0 xor a1 xor Aes.M2[a2] xor Aes.M3[a3]).toByte()
            out[4 * c + 3] = (Aes.M3[a0] xor a1 xor a2 xor Aes.M2[a3]).toByte()
        }
        return out
    }

    private fun invMixColumns(b: ByteArray): ByteArray {
        val out = ByteArray(16)
        for (c in 0..3) {
            val a0 = u(b[4 * c]); val a1 = u(b[4 * c + 1]); val a2 = u(b[4 * c + 2]); val a3 = u(b[4 * c + 3])
            out[4 * c]     = (Aes.M14[a0] xor Aes.M11[a1] xor Aes.M13[a2] xor Aes.M9[a3]).toByte()
            out[4 * c + 1] = (Aes.M9[a0] xor Aes.M14[a1] xor Aes.M11[a2] xor Aes.M13[a3]).toByte()
            out[4 * c + 2] = (Aes.M13[a0] xor Aes.M9[a1] xor Aes.M14[a2] xor Aes.M11[a3]).toByte()
            out[4 * c + 3] = (Aes.M11[a0] xor Aes.M13[a1] xor Aes.M9[a2] xor Aes.M14[a3]).toByte()
        }
        return out
    }
}

// ---------- CBC + padding PKCS#7 ----------
object Cbc {
    fun pad(data: ByteArray): ByteArray {
        val n = 16 - (data.size % 16)
        return data + ByteArray(n) { n.toByte() }
    }

    fun unpad(data: ByteArray): ByteArray {
        if (data.isEmpty() || data.size % 16 != 0) throw CryptoException("Données chiffrées invalides")
        val n = data[data.size - 1].toInt() and 0xFF
        if (n < 1 || n > 16) throw CryptoException("Padding invalide : mauvaise clé ou données corrompues")
        for (i in data.size - n until data.size) {
            if ((data[i].toInt() and 0xFF) != n) throw CryptoException("Padding invalide : mauvaise clé ou données corrompues")
        }
        return data.copyOfRange(0, data.size - n)
    }

    fun encrypt(data: ByteArray, key: AesKey, iv: ByteArray, trace: MutableList<String>? = null): ByteArray {
        require(iv.size == 16) { "L'IV doit faire 16 octets" }
        val padded = pad(data)
        val out = ByteArray(padded.size)
        var previous = iv
        for (i in padded.indices step 16) {
            val x = xorBytes(padded.copyOfRange(i, i + 16), previous)
            val c = key.encryptBlock(x, if (i == 0) trace else null)
            c.copyInto(out, i)
            previous = c
        }
        return out
    }

    fun decrypt(ct: ByteArray, key: AesKey, iv: ByteArray): ByteArray {
        if (iv.size != 16 || ct.isEmpty() || ct.size % 16 != 0) throw CryptoException("IV ou texte chiffré invalide")
        val out = ByteArray(ct.size)
        var previous = iv
        for (i in ct.indices step 16) {
            val b = ct.copyOfRange(i, i + 16)
            xorBytes(key.decryptBlock(b), previous).copyInto(out, i)
            previous = b
        }
        return unpad(out)
    }
}
