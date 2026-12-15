package com.ciphervault.app.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.fail
import org.junit.Test
import java.security.SecureRandom

class ShamirTest {

    private val rnd = SecureRandom()
    private fun secret32() = ByteArray(32).also { rnd.nextBytes(it) }

    /** Toutes les façons de choisir k éléments parmi la liste. */
    private fun <T> combinations(list: List<T>, k: Int): List<List<T>> {
        if (k == 0) return listOf(emptyList())
        if (list.size < k) return emptyList()
        val withFirst = combinations(list.drop(1), k - 1).map { listOf(list[0]) + it }
        return withFirst + combinations(list.drop(1), k)
    }

    @Test
    fun trois_parts_quelconques_sur_cinq_suffisent() {
        val secret = secret32()
        val shares = Shamir.split(secret, n = 5, k = 3)
        assertEquals(5, shares.size)
        val combos = combinations(shares, 3)
        assertEquals(10, combos.size)
        for (c in combos) assertArrayEquals(secret, Shamir.combine(c))
    }

    @Test
    fun l_ordre_des_parts_n_a_pas_d_importance() {
        val secret = secret32()
        val shares = Shamir.split(secret, n = 5, k = 3)
        assertArrayEquals(secret, Shamir.combine(listOf(shares[4], shares[0], shares[2])))
    }

    @Test
    fun plus_de_parts_que_necessaire_fonctionne_aussi() {
        val secret = secret32()
        val shares = Shamir.split(secret, n = 5, k = 3)
        assertArrayEquals(secret, Shamir.combine(shares))
    }

    @Test
    fun deux_parts_sur_trois_requises_ne_revelent_rien() {
        val secret = secret32()
        val shares = Shamir.split(secret, n = 5, k = 3)
        for (c in combinations(shares, 2)) {
            assertFalse(secret.contentEquals(Shamir.combine(c)))
        }
    }

    @Test
    fun cas_limites_2_sur_2_et_secret_de_16_octets() {
        val secret = ByteArray(16).also { rnd.nextBytes(it) }
        val shares = Shamir.split(secret, n = 2, k = 2)
        assertArrayEquals(secret, Shamir.combine(shares))
    }

    @Test
    fun encodage_texte_aller_retour() {
        val secret = secret32()
        for (s in Shamir.split(secret, n = 5, k = 3)) {
            val texte = s.encode()
            val relu = Share.decode(texte)
            assertEquals(s.x, relu.x)
            assertArrayEquals(s.y, relu.y)
        }
        // tolère majuscules et espaces autour
        val s0 = Shamir.split(secret, 3, 2)[0]
        assertArrayEquals(s0.y, Share.decode("  " + s0.encode().uppercase() + " ").y)
    }

    @Test
    fun une_faute_de_frappe_est_detectee() {
        val texte = Shamir.split(secret32(), 5, 3)[0].encode()
        // 'CV1-' (4) + 2 chiffres hex + '-' = 7 caractères avant le début des données
        val avant = texte[7]
        val apres = if (avant == '0') '1' else '0'
        val faux = texte.substring(0, 7) + apres + texte.substring(8)
        try {
            Share.decode(faux)
            fail("Une part modifiée aurait dû être refusée")
        } catch (e: CryptoException) {
            // attendu
        }
    }

    @Test
    fun parts_dupliquees_ou_trop_peu_refusees() {
        val shares = Shamir.split(secret32(), 5, 3)
        try { Shamir.combine(listOf(shares[0], shares[0], shares[1])); fail("doublon accepté") } catch (e: CryptoException) {}
        try { Shamir.combine(listOf(shares[0])); fail("une seule part acceptée") } catch (e: CryptoException) {}
    }
}

