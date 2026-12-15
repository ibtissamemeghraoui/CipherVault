package com.ciphervault.app.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditChainTest {

    private val key = AesKey(ByteArray(16) { (it * 7 + 1).toByte() })
    private val otherKey = AesKey(ByteArray(16) { (it * 5 + 3).toByte() })

    private fun build(n: Int): List<AuditRecord> {
        val list = ArrayList<AuditRecord>()
        for (i in 0 until n) {
            list.add(AuditChain.next(key, list, 1_700_000_000_000L + i * 1000L, "Événement $i"))
        }
        return list
    }

    @Test
    fun chaine_vide_et_chaine_valide() {
        assertTrue(AuditChain.verify(key, emptyList()).ok)
        val r = AuditChain.verify(key, build(10))
        assertTrue(r.ok)
        assertEquals(10, r.checked)
    }

    @Test
    fun modification_de_l_evenement_detectee() {
        val l = build(6).toMutableList()
        val r3 = l[3]
        l[3] = AuditRecord(r3.index, r3.time, "Export effacé", r3.tag)
        val r = AuditChain.verify(key, l)
        assertFalse(r.ok)
        assertEquals(3L, r.brokenAt)
    }

    @Test
    fun modification_de_la_date_detectee() {
        val l = build(6).toMutableList()
        val r2 = l[2]
        l[2] = AuditRecord(r2.index, r2.time + 1, r2.event, r2.tag)
        assertEquals(2L, AuditChain.verify(key, l).brokenAt)
    }

    @Test
    fun suppression_d_une_ligne_au_milieu_detectee() {
        val l = build(6).toMutableList()
        l.removeAt(2)
        val r = AuditChain.verify(key, l)
        assertFalse(r.ok)
        assertEquals(2L, r.brokenAt)
    }

    @Test
    fun reordonnancement_detecte() {
        val l = build(6).toMutableList()
        val tmp = l[1]
        l[1] = l[2]
        l[2] = tmp
        val r = AuditChain.verify(key, l)
        assertFalse(r.ok)
        assertEquals(1L, r.brokenAt)
    }

    @Test
    fun ligne_inseree_avec_faux_tag_detectee() {
        val l = build(4).toMutableList()
        l.add(AuditRecord(4L, 1_700_000_009_000L, "Accès autorisé", ByteArray(16) { 9 }))
        assertEquals(4L, AuditChain.verify(key, l).brokenAt)
    }

    @Test
    fun mauvaise_cle_detectee_des_la_premiere_ligne() {
        val r = AuditChain.verify(otherKey, build(5))
        assertFalse(r.ok)
        assertEquals(0L, r.brokenAt)
    }

    @Test
    fun limite_connue_couper_la_fin_du_journal_ne_se_voit_pas() {
        // Documenté dans le rapport : sans ancrage du dernier tag, la troncature de fin est indétectable.
        assertTrue(AuditChain.verify(key, build(10).take(6)).ok)
    }
}

