package com.ciphervault.app.crypto

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/** Une ligne du journal. `tag` = AES-CMAC qui lie cette ligne à toutes les précédentes. */
class AuditRecord(val index: Long, val time: Long, val event: String, val tag: ByteArray)

/** ok = chaîne intègre. Sinon brokenAt = numéro de la première ligne incohérente. */
class AuditResult(val ok: Boolean, val checked: Int, val brokenAt: Long?)

/**
 * Journal chaîné : tag(i) = AES-CMAC( numéro || date || événement || tag(i-1) ).
 * Modifier, supprimer, insérer ou réordonner une ligne change son tag ET celui de toutes les suivantes :
 * sans la clé, impossible de refaire la chaîne.
 * Limite connue : couper uniquement la FIN du journal ne se voit pas (il faudrait ancrer le dernier tag ailleurs).
 */
object AuditChain {
    val GENESIS = ByteArray(16)       // « tag » précédent de la toute première ligne

    private fun message(index: Long, time: Long, event: String, prev: ByteArray): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { out ->
            val e = event.toByteArray(Charsets.UTF_8)
            out.writeLong(index)
            out.writeLong(time)
            out.writeInt(e.size)
            out.write(e)
            out.write(prev)
        }
        return bos.toByteArray()
    }

    fun computeTag(key: AesKey, index: Long, time: Long, event: String, prev: ByteArray): ByteArray =
        Cmac.compute(message(index, time, event, prev), key)

    /** Crée la ligne suivante, à ajouter à la fin de `previous`. */
    fun next(key: AesKey, previous: List<AuditRecord>, time: Long, event: String): AuditRecord {
        val index = if (previous.isEmpty()) 0L else previous.last().index + 1
        val prev = if (previous.isEmpty()) GENESIS else previous.last().tag
        return AuditRecord(index, time, event, computeTag(key, index, time, event, prev))
    }

    fun verify(key: AesKey, records: List<AuditRecord>): AuditResult {
        var prev = GENESIS
        for ((position, r) in records.withIndex()) {
            val expected = computeTag(key, position.toLong(), r.time, r.event, prev)
            if (r.index != position.toLong() || !Cmac.verify(expected, r.tag)) {
                return AuditResult(false, position, position.toLong())
            }
            prev = r.tag
        }
        return AuditResult(true, records.size, null)
    }
}

