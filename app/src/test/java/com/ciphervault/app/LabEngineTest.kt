package com.ciphervault.app

import com.ciphervault.app.crypto.Rsa
import com.ciphervault.app.crypto.RsaKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Vérifie que la simulation affichée dans l'onglet « Démo » est juste : toutes les étapes passent, les attaques sont refusées. */
class LabEngineTest {

    private val key: RsaKey by lazy { Rsa.generateKeys(2048) }

    @Test
    fun everyStepPassesAndAttacksAreBlocked() {
        val sizes = intArrayOf(128, 192, 256)
        for (seq in 0..2) {
            val steps = LabEngine.run("Bonjour CipherVault".toByteArray(), key, seq)
            val failed = steps.filter { it.kind == LabKind.FAIL }.joinToString { it.title }
            assertEquals("nombre d'étapes", 11, steps.size)
            assertTrue("étape(s) en échec pour le message n°$seq : $failed", failed.isEmpty())
            assertEquals("deux attaques refusées", 2, steps.count { it.kind == LabKind.BLOCKED })
            assertTrue("rotation annoncée : ${sizes[seq]} bits", steps[1].detail.contains("${sizes[seq]} bits"))
            assertTrue("les tours AES sont affichés", (steps[5].mono ?: "").lines().size > 20)
        }
    }

    @Test
    fun worksForVariousMessageLengths() {
        for (len in intArrayOf(1, 15, 16, 17, 500)) {
            val steps = LabEngine.run(ByteArray(len) { (it * 7).toByte() }, key, len)
            assertTrue("longueur $len", steps.none { it.kind == LabKind.FAIL })
        }
    }
}
