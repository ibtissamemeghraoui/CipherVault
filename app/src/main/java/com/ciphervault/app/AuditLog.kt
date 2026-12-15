package com.ciphervault.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.ciphervault.app.crypto.AesKey
import com.ciphervault.app.crypto.AuditChain
import com.ciphervault.app.crypto.AuditRecord
import com.ciphervault.app.crypto.AuditResult
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Journal d'audit infalsifiable.
 * - La clé AES-CMAC du journal (16 octets aléatoires) est chiffrée par une clé du Keystore SANS authentification :
 *   ainsi on peut journaliser même quand le coffre est verrouillé (échec de déverrouillage, par exemple).
 * - Quelqu'un qui copie seulement le fichier du journal ne peut pas refaire une chaîne valide.
 */
class AuditLog(context: Context) {

    private val logFile = File(context.filesDir, "audit.log")
    private val keyFile = File(context.filesDir, "audit.key")
    private val auditKey: AesKey by lazy { loadOrCreateKey() }

    /** Ajoute une ligne. Ne fait jamais planter l'application. */
    @Synchronized
    fun log(event: String) {
        try {
            val (records, _) = readRecords()
            val record = AuditChain.next(auditKey, records, System.currentTimeMillis(), event)
            DataOutputStream(BufferedOutputStream(FileOutputStream(logFile, true))).use { writeRecord(it, record) }
        } catch (e: Exception) {
            // le journal ne doit jamais bloquer l'utilisateur
        }
    }

    /** Lit toutes les lignes. Le booléen vaut false si le fichier est abîmé (lecture interrompue). */
    @Synchronized
    fun readRecords(): Pair<List<AuditRecord>, Boolean> {
        val list = ArrayList<AuditRecord>()
        if (!logFile.exists()) return list to true
        return try {
            DataInputStream(BufferedInputStream(FileInputStream(logFile))).use { inp ->
                while (true) {
                    val index = try { inp.readLong() } catch (e: EOFException) { break }
                    val time = inp.readLong()
                    val event = inp.readUTF()
                    val tag = ByteArray(16).also { inp.readFully(it) }
                    list.add(AuditRecord(index, time, event, tag))
                }
            }
            list to true
        } catch (e: IOException) {
            list to false
        }
    }

    @Synchronized
    fun verify(): AuditResult {
        return try {
            val (records, clean) = readRecords()
            val result = AuditChain.verify(auditKey, records)
            if (result.ok && !clean) AuditResult(false, records.size, records.size.toLong()) else result
        } catch (e: Exception) {
            AuditResult(false, 0, null)          // clé d'audit inaccessible
        }
    }

    /** Pour la démonstration : modifie une ligne au milieu SANS refaire la chaîne. */
    @Synchronized
    fun tamperForDemo(): Boolean {
        val (records, clean) = readRecords()
        if (!clean || records.size < 2) return false
        val i = records.size / 2
        val changed = records.toMutableList()
        val r = changed[i]
        changed[i] = AuditRecord(r.index, r.time, r.event + " (modifié)", r.tag)
        DataOutputStream(BufferedOutputStream(FileOutputStream(logFile, false))).use { out ->
            for (rec in changed) writeRecord(out, rec)
        }
        return true
    }

    /** Démonstration : repart d'un journal vide (utile après le test de falsification). */
    @Synchronized
    fun reset() {
        logFile.delete()
        log("Journal réinitialisé")
    }

    private fun writeRecord(out: DataOutputStream, r: AuditRecord) {
        out.writeLong(r.index)
        out.writeLong(r.time)
        out.writeUTF(r.event)
        out.write(r.tag)
    }

    // ----- clé d'audit protégée par le Keystore (sans authentification) -----
    private fun wrapKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    private fun loadOrCreateKey(): AesKey {
        val wrap = wrapKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (keyFile.exists()) {
            val data = keyFile.readBytes()
            val ivLen = data[0].toInt() and 0xFF
            cipher.init(Cipher.DECRYPT_MODE, wrap, GCMParameterSpec(128, data.copyOfRange(1, 1 + ivLen)))
            return AesKey(cipher.doFinal(data.copyOfRange(1 + ivLen, data.size)))
        }
        val raw = ByteArray(16).also { SecureRandom().nextBytes(it) }
        cipher.init(Cipher.ENCRYPT_MODE, wrap)
        val iv = cipher.iv
        val ct = cipher.doFinal(raw)
        keyFile.writeBytes(byteArrayOf(iv.size.toByte()) + iv + ct)
        return AesKey(raw)
    }

    companion object {
        private const val ALIAS = "ciphervault_audit_wrap_key"
    }
}

