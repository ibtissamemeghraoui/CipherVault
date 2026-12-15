package com.ciphervault.app.crypto

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Coffre de clés protégé par empreinte / PIN (nécessite minSdk 30).
 *
 * - Clé maîtresse AES-256 créée dans l'Android Keystore (non exportable).
 * - Le Keystore REFUSE de l'utiliser tant que l'utilisateur ne s'est pas authentifié
 *   (empreinte ou code du téléphone) dans les dernières AUTH_SECONDS secondes.
 * - Clé privée RSA : chiffrée par cette clé maîtresse (AES-GCM) dans le dossier privé de l'application.
 */
class KeyVault(context: Context) {

    private val alias = "ciphervault_master_key_v2"
    private val oldAlias = "ciphervault_master_key"        // ancienne version, sans authentification
    private val file = File(context.filesDir, "rsa_private.enc")

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun createMasterKey(): SecretKey {
        try {
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            generator.init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setUserAuthenticationRequired(true)
                    .setUserAuthenticationParameters(
                        AUTH_SECONDS,
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                    )
                    .build()
            )
            return generator.generateKey()
        } catch (e: Exception) {
            throw CryptoException("Impossible de créer la clé protégée. Vérifie qu'un verrouillage d'écran est activé sur le téléphone.")
        }
    }

    fun hasKey(): Boolean = file.exists()

    /** À appeler juste après une authentification réussie (empreinte / PIN). */
    fun save(key: RsaKey) {
        val d = key.d ?: throw CryptoException("Clé privée absente")
        val p = key.p ?: throw CryptoException("Clé privée incomplète")
        val q = key.q ?: throw CryptoException("Clé privée incomplète")
        val plain = serialize(listOf(key.n, key.e, d, p, q))
        try {
            val secret = (keyStore().getKey(alias, null) as? SecretKey) ?: createMasterKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv: ByteArray
            val ct: ByteArray
            try {
                cipher.init(Cipher.ENCRYPT_MODE, secret)           // l'IV est généré par le Keystore
                iv = cipher.iv
                ct = cipher.doFinal(plain)
            } catch (e: UserNotAuthenticatedException) {
                throw CryptoException("Authentification expirée : déverrouille à nouveau")
            } catch (e: GeneralSecurityException) {
                throw CryptoException("Authentification requise ou refusée : ${e.message}")
            }

            // Écriture atomique : on écrit dans un fichier temporaire puis on renomme,
            // pour ne jamais laisser un fichier de clé à moitié écrit.
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeBytes(byteArrayOf(iv.size.toByte()) + iv + ct)
            if (!tmp.renameTo(file)) {
                tmp.delete()
                throw CryptoException("Écriture de la clé impossible")
            }
        } finally {
            plain.fill(0)
        }
    }

    /** À appeler juste après une authentification réussie (empreinte / PIN). */
    fun load(): RsaKey {
        if (!file.exists()) throw CryptoException("Aucune clé enregistrée")
        val secret = (keyStore().getKey(alias, null) as? SecretKey)
            ?: throw CryptoException("Ancien coffre incompatible : appuie sur « Effacer les clés du coffre », puis régénère les clés.")

        val data = file.readBytes()
        if (data.size < 2) throw CryptoException("Fichier de clés invalide")
        val ivLen = data[0].toInt() and 0xFF
        if (ivLen < 12 || data.size <= 1 + ivLen) throw CryptoException("Fichier de clés invalide")
        val iv = data.copyOfRange(1, 1 + ivLen)
        val ct = data.copyOfRange(1 + ivLen, data.size)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val plain = try {
            cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, iv))
            cipher.doFinal(ct)
        } catch (e: UserNotAuthenticatedException) {
            throw CryptoException("Authentification expirée : déverrouille à nouveau")
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw CryptoException("Clé invalidée (le verrouillage d'écran a changé) : efface les clés du coffre, puis régénère-les.")
        } catch (e: GeneralSecurityException) {
            throw CryptoException("Accès refusé ou fichier de clés modifié : ${e.message}")
        }
        try {
            val (n, e, d, p, q) = deserialize(plain, 5)
            return RsaKey(n, e, d, p, q)
        } finally {
            plain.fill(0)
        }
    }

    fun delete() {
        file.delete()
        File(file.parentFile, file.name + ".tmp").delete()
        val ks = keyStore()
        for (a in listOf(alias, oldAlias)) if (ks.containsAlias(a)) ks.deleteEntry(a)
    }

    // ----- sérialisation simple : [longueur (4 octets)][octets] pour chaque entier -----
    private fun serialize(values: List<BigInteger>): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { out ->
            for (v in values) {
                val b = v.toByteArray()
                out.writeInt(b.size)
                out.write(b)
            }
        }
        return bos.toByteArray()
    }

    private fun deserialize(data: ByteArray, count: Int): List<BigInteger> {
        val input = DataInputStream(ByteArrayInputStream(data))
        return List(count) {
            val len = input.readInt()
            if (len <= 0 || len > 1024) throw CryptoException("Format de clé invalide")
            val b = ByteArray(len)
            input.readFully(b)
            BigInteger(b)
        }
    }

    companion object {
        const val AUTH_SECONDS = 30
    }
}
