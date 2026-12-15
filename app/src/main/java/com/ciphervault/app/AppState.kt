package com.ciphervault.app

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.ciphervault.app.crypto.CryptoException
import com.ciphervault.app.crypto.KeyVault
import com.ciphervault.app.crypto.Rsa
import com.ciphervault.app.crypto.RsaKey
import com.ciphervault.app.crypto.toHex
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.MessageDigest

const val MAX_FILE_BYTES = 10 * 1024 * 1024   // 10 Mo par fichier (le chiffrement se fait en mémoire)

private const val NO_LOCK_MESSAGE =
    "Active d'abord un verrouillage d'écran (empreinte ou code PIN) dans les paramètres du téléphone."

enum class Level { INFO, OK, ERROR }

/** Empreinte lisible d'une clé publique, ex. « a1b2 c3d4 e5f6 0718 » (sert à vérifier une clé à voix haute). */
fun keyFingerprint(k: RsaKey): String {
    val md = MessageDigest.getInstance("SHA-256")
    md.update(k.n.toByteArray())
    md.update(k.e.toByteArray())
    return md.digest().copyOf(8).toHex().chunked(4).joinToString(" ")
}

/**
 * État partagé par tous les onglets : clés en mémoire (coffre déverrouillé), liste de fichiers, message de statut.
 * Les écrans ne font qu'afficher cet état et appeler ses fonctions.
 */
class AppState(context: Context) {

    private val appContext = context.applicationContext
    val keyVault = KeyVault(appContext)
    val fileVault = FileVault(appContext)
    val audit = `AuditLog`(appContext)
    private val prefs = appContext.getSharedPreferences("ciphervault_prefs", Context.MODE_PRIVATE)

    var key by mutableStateOf<RsaKey?>(null)             // présente seulement quand le coffre est déverrouillé
    var keyExists by mutableStateOf(keyVault.hasKey())
    var entries by mutableStateOf<List<VaultEntry>>(emptyList())
    var busy by mutableStateOf(false)
    var status by mutableStateOf("")
    var level by mutableStateOf(Level.INFO)
    var fingerprint by mutableStateOf(prefs.getString("fp", "") ?: "")
    var keyCreatedAt by mutableStateOf(prefs.getLong("key_time", 0L))

    val unlocked: Boolean get() = key != null

    init {
        info(if (keyExists) "Coffre verrouillé. Déverrouille-le pour accéder à tes fichiers." else "Crée tes clés pour commencer.")
    }

    // ----- messages -----
    fun info(msg: String) { status = msg; level = Level.INFO }
    fun ok(msg: String) { status = msg; level = Level.OK }
    fun fail(msg: String) { status = msg; level = Level.ERROR }

    /** Nombre de paquets chiffrés jusqu'ici = position dans la rotation 128 / 192 / 256. */
    fun messageCounter(): Int = prefs.getInt("seq", 0)

    private fun rememberKey(k: RsaKey, newKey: Boolean) {
        fingerprint = keyFingerprint(k)
        prefs.edit().putString("fp", fingerprint).apply()
        if (newKey) {
            keyCreatedAt = System.currentTimeMillis()
            prefs.edit().putLong("key_time", keyCreatedAt).apply()
        }
    }

    fun launchSafe(scope: CoroutineScope, action: suspend () -> Unit) {
        scope.launch {
            busy = true
            try {
                action()
            } catch (e: CryptoException) {
                fail("REFUSÉ : ${e.message}")
            } catch (e: Exception) {
                fail("Erreur : ${e.message}")
            } finally {
                busy = false
            }
        }
    }

    // ----- verrouillage -----
    fun lock(reason: String? = null) {
        if (key != null) audit.log("Coffre reverrouillé")
        key = null
        entries = emptyList()
        if (reason != null && keyExists) info(reason)
    }

    fun unlock(activityContext: Context) {
        if (!Biometrics.canAuthenticate(activityContext)) {
            fail(NO_LOCK_MESSAGE)
            return
        }
        Biometrics.authenticate(
            activityContext,
            title = "Déverrouiller CipherVault",
            subtitle = "Confirme ton identité (empreinte ou code)",
            onSuccess = {
                try {
                    val k = keyVault.load()
                    key = k
                    if (fingerprint.isEmpty()) rememberKey(k, newKey = false)
                    audit.log("Coffre déverrouillé")
                    ok("Coffre déverrouillé.")
                } catch (e: CryptoException) {
                    audit.log("Déverrouillage REFUSÉ : ${e.message}")
                    fail("REFUSÉ : ${e.message}")
                } catch (e: Exception) {
                    fail("Erreur : ${e.message}")
                }
            },
            onError = {
                audit.log("Déverrouillage annulé ou échoué")
                fail("Authentification annulée : $it")
            },
        )
    }

    fun generateKeys(scope: CoroutineScope, activityContext: Context) {
        launchSafe(scope) {
            if (!Biometrics.canAuthenticate(activityContext)) {
                fail(NO_LOCK_MESSAGE)
                return@launchSafe
            }
            info("Génération des clés RSA-2048 en cours...")
            val start = System.currentTimeMillis()
            val k = withContext(Dispatchers.Default) { Rsa.generateKeys(2048) }
            info("Clés générées en ${System.currentTimeMillis() - start} ms. Confirme avec ton empreinte ou ton code pour les protéger.")
            Biometrics.authenticate(
                activityContext,
                title = "Protéger les clés",
                subtitle = "Confirme ton identité pour enregistrer les clés",
                onSuccess = {
                    try {
                        keyVault.save(k)
                        key = k
                        keyExists = true
                        rememberKey(k, newKey = true)
                        audit.log("Clés créées (empreinte $fingerprint)")
                        ok("Clés enregistrées et protégées par empreinte / PIN.")
                    } catch (e: CryptoException) {
                        fail("REFUSÉ : ${e.message}")
                    } catch (e: Exception) {
                        fail("Erreur : ${e.message}")
                    }
                },
                onError = { fail("Annulé : $it. Les clés n'ont PAS été enregistrées.") },
            )
        }
    }

    // ----- rotation des clés -----
    fun rotateKeys(scope: CoroutineScope, activityContext: Context) {
        launchSafe(scope) {
            val oldKey = key ?: throw CryptoException("Coffre verrouillé")
            if (!Biometrics.canAuthenticate(activityContext)) {
                fail(NO_LOCK_MESSAGE)
                return@launchSafe
            }
            val oldFingerprint = keyFingerprint(oldKey)

            info("Rotation 1/3 : génération de la nouvelle paire RSA-2048...")
            val newKey = withContext(Dispatchers.Default) { Rsa.generateKeys(2048) }

            info("Rotation 2/3 : re-protection des fichiers (le contenu chiffré ne change pas)...")
            val ids = withContext(Dispatchers.Default) { fileVault.prepareRotation(oldKey, newKey.publicOnly()) }

            info("Rotation 3/3 : confirme avec ton empreinte pour enregistrer la nouvelle clé.")
            Biometrics.authenticate(
                activityContext,
                title = "Rotation des clés",
                subtitle = "Confirme ton identité pour valider la nouvelle clé",
                onSuccess = {
                    var keySaved = false
                    try {
                        keyVault.save(newKey)               // si ça échoue, rien n'a encore été remplacé
                        keySaved = true
                        fileVault.commitRotation(ids)
                        key = newKey
                        rememberKey(newKey, newKey = true)
                        audit.log("Rotation des clés : ${ids.size} fichier(s) re-protégés ($oldFingerprint → $fingerprint)")
                        ok("Rotation terminée : ${ids.size} fichier(s) re-protégés. Nouvelle empreinte : $fingerprint.")
                    } catch (e: Exception) {
                        if (keySaved) {
                            // La nouvelle clé est DÉJÀ enregistrée : on ne supprime surtout pas les copies .rot,
                            // elles contiennent les fichiers convertis pour cette clé. On termine la conversion.
                            key = newKey
                            rememberKey(newKey, newKey = true)
                            val recovered = try { fileVault.recoverRotation(newKey); true } catch (x: Exception) { false }
                            audit.log("Rotation des clés : validation interrompue (${e.message}), reprise " +
                                    if (recovered) "réussie" else "à terminer au prochain déverrouillage")
                            if (recovered) {
                                ok("Rotation terminée après une reprise automatique. Nouvelle empreinte : $fingerprint.")
                            } else {
                                fail("Rotation à terminer : verrouille puis déverrouille le coffre, la conversion reprendra automatiquement.")
                            }
                        } else {
                            fileVault.abortRotation()
                            audit.log("Rotation des clés ÉCHOUÉE : ${e.message}")
                            fail("Rotation échouée : ${e.message}")
                        }
                    }
                },
                onError = {
                    fileVault.abortRotation()
                    audit.log("Rotation des clés annulée")
                    fail("Rotation annulée : $it. Rien n'a changé.")
                },
            )
        }
    }

    // ----- fichiers -----
    suspend fun refresh() {
        val k = key
        entries = if (k == null) emptyList() else withContext(Dispatchers.Default) {
            try {
                // Termine une rotation de clés interrompue (copies .rot déjà converties pour la clé actuelle)
                val recovered = try { fileVault.recoverRotation(k) } catch (e: Exception) { 0 }
                if (recovered > 0) audit.log("Rotation interrompue terminée : $recovered fichier(s) récupéré(s)")
                fileVault.list(k)
            } catch (e: Exception) {
                emptyList()
            }
        }
    }

    suspend fun addFile(context: Context, uri: Uri) {
        val k = key ?: throw CryptoException("Coffre verrouillé")
        val (name, declaredSize) = queryNameAndSize(context.contentResolver, uri)
        if (declaredSize > MAX_FILE_BYTES) throw CryptoException("Fichier trop gros (maximum 10 Mo)")
        info("Chiffrement de « $name » en cours...")
        val start = System.currentTimeMillis()
        withContext(Dispatchers.Default) {
            // Lecture par morceaux : on s'arrête dès que la limite est dépassée (jamais de gros fichier en mémoire)
            val bytes = context.contentResolver.openInputStream(uri)?.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(8192)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > MAX_FILE_BYTES) throw CryptoException("Fichier trop gros (maximum 10 Mo)")
                }
                out.toByteArray()
            } ?: throw CryptoException("Lecture du fichier impossible")
            fileVault.add(name, bytes, k.publicOnly())
        }
        refresh()
        audit.log("Fichier ajouté : $name")
        ok("« $name » chiffré et ajouté au coffre (${System.currentTimeMillis() - start} ms).")
    }

    suspend fun exportFile(context: Context, entry: VaultEntry, uri: Uri) {
        val k = key ?: throw CryptoException("Coffre verrouillé")
        info("Déchiffrement en cours...")
        val (name, data) = try {
            withContext(Dispatchers.Default) { fileVault.read(entry.id, k) }
        } catch (e: CryptoException) {
            audit.log("Export REFUSÉ : « ${entry.name} » (intégrité non vérifiée)")
            throw e
        }
        withContext(Dispatchers.IO) {
            context.contentResolver.openOutputStream(uri)?.use { it.write(data) }
                ?: throw CryptoException("Écriture du fichier impossible")
        }
        audit.log("Fichier exporté : $name")
        ok("« $name » déchiffré (CMAC vérifié) et exporté.")
    }

    fun deleteEntry(scope: CoroutineScope, entry: VaultEntry) {
        fileVault.delete(entry.id)
        audit.log("Fichier supprimé : ${entry.name}")
        launchSafe(scope) {
            refresh()
            ok("« ${entry.name} » supprimé du coffre.")
        }
    }

    /** Démonstration : modifie 1 bit du fichier chiffré pour montrer que le CMAC le détecte. */
    fun corrupt(entry: VaultEntry) {
        try {
            fileVault.corrupt(entry.id)
            audit.log("Test : 1 bit corrompu dans « ${entry.name} »")
            info("1 bit modifié dans « ${entry.name} ». Essaie « Exporter » : le CMAC doit le refuser.")
        } catch (e: Exception) {
            fail("Erreur : ${e.message}")
        }
    }

    fun resetAll() {
        audit.log("Coffre réinitialisé (clés et fichiers effacés)")
        keyVault.delete()
        fileVault.deleteAll()
        key = null
        keyExists = false
        entries = emptyList()
        fingerprint = ""
        keyCreatedAt = 0L
        prefs.edit().remove("fp").remove("key_time").apply()
        ok("Coffre réinitialisé : clés et fichiers effacés.")
    }
}

private fun queryNameAndSize(resolver: ContentResolver, uri: Uri): Pair<String, Long> {
    var name = "fichier"
    var size = -1L
    resolver.query(uri, null, null, null, null)?.use { c ->
        if (c.moveToFirst()) {
            val nameIndex = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (nameIndex >= 0) name = c.getString(nameIndex) ?: name
            val sizeIndex = c.getColumnIndex(OpenableColumns.SIZE)
            if (sizeIndex >= 0 && !c.isNull(sizeIndex)) size = c.getLong(sizeIndex)
        }
    }
    return name to size
}