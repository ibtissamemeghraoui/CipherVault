package com.ciphervault.app

import android.content.Context
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.ciphervault.app.crypto.CryptoException
import com.ciphervault.app.crypto.Fingerprint
import com.ciphervault.app.crypto.RsaKey
import com.ciphervault.app.crypto.Sharing
import com.ciphervault.app.crypto.toHex
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File

/** Un contact = un nom + sa clé publique vérifiée. */
class Contact(
    val name: String,
    val key: RsaKey
) {
    val fingerprint: String = Fingerprint.of(key)
}

/** Stockage privé des clés publiques des contacts. */
private class ContactStore(context: Context) {

    private val dir = File(context.filesDir, "contacts").apply {
        mkdirs()
    }

    private fun fileFor(fp: String) =
        File(dir, fp.replace(" ", "") + ".cvpk")

    fun list(): List<Contact> =
        (dir.listFiles()?.filter {
            it.name.endsWith(".cvpk")
        } ?: emptyList())
            .mapNotNull { f ->
                try {
                    val (name, key) = Sharing.decodeIdentity(f.readBytes())
                    Contact(name, key)
                } catch (e: Exception) {
                    null
                }
            }
            .sortedBy { it.name.lowercase() }

    fun save(c: Contact) {
        fileFor(c.fingerprint).writeBytes(
            Sharing.encodeIdentity(c.name, c.key)
        )
    }

    fun delete(fp: String) {
        fileFor(fp).delete()
    }

    fun find(fp: String): Contact? =
        list().firstOrNull { it.fingerprint == fp }
}

/**
 * Gestion des partages CipherVault.
 * Le format .cvshare et la cryptographie existante sont conservés.
 */
class ShareController(
    private val state: AppState,
    context: Context
) {

    private val appContext = context.applicationContext

    private val store = ContactStore(appContext)

    private val prefs = appContext.getSharedPreferences(
        "ciphervault_prefs",
        Context.MODE_PRIVATE
    )

    // Évite que deux réceptions du même partage passent le contrôle anti-rejeu en même temps.
    private val receiveMutex = Mutex()

    var contacts by mutableStateOf(store.list())
        private set

    var displayName by mutableStateOf(
        prefs.getString("display_name", "Moi") ?: "Moi"
    )
        private set

    var pendingContact by mutableStateOf<Contact?>(null)
        private set

    fun updateName(value: String) {
        displayName = value.take(40)
        prefs.edit().putString("display_name", displayName).apply()
    }

    // Même compteur que le coffre.
    private fun nextSeq(): Int {
        val n = prefs.getInt("seq", 0)
        prefs.edit().putInt("seq", n + 1).commit()
        return n
    }

    /**
     * Lit un fichier par morceaux et s'arrête dès que la taille maximale est dépassée
     * (on ne charge jamais un fichier énorme en mémoire). À appeler hors du thread principal.
     */
    private fun readUri(uri: Uri, max: Int): ByteArray {
        val input = appContext.contentResolver.openInputStream(uri)
            ?: throw CryptoException("Lecture du fichier impossible")

        return input.use {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (true) {
                val n = it.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
                if (out.size() > max) {
                    throw CryptoException("Fichier trop gros")
                }
            }
            out.toByteArray()
        }
    }

    private suspend fun writeUri(uri: Uri, data: ByteArray) {
        withContext(Dispatchers.IO) {
            appContext.contentResolver
                .openOutputStream(uri)
                ?.use { it.write(data) }
                ?: throw CryptoException("Écriture du fichier impossible")
        }
    }

    // ---------------------------------------------------------
    // Identité et contacts
    // ---------------------------------------------------------

    suspend fun exportIdentity(uri: Uri) {
        val k = state.key ?: throw CryptoException("Coffre verrouillé")
        val name = displayName.ifBlank { "Moi" }

        writeUri(uri, Sharing.encodeIdentity(name, k.publicOnly()))

        state.audit.log(
            "Clé publique exportée (empreinte ${Fingerprint.of(k)})"
        )

        state.ok(
            "Clé publique exportée. Envoie ce fichier à ton contact, et donne-lui aussi ton empreinte à voix haute."
        )
    }

    suspend fun previewContact(uri: Uri) {
        val bytes = withContext(Dispatchers.IO) { readUri(uri, 8192) }
        val (name, key) = Sharing.decodeIdentity(bytes)

        pendingContact = Contact(name, key)

        state.info(
            "Vérifie l'empreinte de « $name » avec lui avant de l'ajouter."
        )
    }

    fun confirmContact() {
        val c = pendingContact ?: return

        store.save(c)
        contacts = store.list()
        pendingContact = null

        state.audit.log(
            "Contact ajouté : ${c.name} (empreinte ${c.fingerprint})"
        )

        state.ok("Contact « ${c.name} » ajouté.")
    }

    fun cancelContact() {
        pendingContact = null
        state.info("Ajout du contact annulé.")
    }

    fun removeContact(c: Contact) {
        store.delete(c.fingerprint)
        contacts = store.list()

        state.audit.log(
            "Contact supprimé : ${c.name} (empreinte ${c.fingerprint})"
        )

        state.ok("Contact « ${c.name} » supprimé.")
    }

    // ---------------------------------------------------------
    // Création commune d'un paquet de partage
    // ---------------------------------------------------------

    private suspend fun buildShare(
        contact: Contact,
        entry: VaultEntry
    ): Pair<String, ByteArray> {

        val k = state.key ?: throw CryptoException("Coffre verrouillé")

        state.info("Création du partage signé pour ${contact.name}...")

        return withContext(Dispatchers.Default) {

            val (fileName, data) = state.fileVault.read(entry.id, k)

            val share = Sharing.createShare(
                k,
                displayName.ifBlank { "Moi" },
                contact.key,
                fileName,
                data
            ) {
                nextSeq()
            }

            fileName to share
        }
    }

    // ---------------------------------------------------------
    // Envoi classique .cvshare
    // ---------------------------------------------------------

    suspend fun writeShare(
        uri: Uri,
        contact: Contact,
        entry: VaultEntry
    ) {
        val (name, share) = buildShare(contact, entry)

        writeUri(uri, share)

        state.audit.log(
            "Partage créé : « $name » pour ${contact.name} (empreinte ${contact.fingerprint})"
        )

        state.ok(
            "Partage de « $name » créé pour ${contact.name} : chiffré pour lui seul et signé par toi."
        )
    }

    // ---------------------------------------------------------
    // Préparation du paquet pour le transfert réseau
    // ---------------------------------------------------------

    suspend fun createShareBytes(
        contact: Contact,
        entry: VaultEntry
    ): ByteArray {

        val (name, share) = buildShare(contact, entry)

        state.audit.log(
            "Paquet réseau préparé : « $name » pour ${contact.name}"
        )

        state.ok(
            "Paquet sécurisé prêt pour le transfert vers ${contact.name}."
        )

        return share
    }

    // ---------------------------------------------------------
    // Réception et protection anti-rejeu
    // ---------------------------------------------------------

    private fun isReceived(id: String): Boolean =
        (prefs.getStringSet("received_shares", emptySet())
            ?: emptySet()).contains(id)

    private fun markReceived(id: String) {
        val set = HashSet(
            prefs.getStringSet("received_shares", emptySet())
                ?: emptySet()
        )

        set.add(id)

        prefs.edit()
            .putStringSet("received_shares", set)
            .apply()
    }

    /**
     * Import classique depuis un fichier URI.
     */
    suspend fun receive(uri: Uri) {
        val bytes = withContext(Dispatchers.IO) {
            readUri(uri, Sharing.MAX_SHARE_BYTES)
        }
        receiveBytes(bytes)
    }

    /**
     * Réception commune :
     * utilisable par le fichier classique et le futur transfert TLS.
     */
    suspend fun receiveBytes(bytes: ByteArray) {

        val k = state.key ?: throw CryptoException("Coffre verrouillé")

        if (bytes.isEmpty() || bytes.size > Sharing.MAX_SHARE_BYTES) {
            throw CryptoException(
                "Fichier de partage invalide ou trop volumineux"
            )
        }

        state.info("Vérification de la signature et déchiffrement...")

        val content = try {
            withContext(Dispatchers.Default) {
                Sharing.openShare(bytes, k) { fp ->
                    store.find(fp)?.key
                }
            }
        } catch (e: CryptoException) {
            state.audit.log("Partage reçu REFUSÉ : ${e.message}")
            throw e
        }

        val id = content.shareId.toHex()

        // On affiche le nom que TOI tu as enregistré pour ce contact (retrouvé par son empreinte),
        // et non le nom écrit dans le paquet, que l'expéditeur choisit librement.
        val senderLabel = store.find(content.senderFingerprint)?.name ?: content.senderName

        receiveMutex.withLock {
            if (isReceived(id)) {
                state.audit.log(
                    "Partage REJETÉ (rejeu) : « ${content.fileName} » de $senderLabel"
                )

                throw CryptoException(
                    "Ce partage a déjà été reçu : rejeu refusé"
                )
            }

            if (content.data.size > MAX_FILE_BYTES) {
                throw CryptoException(
                    "Fichier trop gros pour le coffre (maximum 10 Mo)"
                )
            }

            withContext(Dispatchers.Default) {
                state.fileVault.add(
                    content.fileName,
                    content.data,
                    k.publicOnly()
                )
            }

            markReceived(id)
        }

        state.refresh()

        state.audit.log(
            "Partage reçu de $senderLabel (empreinte ${content.senderFingerprint}) : « ${content.fileName} »"
        )

        state.ok(
            "« ${content.fileName} » reçu de $senderLabel : signature vérifiée ✓, ajouté au coffre."
        )
    }

    // ---------------------------------------------------------
    // Démonstration d'attaque RSA-PSS
    // ---------------------------------------------------------

    suspend fun attackDemo() {

        val k = state.key ?: throw CryptoException("Coffre verrouillé")

        state.info("Test d'attaque en cours...")

        val me = k.publicOnly()

        val lookup: (String) -> RsaKey? = { fp ->
            if (fp == Fingerprint.of(me)) me else null
        }

        val verdict = withContext(Dispatchers.Default) {

            val entry = state.entries.firstOrNull()

            val sample = if (entry != null && entry.size in 1..500_000) {
                state.fileVault.read(entry.id, k)
            } else {
                "demo.txt" to "Document de démonstration".toByteArray()
            }

            val share = Sharing.createShare(
                k,
                "Test",
                me,
                sample.first,
                sample.second
            ) {
                nextSeq()
            }

            val intactOk = try {
                Sharing.openShare(share, k, lookup)
                true
            } catch (e: CryptoException) {
                false
            }

            val abime = share.copyOf()
            val pos = abime.size / 2
            abime[pos] = (abime[pos].toInt() xor 1).toByte()

            val attackRefused = try {
                Sharing.openShare(abime, k, lookup)
                false
            } catch (e: CryptoException) {
                true
            }

            intactOk to attackRefused
        }

        state.audit.log(
            "Test d'attaque sur un partage : intact=${verdict.first}, falsifié refusé=${verdict.second}"
        )

        if (verdict.first && verdict.second) {
            state.ok(
                "Partage intact : accepté ✓. Partage falsifié (1 bit modifié) : REFUSÉ par la signature RSA-PSS ✓."
            )
        } else {
            state.fail(
                "Résultat inattendu : intact accepté = ${verdict.first}, falsifié refusé = ${verdict.second}"
            )
        }
    }
}
