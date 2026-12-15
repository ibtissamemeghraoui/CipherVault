package com.ciphervault.app

import android.content.Context
import com.ciphervault.app.crypto.CryptoException
import com.ciphervault.app.crypto.Hybrid
import com.ciphervault.app.crypto.HybridPacket
import com.ciphervault.app.crypto.Rotation
import com.ciphervault.app.crypto.RsaKey
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.util.UUID

/** Ce que l'on affiche dans la liste (déchiffré en mémoire seulement). */
class VaultEntry(
    val id: String,
    val name: String,
    val size: Long,
    val addedAt: Long,
    val keyBits: Int,
)

/**
 * Coffre de fichiers. Chaque fichier = un conteneur « .cvault » dans le dossier privé de l'application :
 *   [en-tête][paquet hybride des métadonnées (nom, taille, date)][paquet hybride du contenu]
 * Le nom du fichier n'apparaît donc JAMAIS en clair sur le disque.
 * Chaque paquet utilise ton chiffrement hybride (AES-CBC + AES-CMAC + RSA-OAEP) avec rotation 128/192/256.
 */
class FileVault(context: Context) {

    private val dir = File(context.filesDir, "vault").apply { mkdirs() }
    private val prefs = context.getSharedPreferences("ciphervault_prefs", Context.MODE_PRIVATE)

    /** Compteur de rotation, conservé même si l'application est fermée. */
    private fun nextSeq(): Int {
        val n = prefs.getInt("seq", 0)
        prefs.edit().putInt("seq", n + 1).commit()
        return n
    }

    fun add(name: String, content: ByteArray, pub: RsaKey): String {
        val metaBytes = ByteArrayOutputStream().also { bos ->
            DataOutputStream(bos).use {
                it.writeUTF(name)
                it.writeLong(content.size.toLong())
                it.writeLong(System.currentTimeMillis())
            }
        }.toByteArray()

        val metaPacket = Hybrid.encrypt(metaBytes, pub, nextSeq())
        val dataPacket = Hybrid.encrypt(content, pub, nextSeq())

        val id = UUID.randomUUID().toString()
        val tmp = File(dir, "$id.tmp")
        writeContainer(tmp, metaPacket, dataPacket)
        if (!tmp.renameTo(File(dir, "$id.cvault"))) throw CryptoException("Écriture dans le coffre impossible")
        return id
    }

    /** Liste les fichiers : ne déchiffre que les métadonnées (rapide). Nécessite la clé privée. */
    fun list(priv: RsaKey): List<VaultEntry> {
        val files = dir.listFiles()?.filter { it.name.endsWith(".cvault") }?.sortedByDescending { it.lastModified() }
            ?: return emptyList()
        return files.map { f ->
            val id = f.name.removeSuffix(".cvault")
            try {
                DataInputStream(BufferedInputStream(FileInputStream(f))).use { inp ->
                    checkHeader(inp)
                    val metaPacket = readPacket(inp)
                    inp.readInt()                                   // numéro du paquet de contenu
                    val dataBits = inp.readUnsignedByte() * 8       // taille de clé du paquet de contenu
                    val meta = DataInputStream(ByteArrayInputStream(Hybrid.decrypt(metaPacket, priv)))
                    VaultEntry(id, meta.readUTF(), meta.readLong(), meta.readLong(), dataBits)
                }
            } catch (e: Exception) {
                VaultEntry(id, "(fichier illisible ou modifié)", 0L, f.lastModified(), 0)
            }
        }
    }

    /** Déchiffre un fichier. Lance CryptoException si le conteneur a été modifié (CMAC invalide). */
    fun read(id: String, priv: RsaKey): Pair<String, ByteArray> {
        val f = File(dir, "$id.cvault")
        if (!f.exists()) throw CryptoException("Fichier introuvable dans le coffre")
        val (metaPacket, dataPacket) = readContainer(f)
        val meta = DataInputStream(ByteArrayInputStream(Hybrid.decrypt(metaPacket, priv)))
        val data = Hybrid.decrypt(dataPacket, priv)
        return meta.readUTF() to data
    }

    fun delete(id: String) {
        File(dir, "$id.cvault").delete()
    }

    fun deleteAll() {
        dir.listFiles()?.forEach { it.delete() }
    }

    /** Pour la démonstration : modifie 1 bit dans le contenu chiffré, afin de montrer que le CMAC le détecte. */
    fun corrupt(id: String) {
        val f = File(dir, "$id.cvault")
        if (f.length() < 64) throw CryptoException("Fichier trop petit")
        RandomAccessFile(f, "rw").use { raf ->
            val pos = raf.length() - 20
            raf.seek(pos)
            val b = raf.read()
            raf.seek(pos)
            raf.write(b xor 1)
        }
    }

    // ----- rotation des clés (en deux phases, pour ne jamais laisser le coffre à moitié converti) -----

    /**
     * Phase 1 : pour chaque fichier, écrit une copie « .rot » dont les clés AES + CMAC sont re-protégées
     * avec la NOUVELLE clé publique. Le contenu chiffré n'est pas modifié. Les originaux ne sont pas touchés.
     * En cas d'erreur, tout est annulé.
     */
    fun prepareRotation(oldPriv: RsaKey, newPub: RsaKey): List<String> {
        val ids = ArrayList<String>()
        try {
            val files = dir.listFiles()?.filter { it.name.endsWith(".cvault") } ?: emptyList()
            for (f in files) {
                val id = f.name.removeSuffix(".cvault")
                val (metaPacket, dataPacket) = readContainer(f)
                val newMeta = Rotation.rewrap(metaPacket, oldPriv, newPub)
                val newData = Rotation.rewrap(dataPacket, oldPriv, newPub)
                writeContainer(File(dir, "$id.rot"), newMeta, newData)
                ids.add(id)
            }
            return ids
        } catch (e: Exception) {
            abortRotation()
            throw e
        }
    }

    /** Phase 2 : remplace les originaux par les copies « .rot » (renommages locaux, quasi instantanés). */
    fun commitRotation(ids: List<String>) {
        for (id in ids) {
            val rot = File(dir, "$id.rot")
            if (!rot.exists()) continue                 // déjà validé (reprise après interruption)
            if (!rot.renameTo(File(dir, "$id.cvault"))) throw CryptoException("Validation de la rotation impossible pour un fichier")
        }
    }

    /**
     * Termine une rotation interrompue (arrêt de l'application entre l'enregistrement de la nouvelle clé et le
     * remplacement des fichiers) : toute copie « .rot » que la clé ACTUELLE sait déchiffrer remplace l'original.
     * Les copies qu'elle ne sait pas déchiffrer sont laissées intactes (rotation encore en attente ou abandonnée).
     * Retourne le nombre de fichiers récupérés.
     */
    fun recoverRotation(priv: RsaKey): Int {
        val rots = dir.listFiles()?.filter { it.name.endsWith(".rot") } ?: return 0
        var recovered = 0
        for (rot in rots) {
            val id = rot.name.removeSuffix(".rot")
            try {
                val (metaPacket, _) = readContainer(rot)
                Hybrid.decrypt(metaPacket, priv)        // lève une exception si ce n'est pas la clé actuelle
            } catch (e: Exception) {
                continue
            }
            if (!rot.renameTo(File(dir, "$id.cvault"))) throw CryptoException("Récupération de la rotation impossible")
            recovered++
        }
        return recovered
    }

    fun abortRotation() {
        dir.listFiles()?.filter { it.name.endsWith(".rot") }?.forEach { it.delete() }
    }

    // ----- format du conteneur -----
    private fun writeContainer(target: File, meta: HybridPacket, data: HybridPacket) {
        DataOutputStream(BufferedOutputStream(FileOutputStream(target))).use { out ->
            out.writeInt(MAGIC)
            out.writeByte(1)
            writePacket(out, meta)
            writePacket(out, data)
        }
    }

    private fun readContainer(f: File): Pair<HybridPacket, HybridPacket> {
        try {
            DataInputStream(BufferedInputStream(FileInputStream(f))).use { inp ->
                checkHeader(inp)
                val a = readPacket(inp)
                val b = readPacket(inp)
                return a to b
            }
        } catch (e: IOException) {
            throw CryptoException("Conteneur du coffre corrompu")
        }
    }

    private fun checkHeader(inp: DataInputStream) {
        try {
            if (inp.readInt() != MAGIC || inp.readUnsignedByte() != 1) throw CryptoException("Format de fichier inconnu")
        } catch (e: IOException) {
            throw CryptoException("Conteneur du coffre corrompu")
        }
    }

    private fun writePacket(out: DataOutputStream, p: HybridPacket) {
        out.writeInt(p.seq)
        out.writeByte(p.size)
        out.writeInt(p.rsaKeys.size)
        out.write(p.rsaKeys)
        out.write(p.iv)                // 16 octets
        out.write(p.tag)               // 16 octets
        out.writeInt(p.ct.size)
        out.write(p.ct)
    }

    private fun readPacket(inp: DataInputStream): HybridPacket {
        val seq = inp.readInt()
        val size = inp.readUnsignedByte()
        val rsaLen = inp.readInt()
        if (rsaLen !in 1..1024) throw CryptoException("Conteneur du coffre invalide")
        val rsaKeys = ByteArray(rsaLen).also { inp.readFully(it) }
        val iv = ByteArray(16).also { inp.readFully(it) }
        val tag = ByteArray(16).also { inp.readFully(it) }
        val ctLen = inp.readInt()
        if (ctLen !in 16..MAX_CT) throw CryptoException("Conteneur du coffre invalide")
        val ct = ByteArray(ctLen).also { inp.readFully(it) }
        return HybridPacket(seq = seq, size = size, rsaKeys = rsaKeys, iv = iv, ct = ct, tag = tag)
    }

    companion object {
        private const val MAGIC = 0x43564C54          // "CVLT"
        private const val MAX_CT = 16 * 1024 * 1024
    }
}