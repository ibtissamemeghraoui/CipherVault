package com.ciphervault.app.crypto

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom

/** Empreinte lisible d'une clé publique, ex. « a1b2 c3d4 e5f6 0718 » : sert à la vérifier à voix haute. */
object Fingerprint {
    fun of(k: RsaKey): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(k.n.toByteArray())
        md.update(k.e.toByteArray())
        return md.digest().copyOf(8).toHex().chunked(4).joinToString(" ")
    }
}

/** Résultat d'un partage reçu, une fois la signature vérifiée et le contenu déchiffré. */
class ShareContent(
    val fileName: String,
    val data: ByteArray,
    val senderName: String,
    val senderFingerprint: String,
    val shareId: ByteArray,
    val createdAt: Long,
)

/**
 * Partage de fichier entre deux personnes.
 *
 * Fichier « .cvshare » = [corps][signature RSA-PSS du corps][longueur de la signature]
 * Corps = en-tête (identifiant unique, date, empreinte de l'expéditeur, empreinte du destinataire, nom)
 *         + paquet hybride des métadonnées + paquet hybride du contenu, chiffrés pour la clé du DESTINATAIRE.
 *
 * - Confidentialité : seul le destinataire peut déchiffrer (RSA-OAEP + AES-CBC + AES-CMAC).
 * - Authenticité : seul l'expéditeur peut produire la signature (RSA-PSS). Sans elle, n'importe qui connaissant
 *   la clé publique du destinataire pourrait fabriquer un faux partage.
 * - La signature couvre TOUT le corps : modifier un seul bit est détecté.
 */
object Sharing {
    private const val MAGIC_PK = 0x4356504B          // "CVPK" : clé publique
    private const val MAGIC_SH = 0x43565348          // "CVSH" : partage
    private const val MAX_CT = 16 * 1024 * 1024
    const val MAX_SHARE_BYTES = 32 * 1024 * 1024

    private val rnd = SecureRandom()

    private fun invalid() = CryptoException("Fichier de partage invalide ou corrompu")

    // ------------------------------------------------------------------ clé publique (identité)

    fun encodeIdentity(name: String, key: RsaKey): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { out ->
            out.writeInt(MAGIC_PK)
            out.writeByte(1)
            out.writeUTF(name.trim().take(64))
            writeBig(out, key.n)
            writeBig(out, key.e)
        }
        return bos.toByteArray()
    }

    /** Lit une clé publique reçue. Refuse les clés trop petites ou incohérentes. */
    fun decodeIdentity(bytes: ByteArray): Pair<String, RsaKey> {
        try {
            DataInputStream(ByteArrayInputStream(bytes)).use { inp ->
                if (inp.readInt() != MAGIC_PK || inp.readUnsignedByte() != 1) {
                    throw CryptoException("Ce fichier n'est pas une clé publique CipherVault")
                }
                val name = inp.readUTF().trim().take(64)
                val n = readBig(inp)
                val exp = readBig(inp)
                if (n.bitLength() !in 2048..4096 || !n.testBit(0)) throw CryptoException("Clé publique refusée : taille ou format invalide")
                if (!exp.testBit(0) || exp < BigInteger.valueOf(65537) || exp.bitLength() > 64) {
                    throw CryptoException("Clé publique refusée : exposant invalide")
                }
                return name.ifBlank { "Sans nom" } to RsaKey(n, exp)
            }
        } catch (e: IOException) {
            throw CryptoException("Fichier de clé publique corrompu")
        }
    }

    private fun writeBig(out: DataOutputStream, v: BigInteger) {
        val b = v.toByteArray()
        out.writeInt(b.size)
        out.write(b)
    }

    private fun readBig(inp: DataInputStream): BigInteger {
        val len = inp.readInt()
        if (len !in 1..1024) throw CryptoException("Fichier de clé publique invalide")
        val b = ByteArray(len)
        inp.readFully(b)
        return BigInteger(1, b)
    }

    // ------------------------------------------------------------------ création d'un partage

    fun createShare(
        sender: RsaKey,
        senderName: String,
        recipient: RsaKey,
        fileName: String,
        content: ByteArray,
        seqProvider: () -> Int,
    ): ByteArray {
        val now = System.currentTimeMillis()
        val metaBytes = ByteArrayOutputStream().also { bos ->
            DataOutputStream(bos).use {
                it.writeUTF(fileName.take(255))
                it.writeLong(content.size.toLong())
                it.writeLong(now)
            }
        }.toByteArray()

        val metaPacket = Hybrid.encrypt(metaBytes, recipient, seqProvider())
        val dataPacket = Hybrid.encrypt(content, recipient, seqProvider())
        val shareId = ByteArray(16).also { rnd.nextBytes(it) }

        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { out ->
            out.writeInt(MAGIC_SH)
            out.writeByte(1)
            out.write(shareId)
            out.writeLong(now)
            out.writeUTF(Fingerprint.of(sender))
            out.writeUTF(Fingerprint.of(recipient))
            out.writeUTF(senderName.trim().take(64))
            writePacket(out, metaPacket)
            writePacket(out, dataPacket)
        }
        val body = bos.toByteArray()
        val signature = RsaPss.sign(body, sender)
        return body + signature + ByteBuffer.allocate(4).putInt(signature.size).array()
    }

    // ------------------------------------------------------------------ ouverture d'un partage

    /**
     * Vérifie puis déchiffre un partage reçu. L'ordre est important :
     * 1) l'expéditeur doit être connu (clé publique déjà importée),
     * 2) la signature RSA-PSS doit être valide,
     * 3) le partage doit être destiné à NOTRE clé,
     * 4) seulement alors, on déchiffre (et le CMAC est vérifié avant tout déchiffrement AES).
     */
    fun openShare(bytes: ByteArray, me: RsaKey, lookupSender: (String) -> RsaKey?): ShareContent {
        if (bytes.size < 64 || bytes.size > MAX_SHARE_BYTES) throw invalid()
        val sigLen = ByteBuffer.wrap(bytes, bytes.size - 4, 4).int
        if (sigLen !in 128..1024 || sigLen > bytes.size - 4 - 16) throw invalid()
        val bodyEnd = bytes.size - 4 - sigLen
        val body = bytes.copyOfRange(0, bodyEnd)
        val signature = bytes.copyOfRange(bodyEnd, bodyEnd + sigLen)

        val inp = DataInputStream(ByteArrayInputStream(body))
        val header = try { readHeader(inp) } catch (e: IOException) { throw invalid() }

        val senderKey = lookupSender(header.senderFp)
            ?: throw CryptoException(
                "Expéditeur inconnu (empreinte ${header.senderFp}) : importe d'abord sa clé publique et vérifie son empreinte."
            )
        if (Fingerprint.of(senderKey) != header.senderFp) throw CryptoException("Clé de l'expéditeur incohérente")
        if (!RsaPss.verify(body, signature, senderKey)) {
            throw CryptoException("Signature invalide : le fichier a été modifié ou n'a pas été signé par ${header.senderName}")
        }
        if (header.recipientFp != Fingerprint.of(me)) {
            throw CryptoException("Ce partage n'est pas destiné à ta clé (destinataire : ${header.recipientFp})")
        }

        val metaPacket = try { readPacket(inp) } catch (e: IOException) { throw invalid() }
        val dataPacket = try { readPacket(inp) } catch (e: IOException) { throw invalid() }
        val metaBytes = Hybrid.decrypt(metaPacket, me)
        val data = Hybrid.decrypt(dataPacket, me)

        val meta = DataInputStream(ByteArrayInputStream(metaBytes))
        val name: String
        val declaredSize: Long
        try {
            name = meta.readUTF()
            declaredSize = meta.readLong()
        } catch (e: IOException) {
            throw invalid()
        }
        if (declaredSize != data.size.toLong()) throw CryptoException("Taille annoncée incohérente : partage refusé")

        return ShareContent(name, data, header.senderName, header.senderFp, header.shareId, header.createdAt)
    }

    // ------------------------------------------------------------------ format

    private class Header(
        val shareId: ByteArray,
        val createdAt: Long,
        val senderFp: String,
        val recipientFp: String,
        val senderName: String,
    )

    private fun readHeader(inp: DataInputStream): Header {
        if (inp.readInt() != MAGIC_SH || inp.readUnsignedByte() != 1) {
            throw CryptoException("Ce fichier n'est pas un partage CipherVault")
        }
        val id = ByteArray(16).also { inp.readFully(it) }
        return Header(id, inp.readLong(), inp.readUTF(), inp.readUTF(), inp.readUTF())
    }

    private fun writePacket(out: DataOutputStream, p: HybridPacket) {
        out.writeInt(p.seq)
        out.writeByte(p.size)
        out.writeInt(p.rsaKeys.size)
        out.write(p.rsaKeys)
        out.write(p.iv)
        out.write(p.tag)
        out.writeInt(p.ct.size)
        out.write(p.ct)
    }

    private fun readPacket(inp: DataInputStream): HybridPacket {
        val seq = inp.readInt()
        val size = inp.readUnsignedByte()
        val rsaLen = inp.readInt()
        if (rsaLen !in 1..1024) throw invalid()
        val rsaKeys = ByteArray(rsaLen).also { inp.readFully(it) }
        val iv = ByteArray(16).also { inp.readFully(it) }
        val tag = ByteArray(16).also { inp.readFully(it) }
        val ctLen = inp.readInt()
        if (ctLen !in 16..MAX_CT) throw invalid()
        val ct = ByteArray(ctLen).also { inp.readFully(it) }
        return HybridPacket(seq = seq, size = size, rsaKeys = rsaKeys, iv = iv, ct = ct, tag = tag)
    }
}

