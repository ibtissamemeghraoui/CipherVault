package com.ciphervault.app

import com.ciphervault.app.crypto.AesKey
import com.ciphervault.app.crypto.Cbc
import com.ciphervault.app.crypto.Cmac
import com.ciphervault.app.crypto.CryptoException
import com.ciphervault.app.crypto.Hybrid
import com.ciphervault.app.crypto.RsaKey
import com.ciphervault.app.crypto.Rsa
import com.ciphervault.app.crypto.toHex
import com.ciphervault.app.crypto.xorBytes
import java.security.MessageDigest

/** INFO = explication, OK = vérification réussie, BLOCKED = attaque refusée (c'est ce qu'on veut), FAIL = problème. */
enum class LabKind { INFO, OK, BLOCKED, FAIL }

/** Une étape de la simulation : titre, explication, durée et (si utile) les vraies valeurs en hexadécimal. */
class LabStep(
    val title: String,
    val kind: LabKind,
    val detail: String,
    val millis: Long = 0L,
    val mono: String? = null,
)

/**
 * Moteur de la simulation : rejoue, avec les VRAIES fonctions de CipherVault, chaque étape du chiffrement hybride,
 * du déchiffrement et de deux attaques, et renvoie les valeurs intermédiaires pour les afficher.
 * Rien n'est enregistré dans le coffre.
 */
object LabEngine {

    private fun hex(b: ByteArray, max: Int = 32): String {
        val shown = b.copyOf(minOf(b.size, max)).toHex().chunked(2).joinToString(" ")
        return if (b.size > max) "$shown …" else shown
    }

    private inline fun <T> timed(block: () -> T): Pair<T, Long> {
        val t0 = System.nanoTime()
        val r = block()
        return r to (System.nanoTime() - t0) / 1_000_000
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** `me` = ta paire de clés RSA (déverrouillée), `seq` = numéro du message (donne la taille de clé AES). */
    fun run(message: ByteArray, me: RsaKey, seq: Int): List<LabStep> {
        val steps = ArrayList<LabStep>()
        val pub = me.publicOnly()

        // 1 · message
        val digest = sha256(message)
        steps += LabStep(
            "1 · Message à protéger", LabKind.INFO,
            "${message.size} octet(s). Son empreinte SHA-256 servira à prouver, à la fin, que rien n'a changé.",
            0,
            "SHA-256 : ${digest.toHex()}\nOctets : ${hex(message)}",
        )

        // 2 · rotation
        val size = Hybrid.expectedSize(seq)
        steps += LabStep(
            "2 · Rotation de la taille de clé", LabKind.INFO,
            "Message n°$seq : clé AES de ${size * 8} bits. La taille tourne 128 → 192 → 256 à chaque message.",
        )

        // 3 · chiffrement hybride
        val (packet, t3) = timed { Hybrid.encrypt(message, pub, seq) }
        steps += LabStep(
            "3 · Chiffrement hybride", LabKind.OK,
            "AES-CBC chiffre le message, AES-CMAC l'authentifie, RSA-OAEP protège les deux clés AES avec ta clé publique.",
            t3,
            "IV (${packet.iv.size} o) : ${hex(packet.iv)}\n" +
                    "Texte chiffré (${packet.ct.size} o) : ${hex(packet.ct)}\n" +
                    "Tag CMAC (${packet.tag.size} o) : ${hex(packet.tag)}\n" +
                    "Enveloppe RSA (${packet.rsaKeys.size} o) : ${hex(packet.rsaKeys, 24)}",
        )

        // 4 · clair contre chiffré
        val firstPlain = Cbc.pad(message).copyOf(16)
        steps += LabStep(
            "4 · Clair contre chiffré", LabKind.OK,
            "Le premier bloc de 16 octets avant et après chiffrement : aucun lien visible.",
            0,
            "Clair   : ${hex(firstPlain)}\nChiffré : ${hex(packet.ct.copyOf(16))}",
        )

        // 5 · ouverture de l'enveloppe RSA
        val (keys, t5) = timed { Rsa.oaepDecrypt(packet.rsaKeys, me) }
        val aesBytes = keys.copyOfRange(0, size)
        val cmacBytes = keys.copyOfRange(size, keys.size)
        steps += LabStep(
            "5 · Ouverture de l'enveloppe RSA", LabKind.OK,
            "Ta clé privée retrouve les deux clés secrètes de ce message. Elles ne sont affichées que pour la démonstration : " +
                    "l'application ne les garde jamais.",
            t5,
            "Clé AES-${size * 8} : ${aesBytes.toHex()}\nClé CMAC      : ${cmacBytes.toHex()}",
        )

        // 6 · AES tour par tour
        val trace = ArrayList<String>()
        val aes = AesKey(aesBytes)
        val firstCipher = aes.encryptBlock(xorBytes(firstPlain, packet.iv), trace)
        val sameBlock = firstCipher.contentEquals(packet.ct.copyOf(16))
        steps += LabStep(
            "6 · AES tour par tour (FIPS-197)",
            if (sameBlock) LabKind.OK else LabKind.FAIL,
            "Bloc 1 = clair XOR IV, puis ${aes.nr} tours (SubBytes, ShiftRows, MixColumns, clé de tour). " +
                    if (sameBlock) "Résultat identique au premier bloc du paquet ✓" else "Résultat DIFFÉRENT du paquet ✗",
            0,
            trace.joinToString("\n"),
        )

        // 7 · CMAC recalculé
        val (tag, t7) = timed { Cmac.compute(Hybrid.header(packet.seq, packet.size) + packet.iv + packet.ct, AesKey(cmacBytes)) }
        val tagOk = Cmac.verify(tag, packet.tag)
        steps += LabStep(
            "7 · Étiquette d'authenticité AES-CMAC",
            if (tagOk) LabKind.OK else LabKind.FAIL,
            "Recalculée de zéro sur l'en-tête, l'IV et tout le texte chiffré : " +
                    if (tagOk) "identique au tag du paquet ✓" else "différente ✗",
            t7,
            "Tag recalculé : ${hex(tag)}\nTag du paquet  : ${hex(packet.tag)}",
        )

        // 8 · déchiffrement complet (vraie fonction de l'application)
        val (plain, t8) = timed { Hybrid.decrypt(packet, me) }
        steps += LabStep(
            "8 · Déchiffrement complet", LabKind.OK,
            "RSA-OAEP, puis vérification du CMAC AVANT tout déchiffrement, puis AES-CBC et retrait du bourrage.",
            t8,
            "Texte récupéré : ${plain.toString(Charsets.UTF_8)}",
        )

        // 9 · intégrité
        val digest2 = sha256(plain)
        val same = MessageDigest.isEqual(digest, digest2)
        steps += LabStep(
            "9 · Intégrité prouvée", if (same) LabKind.OK else LabKind.FAIL,
            "SHA-256 du texte récupéré " + if (same) "= SHA-256 du message d'origine ✓ : pas un seul bit n'a changé." else "≠ message d'origine ✗",
            0,
            "Avant : ${digest.toHex()}\nAprès : ${digest2.toHex()}",
        )

        // 10 · attaque sur le texte chiffré
        val badCt = packet.copy(ct = packet.ct.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
        val (refused1, t10) = timed {
            try { Hybrid.decrypt(badCt, me); null } catch (e: CryptoException) { e.message }
        }
        steps += LabStep(
            "10 · Attaque : 1 bit du texte chiffré modifié",
            if (refused1 != null) LabKind.BLOCKED else LabKind.FAIL,
            if (refused1 != null) "Refusé par AES-CMAC avant tout déchiffrement 🛡️" else "L'attaque n'a PAS été détectée ✗",
            t10,
            "Réponse de l'application : ${refused1 ?: "(aucune erreur)"}",
        )

        // 11 · attaque sur l'enveloppe RSA
        val badEnv = packet.copy(rsaKeys = packet.rsaKeys.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() })
        val (refused2, t11) = timed {
            try { Hybrid.decrypt(badEnv, me); null } catch (e: CryptoException) { e.message }
        }
        steps += LabStep(
            "11 · Attaque : 1 bit de l'enveloppe RSA modifié",
            if (refused2 != null) LabKind.BLOCKED else LabKind.FAIL,
            if (refused2 != null) "Refusé par RSA-OAEP : les clés ne peuvent pas être récupérées 🛡️" else "L'attaque n'a PAS été détectée ✗",
            t11,
            "Réponse de l'application : ${refused2 ?: "(aucune erreur)"}",
        )

        return steps
    }
}
