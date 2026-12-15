package com.ciphervault.app.crypto

/**
 * Rotation de la clé RSA par « chiffrement en enveloppe ».
 * Le contenu (iv, ct, tag) ne change pas : seule l'enveloppe RSA qui protège les clés AES + CMAC est refaite.
 * Le tag CMAC couvre (en-tête + iv + ct), donc il reste valide après la rotation.
 */
object Rotation {
    fun rewrap(p: HybridPacket, oldPriv: RsaKey, newPub: RsaKey): HybridPacket {
        val keys = Rsa.oaepDecrypt(p.rsaKeys, oldPriv)          // clés AES + CMAC en clair, juste en mémoire
        return p.copy(rsaKeys = Rsa.oaepEncrypt(keys, newPub))
    }
}

