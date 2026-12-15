package com.ciphervault.app

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Coffre à double fond : deux mots de passe, deux contenus.
 *
 * - Deux fichiers de même taille (slot0.bin, slot1.bin). Lequel est le « vrai » est tiré au hasard.
 * - Chaque fichier = sel (16) + IV (12) + AES-GCM(texte rempli jusqu'à une taille fixe).
 * - Un mot de passe ouvre UN des deux fichiers (celui dont le tag GCM est valide).
 *   Sous contrainte, on donne le mot de passe « leurre » : on voit un contenu crédible.
 *   Rien dans les fichiers ne dit lequel est le leurre.
 *
 * Limite à annoncer au jury : ce module utilise PBKDF2 et AES-GCM de Java (javax.crypto),
 * pas ton AES fait main. Il ne cache pas l'existence de l'app ni la taille totale des données.
 */
object DualVault {
    private const val PLAIN_SIZE = 4096          // taille fixe du contenu (4 octets de longueur + texte + remplissage)
    private const val SALT = 16
    private const val IV = 12
    private const val TAG_BITS = 128
    private const val ITERATIONS = 120_000
    private val rnd = SecureRandom()

    const val MAX_TEXT = PLAIN_SIZE - 4

    private fun file(ctx: Context, i: Int) = File(ctx.filesDir, "slot$i.bin")

    fun exists(ctx: Context) = file(ctx, 0).exists() && file(ctx, 1).exists()

    private fun key(pass: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(pass.toCharArray(), salt, ITERATIONS, 256)
        val raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        spec.clearPassword()
        return SecretKeySpec(raw, "AES")
    }

    private fun seal(pass: String, text: String): ByteArray {
        val bytes = text.toByteArray(Charsets.UTF_8)
        require(bytes.size <= MAX_TEXT) { "Texte trop long (max $MAX_TEXT octets)" }
        val plain = ByteArray(PLAIN_SIZE).also { rnd.nextBytes(it) }  // remplissage aléatoire
        plain[0] = (bytes.size ushr 24).toByte()
        plain[1] = (bytes.size ushr 16).toByte()
        plain[2] = (bytes.size ushr 8).toByte()
        plain[3] = bytes.size.toByte()
        System.arraycopy(bytes, 0, plain, 4, bytes.size)

        val salt = ByteArray(SALT).also { rnd.nextBytes(it) }
        val iv = ByteArray(IV).also { rnd.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key(pass, salt), GCMParameterSpec(TAG_BITS, iv))
        return salt + iv + c.doFinal(plain)
    }

    private fun unseal(pass: String, data: ByteArray): String? {
        if (data.size != SALT + IV + PLAIN_SIZE + TAG_BITS / 8) return null
        return try {
            val salt = data.copyOfRange(0, SALT)
            val iv = data.copyOfRange(SALT, SALT + IV)
            val ct = data.copyOfRange(SALT + IV, data.size)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(pass, salt), GCMParameterSpec(TAG_BITS, iv))
            val plain = c.doFinal(ct)
            val len = ((plain[0].toInt() and 0xFF) shl 24) or ((plain[1].toInt() and 0xFF) shl 16) or
                ((plain[2].toInt() and 0xFF) shl 8) or (plain[3].toInt() and 0xFF)
            if (len < 0 || len > MAX_TEXT) null else String(plain, 4, len, Charsets.UTF_8)
        } catch (e: Exception) {
            null // mauvais mot de passe : tag GCM invalide
        }
    }

    /** Crée les deux coffres. L'emplacement du vrai coffre est tiré au hasard. */
    fun create(ctx: Context, decoyPass: String, decoyText: String, realPass: String, realText: String) {
        require(decoyPass.isNotEmpty() && realPass.isNotEmpty()) { "Mots de passe vides" }
        require(decoyPass != realPass) { "Les deux mots de passe doivent être différents" }
        val realSlot = if (rnd.nextBoolean()) 0 else 1
        val sealedReal = seal(realPass, realText)
        val sealedDecoy = seal(decoyPass, decoyText)
        file(ctx, realSlot).writeBytes(sealedReal)
        file(ctx, 1 - realSlot).writeBytes(sealedDecoy)
    }

    /** Renvoie (numéro du fichier, contenu) si le mot de passe ouvre l'un des deux coffres, sinon null. */
    fun open(ctx: Context, pass: String): Pair<Int, String>? {
        for (i in 0..1) {
            val f = file(ctx, i)
            if (!f.exists()) continue
            val text = unseal(pass, f.readBytes())
            if (text != null) return i to text
        }
        return null
    }

    /** Réécrit le coffre ouvert avec ce mot de passe. */
    fun save(ctx: Context, pass: String, text: String): Boolean {
        val opened = open(ctx, pass) ?: return false
        file(ctx, opened.first).writeBytes(seal(pass, text))
        return true
    }

    fun wipe(ctx: Context) {
        for (i in 0..1) file(ctx, i).delete()
    }
}

/** Carte à poser dans l'onglet Sécurité, à la place de « Coffre à double fond — Bientôt disponible ». */
@Composable
fun DualVaultCard() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()

    var exists by remember { mutableStateOf(DualVault.exists(ctx)) }
    var decoyPass by remember { mutableStateOf("") }
    var decoyText by remember { mutableStateOf("Liste de courses : lait, pain, œufs") }
    var realPass by remember { mutableStateOf("") }
    var realText by remember { mutableStateOf("") }

    var openPass by remember { mutableStateOf("") }
    var openedPass by remember { mutableStateOf<String?>(null) }
    var content by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }

    Card(Modifier.fillMaxWidth().padding(8.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Coffre à double fond", style = MaterialTheme.typography.titleMedium)
            Text(
                "Deux mots de passe, deux contenus. Rien dans les fichiers ne dit lequel est le leurre.",
                style = MaterialTheme.typography.bodySmall
            )

            if (!exists) {
                OutlinedTextField(decoyPass, { decoyPass = it }, label = { Text("Mot de passe leurre") },
                    visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
                OutlinedTextField(decoyText, { decoyText = it }, label = { Text("Contenu du leurre") },
                    modifier = Modifier.fillMaxWidth())
                OutlinedTextField(realPass, { realPass = it }, label = { Text("Mot de passe réel") },
                    visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
                OutlinedTextField(realText, { realText = it }, label = { Text("Contenu réel (secret)") },
                    modifier = Modifier.fillMaxWidth())
                Button(enabled = !busy, onClick = {
                    busy = true; status = "Création en cours…"
                    scope.launch {
                        val msg = withContext(Dispatchers.Default) {
                            try {
                                DualVault.create(ctx, decoyPass, decoyText, realPass, realText)
                                null
                            } catch (e: Exception) { e.message ?: "Erreur" }
                        }
                        if (msg == null) { exists = true; status = "✅ Deux coffres créés"; realPass = ""; decoyPass = "" }
                        else status = "⛔ $msg"
                        busy = false
                    }
                }) { Text("Créer les deux coffres") }
            } else {
                OutlinedTextField(openPass, { openPass = it }, label = { Text("Mot de passe") },
                    visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
                Button(enabled = !busy, onClick = {
                    busy = true; status = "Dérivation de la clé (PBKDF2)…"
                    scope.launch {
                        val r = withContext(Dispatchers.Default) { DualVault.open(ctx, openPass) }
                        if (r == null) { content = ""; openedPass = null; status = "⛔ Mot de passe incorrect" }
                        else { content = r.second; openedPass = openPass; status = "✅ Coffre ouvert" }
                        busy = false
                    }
                }) { Text("Ouvrir") }

                if (openedPass != null) {
                    OutlinedTextField(content, { content = it }, label = { Text("Contenu") },
                        modifier = Modifier.fillMaxWidth())
                    Button(enabled = !busy, onClick = {
                        val p = openedPass ?: return@Button
                        busy = true
                        scope.launch {
                            val ok = withContext(Dispatchers.Default) {
                                try { DualVault.save(ctx, p, content) } catch (e: Exception) { false }
                            }
                            status = if (ok) "✅ Enregistré" else "⛔ Échec de l'enregistrement"
                            busy = false
                        }
                    }) { Text("Enregistrer") }
                }

                Spacer(Modifier.height(4.dp))
                Button(enabled = !busy, onClick = {
                    DualVault.wipe(ctx); exists = false; openedPass = null; content = ""; openPass = ""
                    status = "Coffres supprimés (réinitialisation de la démo)"
                }) { Text("Réinitialiser la démo") }
            }
            if (status.isNotEmpty()) Text(status)
        }
    }
}
