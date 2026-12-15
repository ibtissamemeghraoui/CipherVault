package com.ciphervault.app

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import com.ciphervault.app.crypto.Shamir
import com.ciphervault.app.crypto.Share // si Share est dans Shamir : import com.ciphervault.app.crypto.Shamir.Share
import java.security.MessageDigest

private fun toHex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
private fun fromHex(s: String) =
    ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

private fun fingerprint(b: ByteArray) =
    toHex(MessageDigest.getInstance("SHA-256").digest(b)).take(16)

/** Carte « Parts de récupération » : découpe un secret en n parts, k suffisent pour le reconstruire. */
@Composable
fun ShamirCard() {
    var secret by remember { mutableStateOf("") }
    var n by remember { mutableStateOf("5") }
    var k by remember { mutableStateOf("3") }
    var parts by remember { mutableStateOf("") }
    var splitHash by remember { mutableStateOf("") }
    var input by remember { mutableStateOf("") }
    var result by remember { mutableStateOf("") }
    val clipboard = LocalClipboardManager.current

    Card(Modifier.fillMaxWidth().padding(8.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Parts de récupération (Shamir)", style = MaterialTheme.typography.titleMedium)
            Text(
                "Le secret est découpé en n parts. Avec k parts on le retrouve ; avec k-1 parts on n'apprend rien.",
                style = MaterialTheme.typography.bodySmall
            )
            OutlinedTextField(
                secret, { secret = it },
                label = { Text("Secret à protéger") },
                modifier = Modifier.fillMaxWidth()
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(n, { n = it }, label = { Text("n (parts)") }, modifier = Modifier.weight(1f))
                OutlinedTextField(k, { k = it }, label = { Text("k (seuil)") }, modifier = Modifier.weight(1f))
            }
            Button(onClick = {
                try {
                    val bytes = secret.toByteArray(Charsets.UTF_8)
                    val list = Shamir.split(bytes, n.trim().toInt(), k.trim().toInt())
                    parts = list.joinToString("\n") { "%02x-%s".format(it.x, toHex(it.y)) }
                    splitHash = fingerprint(bytes)
                    result = ""
                } catch (e: Exception) {
                    parts = "Erreur : ${e.message}"
                    splitHash = ""
                }
            }) { Text("Découper") }

            if (parts.isNotEmpty()) {
                if (splitHash.isNotEmpty()) Text("Empreinte SHA-256 du secret : $splitHash")
                SelectionContainer {
                    Text(parts, style = MaterialTheme.typography.bodySmall)
                }
                if (splitHash.isNotEmpty()) {
                    Button(onClick = {
                        clipboard.setText(AnnotatedString(parts))
                        result = "📋 Parts copiées : colle-les plus bas"
                    }) { Text("Copier les parts") }
                }
            }

            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                input, { input = it },
                label = { Text("Colle des parts (une par ligne)") },
                modifier = Modifier.fillMaxWidth()
            )
            Button(onClick = {
                input = clipboard.getText()?.text ?: ""
            }) { Text("Coller") }
            Button(onClick = {
                try {
                    val list = input.lines().map { it.trim() }.filter { it.contains("-") }.map {
                        val (x, y) = it.split("-")
                        Share(x.toInt(16), fromHex(y))
                    }
                    val bytes = Shamir.combine(list)
                    // combine() ne signale pas l'erreur quand il y a trop peu de parts : on compare l'empreinte.
                    val ok = splitHash.isNotEmpty() && fingerprint(bytes) == splitHash
                    result = if (ok) "✅ Secret reconstruit : " + String(bytes, Charsets.UTF_8).take(80)
                    else "⛔ Parts insuffisantes ou fausses : le secret n'est pas retrouvé"
                } catch (e: Exception) {
                    result = "Erreur : ${e.message}"
                }
            }) { Text("Reconstruire") }
            if (result.isNotEmpty()) Text(result)
        }
    }
}