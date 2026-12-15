package com.ciphervault.app

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun VaultTab(state: AppState, onExternalUi: (Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var pendingExport by remember { mutableStateOf<VaultEntry?>(null) }
    var pendingDelete by remember { mutableStateOf<VaultEntry?>(null) }

    // sélecteur : choisir un fichier à chiffrer
    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        onExternalUi(false)
        if (uri != null) state.launchSafe(scope) { state.addFile(context, uri) }
    }

    // sélecteur : choisir où exporter le fichier déchiffré
    val saveFile = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        onExternalUi(false)
        val entry = pendingExport
        pendingExport = null
        if (uri != null && entry != null) state.launchSafe(scope) { state.exportFile(context, entry, uri) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!state.unlocked) {
            LockedCard(state, onUnlock = { state.unlock(context) }, onCreateKeys = { state.generateKeys(scope, context) })
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("🔓 Coffre déverrouillé", style = MaterialTheme.typography.titleMedium)
                Text(
                    "${state.entries.size} fichier(s)",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Button(
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    onExternalUi(true)
                    pickFile.launch(arrayOf("*/*"))
                },
            ) { Text("➕ Ajouter un fichier (max 10 Mo)") }

            if (state.entries.isEmpty()) {
                EmptyVaultCard()
            }

            state.entries.forEach { entry ->
                EntryCard(
                    entry = entry,
                    enabled = !state.busy,
                    onExport = {
                        pendingExport = entry
                        onExternalUi(true)
                        saveFile.launch(entry.name)
                    },
                    onDelete = { pendingDelete = entry },
                    onCorrupt = { state.corrupt(entry) },
                )
            }
        }
    }

    // confirmation avant de supprimer (évite un clic raté pendant la démonstration)
    val toDelete = pendingDelete
    if (toDelete != null) {
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text("Supprimer ce fichier ?") },
            text = { Text("« ${toDelete.name} » sera effacé définitivement du coffre.") },
            confirmButton = {
                TextButton(onClick = {
                    pendingDelete = null
                    state.deleteEntry(scope, toDelete)
                }) { Text("Supprimer") }
            },
            dismissButton = { TextButton(onClick = { pendingDelete = null }) { Text("Annuler") } },
        )
    }
}

@Composable
private fun LockedCard(state: AppState, onUnlock: () -> Unit, onCreateKeys: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("🔒", fontSize = 56.sp)
            if (state.keyExists) {
                Text("Coffre verrouillé", style = MaterialTheme.typography.headlineSmall)
                Text(
                    "Confirme ton identité avec ton empreinte ou le code de ton téléphone.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
                Button(onClick = onUnlock, enabled = !state.busy, modifier = Modifier.fillMaxWidth()) {
                    Text("🔑 Déverrouiller")
                }
            } else {
                Text("Bienvenue dans CipherVault", style = MaterialTheme.typography.headlineSmall)
                Text(
                    "Crée ta paire de clés RSA-2048. Elle sera chiffrée et protégée par l'Android Keystore et ton empreinte.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
                Button(onClick = onCreateKeys, enabled = !state.busy, modifier = Modifier.fillMaxWidth()) {
                    Text("✨ Créer mes clés")
                }
            }
        }
    }
}

@Composable
private fun EmptyVaultCard() {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text("🗄️", fontSize = 48.sp)
            Text("Ton coffre est vide", style = MaterialTheme.typography.titleMedium)
            Text(
                "Ajoute un document : il sera chiffré en AES (128, 192 ou 256 bits selon la rotation), " +
                        "authentifié par CMAC, et sa clé sera protégée par RSA-OAEP.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
private fun EntryCard(
    entry: VaultEntry,
    enabled: Boolean,
    onExport: () -> Unit,
    onDelete: () -> Unit,
    onCorrupt: () -> Unit,
) {
    // keyBits == 0 : les métadonnées n'ont pas pu être déchiffrées (fichier modifié ou illisible)
    val unreadable = entry.keyBits == 0

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (unreadable) MaterialTheme.colorScheme.errorContainer
            else MaterialTheme.colorScheme.surfaceVariant,
        ),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(if (unreadable) "⚠️" else iconFor(entry.name), fontSize = 24.sp)
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        entry.name,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        if (unreadable) "Fichier modifié ou illisible"
                        else "${formatSize(entry.size)} · ${formatDate(entry.addedAt)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (!unreadable) KeyBadge(entry.keyBits)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = onExport, enabled = enabled, modifier = Modifier.weight(1f)) { Text("Exporter") }
                TextButton(onClick = onDelete, enabled = enabled, modifier = Modifier.weight(1f)) { Text("Supprimer") }
                // « Corrompre » est un outil de démonstration : on le distingue par la couleur d'erreur
                TextButton(
                    onClick = onCorrupt,
                    enabled = enabled,
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.weight(1f),
                ) { Text("Corrompre") }
            }
        }
    }
}

/** Pastille de la taille de clé AES utilisée pour ce fichier (rotation 128 → 192 → 256). */
@Composable
private fun KeyBadge(bits: Int) {
    val accent = when (bits) {
        128 -> MaterialTheme.colorScheme.primary
        192 -> MaterialTheme.colorScheme.secondary
        256 -> Color(0xFFD97706)
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Surface(shape = RoundedCornerShape(50), color = accent.copy(alpha = 0.16f)) {
        Text(
            "AES-$bits",
            color = accent,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}

private fun iconFor(name: String): String = when (name.substringAfterLast('.', "").lowercase()) {
    "pdf" -> "📄"
    "jpg", "jpeg", "png", "webp", "gif", "heic" -> "🖼️"
    "mp4", "mov", "mkv", "avi" -> "🎞️"
    "mp3", "m4a", "wav", "ogg" -> "🎵"
    "doc", "docx", "txt", "odt", "md" -> "📝"
    "xls", "xlsx", "csv" -> "📊"
    "zip", "rar", "7z" -> "🗜️"
    else -> "📁"
}

private fun formatSize(bytes: Long): String = when {
    bytes < 1024 -> "$bytes o"
    bytes < 1024 * 1024 -> "%.1f Ko".format(bytes / 1024.0)
    else -> "%.2f Mo".format(bytes / (1024.0 * 1024.0))
}

private fun formatDate(ms: Long): String =
    SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.FRANCE).format(Date(ms))
