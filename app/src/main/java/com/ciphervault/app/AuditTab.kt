package com.ciphervault.app

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.ciphervault.app.crypto.AuditRecord
import com.ciphervault.app.crypto.AuditResult
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun AuditTab(state: AppState) {
    var records by remember { mutableStateOf<List<AuditRecord>>(emptyList()) }
    var verdict by remember { mutableStateOf<AuditResult?>(null) }
    var tick by remember { mutableStateOf(0) }
    var confirmReset by remember { mutableStateOf(false) }

    // Recharge le journal à l'ouverture de l'onglet et après chaque action
    LaunchedEffect(tick, state.status) {
        records = state.audit.readRecords().first
        verdict = state.audit.verify()
    }

    val v = verdict
    val brokenAt = v?.brokenAt

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // --- verdict de la chaîne ---
        val ok = v?.ok == true
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = if (ok) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
                contentColor = if (ok) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer,
            ),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                when {
                    v == null -> Text("Vérification en cours...", style = MaterialTheme.typography.titleMedium)
                    ok -> {
                        Text("✅ Journal intègre", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "${v.checked} entrée(s) vérifiées : chaque ligne est liée à la précédente par AES-CMAC.",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                    brokenAt != null -> {
                        Text("⛔ Journal FALSIFIÉ", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "La chaîne est rompue à l'entrée n°${brokenAt + 1} : le journal a été modifié.",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                    else -> {
                        Text("⛔ Journal illisible", style = MaterialTheme.typography.titleMedium)
                        Text("Impossible de vérifier : clé d'audit ou fichier inaccessible.", style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { tick++ }, modifier = Modifier.weight(1f)) { Text("🔍 Vérifier") }
            OutlinedButton(
                enabled = records.size >= 2,
                onClick = {
                    state.audit.tamperForDemo()
                    tick++
                },
                modifier = Modifier.weight(1f),
            ) { Text("🧪 Falsifier (test)") }
        }

        OutlinedButton(
            modifier = Modifier.fillMaxWidth(),
            onClick = { confirmReset = true },
        ) { Text("🗑️ Nouveau journal (repart de zéro)") }

        Text(
            "Événements (les plus récents d'abord)",
            style = MaterialTheme.typography.titleMedium,
        )

        if (records.isEmpty()) {
            Text(
                "Aucun événement pour l'instant.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        val shown = records.asReversed().take(100)
        shown.forEach { r ->
            val broken = brokenAt != null && r.index >= brokenAt
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (broken) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surfaceVariant,
                ),
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        (if (broken) "⛔ " else iconForEvent(r.event) + " ") + r.event,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        "n°${r.index + 1} · " + SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.FRANCE).format(Date(r.time)),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Repartir d'un journal vide ?") },
            text = { Text("L'historique actuel sera effacé. À utiliser pour la démonstration, après le test de falsification.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmReset = false
                    state.audit.reset()
                    tick++
                }) { Text("Effacer") }
            },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("Annuler") } },
        )
    }
}

/** Une petite icône selon le type d'événement, pour repérer d'un coup d'œil ce qui s'est passé. */
private fun iconForEvent(event: String): String = when {
    "REFUSÉ" in event || "REJETÉ" in event || "ÉCHOUÉE" in event -> "⛔"
    event.startsWith("Coffre déverrouillé") -> "🔓"
    event.startsWith("Coffre reverrouillé") -> "🔒"
    event.startsWith("Coffre réinitialisé") -> "🗑️"
    event.startsWith("Déverrouillage") -> "🔑"
    event.startsWith("Clés créées") || event.startsWith("Clé publique") -> "🔑"
    event.startsWith("Rotation") -> "🔄"
    event.startsWith("Fichier ajouté") -> "➕"
    event.startsWith("Fichier exporté") -> "📤"
    event.startsWith("Fichier supprimé") -> "🗑️"
    event.startsWith("Contact") -> "👥"
    event.startsWith("Partage") || event.startsWith("Paquet") -> "🤝"
    event.startsWith("Test") -> "🧪"
    else -> "•"
}
