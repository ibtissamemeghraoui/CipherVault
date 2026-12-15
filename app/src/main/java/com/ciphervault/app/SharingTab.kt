package com.ciphervault.app

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

@Composable
fun SharingTab(state: AppState, onExternalUi: (Boolean) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ctl = remember { ShareController(state, context) }

    var selectedContact by remember { mutableStateOf<String?>(null) }   // empreinte du contact choisi
    var selectedEntry by remember { mutableStateOf<String?>(null) }     // identifiant du fichier choisi
    var pendingShare by remember { mutableStateOf<Pair<Contact, VaultEntry>?>(null) }

    // ----- sélecteurs de fichiers du système -----
    val exportIdentity = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        onExternalUi(false)
        if (uri != null) state.launchSafe(scope) { ctl.exportIdentity(uri) }
    }
    val importIdentity = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        onExternalUi(false)
        if (uri != null) state.launchSafe(scope) { ctl.previewContact(uri) }
    }
    val saveShare = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        onExternalUi(false)
        val p = pendingShare
        pendingShare = null
        if (uri != null && p != null) state.launchSafe(scope) { ctl.writeShare(uri, p.first, p.second) }
    }
    val receiveShare = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        onExternalUi(false)
        if (uri != null) state.launchSafe(scope) { ctl.receive(uri) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // ============================================================ 1. Mon identité
        Section(
            "🪪  Mon identité",
            "Ton contact doit comparer ton empreinte (à voix haute, en personne ou par appel) avec celle qu'il voit à l'import.",
        ) {
            OutlinedTextField(
                value = ctl.displayName,
                onValueChange = { ctl.updateName(it) },
                label = { Text("Mon nom affiché") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                if (state.fingerprint.isEmpty()) "Empreinte : disponible après le premier déverrouillage."
                else "Empreinte : ${state.fingerprint}",
                style = MaterialTheme.typography.bodyMedium,
            )
            Button(
                enabled = !state.busy && state.unlocked,
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    onExternalUi(true)
                    exportIdentity.launch("${ctl.displayName.ifBlank { "moi" }}.cvpk")
                },
            ) { Text(if (state.unlocked) "📤 Exporter ma clé publique" else "Déverrouille le coffre d'abord") }
        }

        // ============================================================ 2. Mes contacts
        Section("👥  Mes contacts") {
            if (ctl.contacts.isEmpty()) {
                Text(
                    "Aucun contact. Importe la clé publique (.cvpk) d'une personne pour pouvoir lui envoyer des fichiers ou en recevoir d'elle.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            ctl.contacts.forEach { c ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(c.name, style = MaterialTheme.typography.titleSmall)
                        Text(
                            c.fingerprint,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    TextButton(
                        enabled = !state.busy,
                        onClick = {
                            if (selectedContact == c.fingerprint) selectedContact = null
                            ctl.removeContact(c)
                        },
                    ) { Text("Supprimer") }
                }
            }
            OutlinedButton(
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    onExternalUi(true)
                    importIdentity.launch(arrayOf("*/*"))
                },
            ) { Text("➕ Importer une clé publique") }
        }

        // ============================================================ 3. Envoyer
        Section("📤  Envoyer un fichier", "Chiffré pour une seule personne et signé avec ta clé.") {
            if (!state.unlocked) {
                Text("Déverrouille le coffre d'abord.", style = MaterialTheme.typography.bodyMedium)
            } else {
                Text("1. Destinataire", style = MaterialTheme.typography.titleSmall)
                if (ctl.contacts.isEmpty()) Text("Ajoute d'abord un contact.", style = MaterialTheme.typography.bodySmall)
                ctl.contacts.forEach { c ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = selectedContact == c.fingerprint, onClick = { selectedContact = c.fingerprint })
                        Text(c.name, style = MaterialTheme.typography.bodyMedium)
                    }
                }

                Text("2. Fichier du coffre", style = MaterialTheme.typography.titleSmall)
                if (state.entries.isEmpty()) Text("Ton coffre est vide.", style = MaterialTheme.typography.bodySmall)
                state.entries.forEach { e ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = selectedEntry == e.id, onClick = { selectedEntry = e.id })
                        Text(e.name, style = MaterialTheme.typography.bodyMedium)
                    }
                }

                Button(
                    enabled = !state.busy && selectedContact != null && selectedEntry != null,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val c = ctl.contacts.firstOrNull { it.fingerprint == selectedContact }
                        val e = state.entries.firstOrNull { it.id == selectedEntry }
                        if (c != null && e != null) {
                            pendingShare = c to e
                            onExternalUi(true)
                            saveShare.launch("${e.name}.cvshare")
                        }
                    },
                ) { Text("✍️ Créer le partage signé") }
            }
        }

        // ============================================================ 4. Recevoir
        Section(
            "📥  Recevoir un fichier",
            "La signature est vérifiée avec la clé de l'expéditeur (il doit être dans tes contacts). Un partage déjà reçu est refusé.",
        ) {
            Button(
                enabled = !state.busy && state.unlocked,
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    onExternalUi(true)
                    receiveShare.launch(arrayOf("*/*"))
                },
            ) { Text(if (state.unlocked) "Importer un partage reçu" else "Déverrouille le coffre d'abord") }
        }

        // ============================================================ 5. Démonstration
        Section("🧪  Test d'attaque", "Crée un partage pour toi-même, puis en modifie 1 bit : la signature doit le refuser.") {
            OutlinedButton(
                enabled = !state.busy && state.unlocked,
                modifier = Modifier.fillMaxWidth(),
                onClick = { state.launchSafe(scope) { ctl.attackDemo() } },
            ) { Text("Simuler un partage falsifié") }
        }
    }

    // ----- confirmation de l'ajout d'un contact : l'utilisateur doit comparer l'empreinte -----
    val pending = ctl.pendingContact
    if (pending != null) {
        AlertDialog(
            onDismissRequest = { ctl.cancelContact() },
            title = { Text("Ajouter ce contact ?") },
            text = {
                Text(
                    "Nom : ${pending.name}\nEmpreinte : ${pending.fingerprint}\n\n" +
                            "Compare cette empreinte avec celle que la personne te donne (appel, en personne). " +
                            "Si elle est différente, quelqu'un a pu remplacer la clé : refuse."
                )
            },
            confirmButton = { TextButton(onClick = { ctl.confirmContact() }) { Text("Les empreintes correspondent") } },
            dismissButton = { TextButton(onClick = { ctl.cancelContact() }) { Text("Refuser") } },
        )
    }
}

@Composable
private fun Section(title: String, hint: String? = null, content: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            if (hint != null) {
                Text(hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            content()
        }
    }
}

