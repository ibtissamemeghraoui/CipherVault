package com.ciphervault.app

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ciphervault.app.crypto.Hybrid
import com.ciphervault.app.crypto.KeyVault
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// ---------------------------------------------------------------- bandeau de statut

@Composable
fun StatusBanner(state: AppState) {
    if (state.status.isEmpty()) return
    val dark = isSystemInDarkTheme()
    val container: Color
    val content: Color
    val icon: String
    when (state.level) {
        Level.INFO -> {
            container = MaterialTheme.colorScheme.primaryContainer
            content = MaterialTheme.colorScheme.onPrimaryContainer
            icon = "ℹ️"
        }
        Level.OK -> {
            container = if (dark) Color(0xFF064E3B) else Color(0xFFD1FAE5)
            content = if (dark) Color(0xFFA7F3D0) else Color(0xFF064E3B)
            icon = "✅"
        }
        Level.ERROR -> {
            container = MaterialTheme.colorScheme.errorContainer
            content = MaterialTheme.colorScheme.onErrorContainer
            icon = "⛔"
        }
    }
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .animateContentSize(),
        colors = CardDefaults.cardColors(containerColor = container, contentColor = content),
    ) {
        Row(
            modifier = Modifier.padding(start = 12.dp, top = 12.dp, bottom = 12.dp, end = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Text(icon)
            Text(state.status, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
            // Croix pour fermer le message (utile pendant une présentation pour garder l'écran propre)
            Text(
                "✕",
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier
                    .clickable { state.status = "" }
                    .padding(horizontal = 10.dp, vertical = 2.dp),
            )
        }
    }
}

// ---------------------------------------------------------------- briques d'interface

@Composable
private fun ComingSoon(emoji: String, title: String, body: String) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("$emoji  $title", style = MaterialTheme.typography.titleMedium)
            Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("Bientôt disponible", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
        }
    }
}

/** En-tête : l'état du coffre en un coup d'œil. */
@Composable
private fun SummaryCard(state: AppState) {
    val unlocked = state.unlocked
    val icon = if (unlocked) "🔓" else if (state.keyExists) "🔒" else "🔑"
    val title = when {
        unlocked -> "Coffre déverrouillé"
        state.keyExists -> "Coffre verrouillé"
        else -> "Aucune clé créée"
    }
    val subtitle = when {
        unlocked -> "${state.entries.size} fichier(s) protégé(s)"
        state.keyExists -> "Déverrouille-le dans l'onglet Coffre pour accéder à tes fichiers."
        else -> "Crée tes clés dans l'onglet Coffre pour commencer."
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (unlocked) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
            contentColor = if (unlocked) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurface,
        ),
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(icon, fontSize = 40.sp)
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(subtitle, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun CheckLine(ok: Boolean, text: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.Top) {
        Text(if (ok) "✅" else "⚪")
        Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** Les protections réellement en place dans l'application. */
@Composable
private fun ProtectionCard() {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("🛡️  Protections actives", style = MaterialTheme.typography.titleMedium)
            CheckLine(true, "Clé privée RSA chiffrée par une clé AES-256 de l'Android Keystore (non exportable).")
            CheckLine(true, "Empreinte ou code exigé pour l'utiliser (valable ${KeyVault.AUTH_SECONDS} s).")
            CheckLine(true, "Reverrouillage automatique à la sortie de l'application et après ${INACTIVITY_MS / 1000} s sans toucher l'écran.")
            CheckLine(
                BLOCK_SCREENSHOTS,
                if (BLOCK_SCREENSHOTS) "Captures d'écran bloquées." else "Captures d'écran autorisées (mode démonstration).",
            )
            CheckLine(true, "Journal d'activité protégé par une chaîne AES-CMAC.")
        }
    }
}

/** Identité : l'empreinte à lire à voix haute (le texte est sélectionnable pour être copié). */
@Composable
private fun IdentityCard(state: AppState) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("🪪  Identité cryptographique", style = MaterialTheme.typography.titleMedium)
            if (state.fingerprint.isEmpty()) {
                Text(
                    "Empreinte : disponible après le premier déverrouillage.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                Text("Empreinte de ta clé publique", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                SelectionContainer {
                    Text(
                        state.fingerprint,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        fontSize = 20.sp,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                val date = if (state.keyCreatedAt > 0) {
                    SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.FRANCE).format(Date(state.keyCreatedAt))
                } else {
                    "date inconnue"
                }
                Text("RSA-2048 · créée le $date", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    "Lis cette empreinte à voix haute à tes contacts : c'est elle qui prouve que ta clé n'a pas été remplacée.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun BitsPill(bits: Int, isNext: Boolean) {
    val accent = when (bits) {
        128 -> MaterialTheme.colorScheme.primary
        192 -> MaterialTheme.colorScheme.secondary
        else -> Color(0xFFD97706)
    }
    Surface(
        shape = RoundedCornerShape(50),
        color = accent.copy(alpha = if (isNext) 0.30f else 0.10f),
        border = if (isNext) BorderStroke(2.dp, accent) else null,
    ) {
        Text(
            "AES-$bits",
            color = accent,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = if (isNext) FontWeight.Bold else FontWeight.Normal,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
        )
    }
}

/** Rotation 128 → 192 → 256 : la prochaine taille de clé est entourée. */
@Composable
private fun RotationCard(counter: Int, nextBits: Int) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("🔁  Rotation 128 → 192 → 256", style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                BitsPill(128, nextBits == 128)
                Text("→", color = MaterialTheme.colorScheme.onSurfaceVariant)
                BitsPill(192, nextBits == 192)
                Text("→", color = MaterialTheme.colorScheme.onSurfaceVariant)
                BitsPill(256, nextBits == 256)
            }
            Text(
                "Paquets chiffrés jusqu'ici : $counter. Le prochain utilisera AES-$nextBits (entouré ci-dessus).",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

// ---------------------------------------------------------------- onglet Sécurité

@Composable
fun SecurityTab(state: AppState) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var confirmReset by remember { mutableStateOf(false) }
    val counter = remember(state.entries) { state.messageCounter() }
    val nextBits = Hybrid.expectedSize(counter) * 8

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SummaryCard(state)
        ProtectionCard()
        IdentityCard(state)
        RotationCard(counter, nextBits)

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("🔄  Rotation des clés", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Génère une nouvelle paire RSA et re-protège tous tes fichiers avec elle. " +
                            "Le contenu chiffré n'est pas modifié : seules les enveloppes de clés sont refaites. " +
                            "L'ancienne clé ne fonctionne plus ensuite.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Button(
                    enabled = !state.busy && state.unlocked,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { state.rotateKeys(scope, context) },
                ) { Text(if (state.unlocked) "Lancer la rotation" else "Déverrouille le coffre d'abord") }
            }
        }

        // Parts de récupération (Shamir) et coffre à double fond : accessibles seulement coffre déverrouillé
        if (state.unlocked) {
            ShamirCard()
            DualVaultCard()
        } else {
            ComingSoon(
                "🧩", "Parts de récupération et double fond",
                "Déverrouille le coffre pour accéder à ces fonctions.",
            )
        }

        OutlinedButton(
            enabled = !state.busy && (state.keyExists || state.unlocked || state.entries.isNotEmpty()),
            modifier = Modifier.fillMaxWidth(),
            onClick = { confirmReset = true },
        ) { Text("⚠️ Réinitialiser le coffre", color = MaterialTheme.colorScheme.error) }
    }

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Tout effacer ?") },
            text = { Text("Les clés et tous les fichiers du coffre seront supprimés définitivement.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmReset = false
                    state.resetAll()
                }) { Text("Effacer") }
            },
            dismissButton = {
                TextButton(onClick = { confirmReset = false }) { Text("Annuler") }
            },
        )
    }
}

// ---------------------------------------------------------------- onglet à venir

@Composable
fun ShareTab() {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        ComingSoon(
            "📤", "Partage signé entre téléphones",
            "Envoie un fichier chiffré pour une seule personne et signé avec ta clé : elle peut vérifier qu'il vient bien de toi.",
        )
        ComingSoon("🔑", "Mes contacts", "Importer la clé publique d'un ami et vérifier son empreinte avant de lui envoyer des fichiers.")
    }
}