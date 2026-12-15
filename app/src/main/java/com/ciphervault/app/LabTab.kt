package com.ciphervault.app

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ciphervault.app.crypto.Hybrid
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Onglet « Démo » : une simulation qui déroule, étape par étape, le chiffrement, le déchiffrement et deux attaques
 * avec les VRAIES fonctions de l'application. Les valeurs affichées (IV, clés, texte chiffré, tag, tours d'AES)
 * sont celles du calcul en cours. Rien n'est enregistré dans le coffre.
 */
@Composable
fun LabTab(state: AppState) {
    val scope = rememberCoroutineScope()
    val scroll = rememberScrollState()
    var text by remember { mutableStateOf("Bonjour CipherVault : ceci est un message secret.") }
    var steps by remember { mutableStateOf<List<LabStep>>(emptyList()) }
    var shown by remember { mutableStateOf(0) }
    var running by remember { mutableStateOf(false) }
    var fast by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    // Compteur propre à la démo : chaque lancement utilise la taille de clé suivante (128 → 192 → 256)
    var labSeq by remember { mutableStateOf(state.messageCounter()) }

    // Fait défiler l'écran vers la nouvelle étape
    LaunchedEffect(shown) {
        if (shown > 0) {
            delay(80)
            scroll.animateScrollTo(scroll.maxValue)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("🔬  Simulation du chiffrement", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Tape un message et lance la simulation : chaque étape réelle de CipherVault s'affiche avec ses vraies valeurs " +
                            "(clés, IV, texte chiffré, tag CMAC, tours d'AES), puis le déchiffrement et deux attaques. " +
                            "Rien n'est enregistré dans le coffre.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        OutlinedTextField(
            value = text,
            onValueChange = { text = it.take(200) },
            label = { Text("Message à chiffrer") },
            enabled = !running,
            modifier = Modifier.fillMaxWidth(),
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Button(
                enabled = state.unlocked && !running && text.isNotBlank(),
                modifier = Modifier.weight(1f),
                onClick = {
                    val k = state.key
                    if (k != null) {
                        running = true
                        error = null
                        steps = emptyList()
                        shown = 0
                        val seq = labSeq
                        labSeq = seq + 1
                        val message = text.toByteArray(Charsets.UTF_8)
                        scope.launch {
                            try {
                                val result = withContext(Dispatchers.Default) { LabEngine.run(message, k, seq) }
                                steps = result
                                for (i in 1..result.size) {
                                    shown = i
                                    delay(if (fast) 250L else 1000L)
                                }
                                val ok = result.none { it.kind == LabKind.FAIL }
                                state.audit.log(
                                    "Simulation du chiffrement : message n°$seq, AES-${Hybrid.expectedSize(seq) * 8}, " +
                                            if (ok) "toutes les vérifications réussies" else "ÉCHEC d'une vérification"
                                )
                            } catch (e: Exception) {
                                error = e.message ?: e.toString()
                            } finally {
                                running = false
                            }
                        }
                    }
                },
            ) { Text(if (state.unlocked) "▶ Lancer la simulation" else "Déverrouille le coffre d'abord") }

            TextButton(enabled = !running, onClick = { fast = !fast }) {
                Text(if (fast) "⏩ Rapide" else "🐢 Lent")
            }
        }

        if (running) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }
        if (steps.isNotEmpty()) {
            Text(
                "Étape ${shown.coerceAtLeast(1)} sur ${steps.size}",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        steps.take(shown).forEach { StepCard(it) }

        val finished = steps.isNotEmpty() && shown == steps.size && !running
        if (finished) {
            val ok = steps.none { it.kind == LabKind.FAIL }
            val attacks = steps.count { it.kind == LabKind.BLOCKED }
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (ok) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
                    contentColor = if (ok) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                ),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        if (ok) "✅ Toutes les vérifications ont réussi" else "⛔ Une vérification a échoué",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        if (ok) "Le message a été chiffré, authentifié, déchiffré à l'identique (SHA-256 égaux), " +
                                "et $attacks attaque(s) ont été refusées. Relance pour voir la clé suivante (la taille tourne 128 → 192 → 256)."
                        else "Regarde l'étape marquée ⛔ ci-dessus.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
        }

        val err = error
        if (err != null) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
            ) {
                Text(
                    "⛔ La simulation a échoué : $err",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.padding(16.dp),
                )
            }
        }
    }
}

@Composable
private fun StepCard(step: LabStep) {
    var expanded by remember { mutableStateOf(false) }
    val dark = isSystemInDarkTheme()
    val icon: String
    val container: Color
    when (step.kind) {
        LabKind.INFO -> {
            icon = "ℹ️"
            container = MaterialTheme.colorScheme.surfaceVariant
        }
        LabKind.OK -> {
            icon = "✅"
            container = if (dark) Color(0xFF064E3B) else Color(0xFFD1FAE5)
        }
        LabKind.BLOCKED -> {
            icon = "🛡️"
            container = MaterialTheme.colorScheme.primaryContainer
        }
        LabKind.FAIL -> {
            icon = "⛔"
            container = MaterialTheme.colorScheme.errorContainer
        }
    }
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(),
        colors = CardDefaults.cardColors(containerColor = container),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("$icon  ${step.title}", style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                if (step.millis > 0) {
                    Text("${step.millis} ms", style = MaterialTheme.typography.labelMedium)
                }
            }
            Text(step.detail, style = MaterialTheme.typography.bodyMedium)

            val mono = step.mono
            if (mono != null) {
                val lines = mono.lines()
                val long = lines.size > 6
                Surface(shape = RoundedCornerShape(8.dp), color = MaterialTheme.colorScheme.surface) {
                    Text(
                        if (long && !expanded) lines.take(6).joinToString("\n") + "\n…" else mono,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(8.dp),
                    )
                }
                if (long) {
                    TextButton(onClick = { expanded = !expanded }) {
                        Text(if (expanded) "Réduire" else "Voir les ${lines.size} lignes")
                    }
                }
            }
        }
    }
}
