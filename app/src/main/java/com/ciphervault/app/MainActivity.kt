package com.ciphervault.app

import android.os.Bundle
import android.os.SystemClock
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.animation.Crossfade
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * true  = les captures d'écran et l'aperçu dans les applications récentes sont bloqués (FLAG_SECURE).
 * false = à utiliser pour enregistrer une vidéo de démonstration (sinon l'écran est noir).
 */
const val BLOCK_SCREENSHOTS = true

/** Délai sans toucher l'écran avant reverrouillage automatique (2 minutes : assez long pour une présentation). */
const val INACTIVITY_MS = 120_000L

class MainActivity : ComponentActivity() {

    // Augmente chaque fois que l'application quitte l'écran : sert à reverrouiller le coffre
    private val stopCount = mutableStateOf(0)

    // Vrai quand on ouvre le sélecteur de fichiers du système (l'appli quitte l'écran mais ne doit PAS se verrouiller)
    private var externalUiOpen = false

    // Dernier contact tactile (pour le verrouillage par inactivité)
    private var lastTouch = SystemClock.elapsedRealtime()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (BLOCK_SCREENSHOTS) {
            window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE,
            )
        }
        setContent {
            VaultTheme {
                AppRoot(
                    stopCount = stopCount.value,
                    idleMs = {
                        if (externalUiOpen) 0L else SystemClock.elapsedRealtime() - lastTouch
                    },
                    onExternalUi = { externalUiOpen = it },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        lastTouch = SystemClock.elapsedRealtime()
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        lastTouch = SystemClock.elapsedRealtime()
        return super.dispatchTouchEvent(ev)
    }

    override fun onStop() {
        super.onStop()
        if (!externalUiOpen) stopCount.value = stopCount.value + 1
    }
}

// ---------------------------------------------------------------- thème

private val DarkColors = darkColorScheme(
    primary = Color(0xFF38BDF8),
    onPrimary = Color(0xFF00334D),
    primaryContainer = Color(0xFF0C4A6E),
    onPrimaryContainer = Color(0xFFE0F2FE),
    secondary = Color(0xFF34D399),
    background = Color(0xFF0B1220),
    onBackground = Color(0xFFE5EDF7),
    surface = Color(0xFF0F172A),
    onSurface = Color(0xFFE5EDF7),
    surfaceVariant = Color(0xFF1B2740),
    onSurfaceVariant = Color(0xFFA9B8CF),
    error = Color(0xFFF87171),
    errorContainer = Color(0xFF450A0A),
    onErrorContainer = Color(0xFFFECACA),
    outline = Color(0xFF3B4A66),
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF0369A1),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE0F2FE),
    onPrimaryContainer = Color(0xFF0C4A6E),
    secondary = Color(0xFF047857),
    background = Color(0xFFF4F7FB),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE6ECF5),
    onSurfaceVariant = Color(0xFF475569),
    error = Color(0xFFB91C1C),
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF7F1D1D),
    outline = Color(0xFFCBD5E1),
)

@Composable
fun VaultTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkColors else LightColors,
        content = content,
    )
}

// ---------------------------------------------------------------- navigation

private class Tab(val emoji: String, val label: String)

private val TABS = listOf(
    Tab("🔐", "Coffre"),
    Tab("📤", "Partage"),
    Tab("🔬", "Démo"),
    Tab("🛡️", "Sécurité"),
    Tab("📜", "Journal"),
)

@Composable
fun AppRoot(stopCount: Int, idleMs: () -> Long, onExternalUi: (Boolean) -> Unit) {
    val context = LocalContext.current
    val state = remember { AppState(context) }
    val scope = rememberCoroutineScope()
    var tab by remember { mutableStateOf(0) }

    // Reverrouillage automatique quand l'application quitte l'écran
    LaunchedEffect(stopCount) {
        if (stopCount > 0) state.lock("Coffre reverrouillé (l'application a quitté l'écran).")
    }

    // Recharge la liste des fichiers dès que le coffre est déverrouillé
    LaunchedEffect(state.key) {
        state.refresh()
    }

    // Reverrouillage automatique après une période sans toucher l'écran
    LaunchedEffect(state.key) {
        if (state.key == null) return@LaunchedEffect
        while (true) {
            delay(5_000)
            if (idleMs() > INACTIVITY_MS) {
                state.lock("Coffre reverrouillé (inactivité).")
                break
            }
        }
    }

    Scaffold(
        bottomBar = {
            NavigationBar {
                TABS.forEachIndexed { index, t ->
                    NavigationBarItem(
                        selected = tab == index,
                        onClick = { tab = index },
                        icon = { Text(t.emoji) },
                        label = { Text(t.label) },
                    )
                }
            }
        },
    ) { inner ->
        Column(modifier = Modifier.padding(inner).fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, top = 12.dp, end = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text("CipherVault", style = MaterialTheme.typography.titleLarge)
                if (state.key != null) {
                    TextButton(
                        onClick = { scope.launch { state.lock("Coffre verrouillé manuellement.") } },
                    ) {
                        Text("🔒 Verrouiller")
                    }
                }
            }
            StatusBanner(state)
            // Barre de progression pendant les opérations longues (chiffrement, génération de clés...).
            // La hauteur est réservée pour que l'écran ne saute pas quand elle apparaît.
            Box(modifier = Modifier.fillMaxWidth().height(4.dp)) {
                if (state.busy) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            Box(modifier = Modifier.weight(1f)) {
                Crossfade(targetState = tab, label = "onglets") { current ->
                    when (current) {
                        0 -> VaultTab(state, onExternalUi)
                        1 -> SharingTab(state, onExternalUi)
                        2 -> LabTab(state)
                        3 -> SecurityTab(state)
                        else -> AuditTab(state)
                    }
                }
            }
        }
    }
}
