package app.pizzini.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.pizzini.android.R

/** The fresh install: the welcome screen, or one of the ways to bring an existing account here (a transfer, a link, a backup). */
@Composable
fun Onboarding(graph: app.pizzini.android.AppGraph) {
    var mode by rememberSaveable { mutableStateOf("welcome") }
    val removed = remember { graph.takeRemovedNotice() }
    when (mode) {
        "transfer" -> TransferFromOldPhoneScreen(graph, app.pizzini.ffi.SnapshotKindRecord.TRANSFER, onCancel = { mode = "welcome" })
        "link" -> TransferFromOldPhoneScreen(graph, app.pizzini.ffi.SnapshotKindRecord.LINKED_DEVICE, onCancel = { mode = "welcome" })
        "restore" -> RestoreFromBackupScreen(graph, onCancel = { mode = "welcome" })
        else -> OnboardingScreen(
            onStart = graph::createIdentity,
            onTransfer = { mode = "transfer" },
            onLink = { mode = "link" },
            onRestore = { mode = "restore" },
            removedNotice = removed,
        )
    }
}

/** First start. Mirrors the iOS onboarding: what Pizzini is, then the identity is made. No phone number, no account. */
@Composable
fun OnboardingScreen(
    onStart: () -> Unit,
    onTransfer: () -> Unit = {},
    onLink: () -> Unit = {},
    onRestore: () -> Unit = {},
    removedNotice: Boolean = false,
) {
    var working by rememberSaveable { mutableStateOf(false) }
    Column(
        Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing).verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(stringResource(R.string.welcome_to_pizzini_5f5f21), style = MaterialTheme.typography.headlineLarge, textAlign = TextAlign.Center)
        Spacer(Modifier.height(24.dp))
        for (line in listOf(
            R.string.no_phone_numbers_pair_with_qr_45aa53,
            R.string.end_to_end_encrypted_by_3afdc6,
            R.string.no_telemetry_no_analytics_no_cb734d,
        )) {
            Text(stringResource(line), style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center, modifier = Modifier.padding(vertical = 8.dp))
        }
        Spacer(Modifier.height(32.dp))
        if (working) {
            CircularProgressIndicator()
            Text(stringResource(R.string.preparing_identity_d1134b), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 12.dp))
        } else {
            Button(
                onClick = {
                    working = true
                    onStart()
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.get_started_61e8d4)) }
            // An account that lives somewhere else: move it here, link this device to it, or restore a backup of it.
            OutlinedButton(onClick = onTransfer, modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) { Text(stringResource(R.string.transfer_from_my_old_phone_d726c7)) }
            OutlinedButton(onClick = onLink, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.link_to_my_main_device_845686)) }
            OutlinedButton(onClick = onRestore, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.restore_from_backup_b89035)) }
            if (removedNotice) {
                Text(
                    stringResource(R.string.this_device_was_removed_from_2a0f9f),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.tertiary,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(top = 16.dp),
                )
            }
        }
    }
}
