package app.pizzini.android.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.store.Unlock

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
            trial = graph.unlock,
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
    trial: Unlock? = null,
) {
    var working by rememberSaveable { mutableStateOf(false) }
    Column(
        Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)
            .verticalScroll(rememberScrollState()).padding(PizziniStyle.page),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Image(
            painterResource(R.drawable.ic_launcher_foreground),
            contentDescription = null,
            modifier = Modifier.size(88.dp).clip(RoundedCornerShape(20.dp)).background(Color.Black),
        )
        Spacer(Modifier.height(PizziniStyle.section))
        Text(
            stringResource(R.string.welcome_to_pizzini_5f5f21),
            style = PizziniStyle.heading,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() },
        )
        Spacer(Modifier.height(24.dp))
        for (line in listOf(
            R.string.no_phone_numbers_pair_with_qr_45aa53,
            R.string.end_to_end_encrypted_by_66d513,
            R.string.no_telemetry_no_analytics_no_ads_43e7a9,
        )) {
            Text(
                stringResource(line),
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.widthIn(max = 512.dp).fillMaxWidth().padding(vertical = PizziniStyle.small),
            )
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
                modifier = Modifier.widthIn(max = 512.dp).fillMaxWidth().heightIn(min = 52.dp),
            ) { Text(stringResource(if (trial?.sells == true) R.string.start_3_day_free_trial_626ce5 else R.string.get_started_61e8d4), textAlign = TextAlign.Center) }
            if (trial?.sells == true) TrialTerms(trial)
            // An account that lives somewhere else: move it here, link this device to it, or restore a backup of it.
            Spacer(Modifier.height(PizziniStyle.section))
            val option = Modifier.widthIn(max = 512.dp).fillMaxWidth().heightIn(min = PizziniStyle.target)
            FilledTonalButton(onClick = onTransfer, modifier = option) {
                Text(stringResource(R.string.transfer_from_my_old_phone_d726c7), textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(PizziniStyle.small))
            FilledTonalButton(onClick = onLink, modifier = option) {
                Text(stringResource(R.string.link_to_my_main_device_845686), textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(PizziniStyle.small))
            FilledTonalButton(onClick = onRestore, modifier = option) {
                Text(stringResource(R.string.restore_from_backup_b89035), textAlign = TextAlign.Center)
            }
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
