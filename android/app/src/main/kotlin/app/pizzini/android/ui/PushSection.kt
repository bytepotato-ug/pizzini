package app.pizzini.android.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import app.pizzini.android.AppGraph
import app.pizzini.android.R
import app.pizzini.android.lock.permitsSettingChange
import app.pizzini.android.push.PushStatus

/**
 * The "Push notifications" section of Settings: UnifiedPush through a distributor app (docs/ANDROID.md 4.3). It shows what is
 * installed and what the choice means; the app itself talks to no push server (the distributor does, and the relays reach it).
 * The address of UnifiedPush is plain text on purpose: nothing here opens the network.
 */
@Composable
fun PushSection(graph: AppGraph) {
    val context = LocalContext.current
    val controller by graph.push.collectAsState()
    val c = controller ?: return
    val ui by c.ui.collectAsState()
    LaunchedEffect(Unit) { graph.refreshPush() }

    val confirmDevice = rememberDeviceConfirm()
    val chooseReason = stringResource(R.string.confirm_it_is_you_before_the_005afe)
    val couldNotConfirm = stringResource(R.string.could_not_confirm_it_is_you_58874e)
    var confirmError by remember { mutableStateOf<String?>(null) }

    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { graph.setPushEnabled(true) }

    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            val switchLabel = stringResource(R.string.use_push_notifications_d7111d)
            Text(switchLabel, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f).padding(end = 12.dp))
            Switch(
                modifier = Modifier.semantics { contentDescription = switchLabel },
                checked = ui.status != PushStatus.OFF,
                onCheckedChange = { on ->
                    val needs = on && Build.VERSION.SDK_INT >= 33 &&
                        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                    if (needs) permission.launch(Manifest.permission.POST_NOTIFICATIONS) else graph.setPushEnabled(on)
                },
            )
        }
        Text(stringResource(R.string.wakes_pizzini_when_a_message_is_c6b6e9), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))

        NotificationHint(wanted = ui.status != PushStatus.OFF)

        if (ui.status != PushStatus.OFF) {
            val chosen = ui.distributors.firstOrNull { it.pkg == ui.chosen }
            chosen?.let {
                Text(stringResource(R.string.distributor_8ab054, it.label), style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 12.dp))
                Text(it.pkg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            val line = when (ui.status) {
                PushStatus.NO_DISTRIBUTOR -> R.string.no_distributor_app_is_installed_758dd4
                PushStatus.CHOOSE -> R.string.choose_a_distributor_50025f
                PushStatus.WAITING -> R.string.waiting_for_the_distributor_to_f5f60b
                PushStatus.ACTIVE -> R.string.push_is_active_pizzini_checks_8799fa
                PushStatus.FAILED -> R.string.the_distributor_could_not_392997
                PushStatus.REMOVED -> R.string.the_distributor_removed_pizzini_7918ff
                PushStatus.OFF -> null
            }
            line?.let {
                Text(
                    stringResource(it),
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (ui.status == PushStatus.FAILED) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
            // The user names the distributor, also when only one is installed, and with several can switch. The package name is
            // shown too: any app can call itself anything.
            if (ui.distributors.isNotEmpty() && (chosen == null || ui.distributors.size > 1)) {
                if (ui.status != PushStatus.CHOOSE) Text(stringResource(R.string.choose_a_distributor_50025f), style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 8.dp))
                ui.distributors.forEach { d ->
                    TextButton(
                        onClick = {
                            // The distributor learns when a message arrives for this phone: choosing or switching it is not a single tap on an open phone.
                            confirmError = null
                            confirmDevice(chooseReason) { c -> if (c.permitsSettingChange()) graph.choosePushDistributor(d.pkg) else confirmError = couldNotConfirm }
                        },
                        enabled = d.pkg != ui.chosen,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(Modifier.fillMaxWidth()) {
                            Text(d.label)
                            Text(d.pkg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                confirmError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
            }
            if (ui.status == PushStatus.FAILED || ui.status == PushStatus.REMOVED) {
                TextButton(onClick = graph::retryPush) { Text(stringResource(R.string.try_again_d8b839)) }
            }
        }
        Text(stringResource(R.string.what_the_distributor_learns_that_10dc2e), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 12.dp))
        Text(stringResource(R.string.more_about_unifiedpush_488055), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
    }
}
