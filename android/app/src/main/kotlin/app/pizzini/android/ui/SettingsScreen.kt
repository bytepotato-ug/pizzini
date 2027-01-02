package app.pizzini.android.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import app.pizzini.android.AppGraph
import app.pizzini.android.BuildConfig
import app.pizzini.android.R
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.lock.permitsSettingChange
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.service.ReachabilityService

@Composable
fun SettingsScreen(
    graph: AppGraph,
    engine: PizziniEngine,
    onBack: () -> Unit,
    onRelays: () -> Unit,
    onFaq: () -> Unit,
    onDevices: () -> Unit = {},
    onTransfer: () -> Unit = {},
    onRecoveryKey: () -> Unit = {},
    onBackupSetup: () -> Unit = {},
    onBlocked: () -> Unit = {},
) {
    val context = LocalContext.current
    val connection by engine.connection.collectAsState()
    val receipts by engine.defaultReadReceipts.collectAsState()
    val thumbnails by engine.inlineThumbnails.collectAsState()
    var stay by remember { mutableStateOf(graph.stayReachable) }
    var confirmReset by remember { mutableStateOf(false) }
    val confirmDevice = rememberDeviceConfirm()
    val resetReason = stringResource(R.string.confirm_it_is_you_before_your_93ba96)
    val couldNotConfirm = stringResource(R.string.could_not_confirm_it_is_you_58874e)
    var resetError by remember { mutableStateOf<String?>(null) }

    fun apply(on: Boolean) {
        stay = on
        graph.switchStayReachable(on)
        if (on) ReachabilityService.start(context) else ReachabilityService.stop(context)
    }
    // Android 13 and up: a foreground service shows its notification only with the notification permission. The service runs
    // either way; without the permission the user just does not see the entry.
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { apply(true) }

    ScreenFrame(title = stringResource(R.string.settings_74a883), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
            UnlockSettingsRow(graph.unlock)
            Section(stringResource(R.string.connection_639a40)) {
                connectionLabel(connection)?.let { Text(it, style = MaterialTheme.typography.bodyLarge) }
                TextButton(onClick = engine::reconnect) { Text(stringResource(R.string.reconnect_now_f786f0)) }
            }
            HorizontalDivider()
            Section(stringResource(R.string.stay_reachable_c22550)) {
                val reachableLabel = stringResource(R.string.stay_reachable_c22550)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.keeps_pizzini_connected_through_3a7a9d), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f).padding(end = 12.dp))
                    Switch(
                        modifier = Modifier.semantics { contentDescription = reachableLabel },
                        checked = stay,
                        onCheckedChange = { on ->
                            val needs = on && Build.VERSION.SDK_INT >= 33 &&
                                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                            if (needs) notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS) else apply(on)
                        },
                    )
                }
                NotificationHint(wanted = stay)
            }
            HorizontalDivider()
            Section(stringResource(R.string.push_notifications_a1fa44)) { PushSection(graph) }
            HorizontalDivider()
            Section(stringResource(R.string.send_read_receipts_b03759)) {
                val receiptsLabel = stringResource(R.string.send_read_receipts_b03759)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.read_receipts_are_off_until_you_a4a4a8), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f).padding(end = 12.dp))
                    Switch(modifier = Modifier.semantics { contentDescription = receiptsLabel }, checked = receipts, onCheckedChange = engine::setDefaultReadReceipts)
                }
            }
            HorizontalDivider()
            Section(stringResource(R.string.inline_thumbnail_be353d)) {
                val thumbnailsLabel = stringResource(R.string.inline_thumbnail_be353d)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.show_a_small_preview_of_received_940d3c), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f).padding(end = 12.dp))
                    Switch(modifier = Modifier.semantics { contentDescription = thumbnailsLabel }, checked = thumbnails, onCheckedChange = engine::setInlineThumbnails)
                }
            }
            HorizontalDivider()
            BlockedContactsSection(engine, onOpen = onBlocked)
            HorizontalDivider()
            Section(stringResource(R.string.relays_df8ebc)) {
                Column(Modifier.fillMaxWidth().clickable(onClick = onRelays).heightIn(min = PizziniStyle.target).padding(vertical = PizziniStyle.small), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(pluralStringResource(R.plurals.trusted_fleet_lld_onions_d55f90, engine.relays.size, engine.relays.size), style = MaterialTheme.typography.bodyLarge)
                    Text(stringResource(R.string.relay_attestation_395a8a), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                // A relay that remembers a different post-quantum identity for this account: a calm explanation, not a retry loop.
                val refusals by engine.relayRefusals.collectAsState()
                refusals.values.distinct().forEach { r ->
                    Text(stringResource(R.string.needs_attention_ca25ba), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.tertiary, modifier = Modifier.padding(top = 8.dp))
                    val text = when {
                        r.reason == 3 -> stringResource(R.string.this_relay_can_t_accept_another_271544)
                        r.days > 0 -> stringResource(R.string.this_relay_remembers_a_different_2e5cac, pluralStringResource(R.plurals.lld_days_09b7fa, r.days, r.days))
                        else -> stringResource(R.string.this_relay_remembers_a_different_25d8a5)
                    }
                    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            HorizontalDivider()
            LinkedDevicesSection(onOpen = onDevices)
            HorizontalDivider()
            BackupAndTransferSection(graph, engine, onTransfer = onTransfer, onRecoveryKey = onRecoveryKey, onSetup = onBackupSetup)
            HorizontalDivider()
            Section(stringResource(R.string.security_8f6fb4)) {
                Text(stringResource(R.string.key_protection_aa290a), style = MaterialTheme.typography.labelLarge)
                val level = stringResource(
                    when (engine.keyProtection) {
                        KeyProtection.STRONGBOX -> R.string.secure_hardware_chip_strongbox_b882b0
                        KeyProtection.TRUSTED_ENVIRONMENT -> R.string.trusted_environment_of_this_068e82
                        KeyProtection.SOFTWARE -> R.string.software_only_this_phone_does_1d8742
                    },
                )
                Text(
                    level,
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (engine.keyProtection == KeyProtection.SOFTWARE) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                )
                if (!engine.keyBoundToUnlockedDevice) {
                    Text(stringResource(R.string.this_phone_does_not_release_keys_ea8850), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
                }
                Text(stringResource(R.string.messages_and_keys_are_stored_44d47c), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
                DeviceWarningLines(graph, Modifier.padding(top = 4.dp))
            }
            HorizontalDivider()
            PasscodeSection(graph, engine)
            HorizontalDivider()
            Section(stringResource(R.string.privacy_54a57c)) {
                Text(stringResource(R.string.no_telemetry_no_analytics_no_ads_43e7a9), style = MaterialTheme.typography.bodyMedium)
                TextButton(onClick = onFaq) { Text(stringResource(R.string.faq_dbc468)) }
            }
            HorizontalDivider()
            Section(null) {
                TextButton(onClick = { confirmReset = true }) {
                    Text(stringResource(R.string.reset_identity_2e3883), color = MaterialTheme.colorScheme.error)
                }
                Text(stringResource(R.string.delete_all_chats_reset_your_1dd255), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                resetError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 4.dp)) }
                // What a reset does to the other devices of the account (the notes of the iOS duress passcode screen).
                val devices by engine.ownDevices.collectAsState()
                val aboutDevices = when {
                    engine.localDevice != 1 -> stringResource(R.string.it_wipes_only_this_device_your_ffcede)
                    devices.size > 1 -> stringResource(R.string.it_wipes_only_this_device_your_6b3c50)
                    else -> null
                }
                if (aboutDevices != null) Text(aboutDevices, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary, modifier = Modifier.padding(top = 4.dp))
                Text(
                    stringResource(R.string.version_69ea5a, BuildConfig.VERSION_NAME),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 16.dp),
                )
            }
        }
    }

    if (confirmReset) {
        SecureAlertDialog(
            title = stringResource(R.string.reset_your_identity_e0cabf),
            text = stringResource(R.string.generates_a_fresh_keypair_and_6f7ab4),
            confirm = stringResource(R.string.reset_identity_2e3883),
            onConfirm = {
                confirmReset = false
                resetError = null
                // The dialog is followed by the device lock: wiping the identity must not be one tap on an open phone.
                confirmDevice(resetReason) { c ->
                    if (c.permitsSettingChange()) {
                        ReachabilityService.stop(context)
                        graph.resetIdentity()
                    } else {
                        resetError = couldNotConfirm
                    }
                }
            },
            onDismiss = { confirmReset = false },
        )
    }
}

@Composable
private fun Section(title: String?, content: @Composable () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(16.dp)) {
        if (title != null) Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(bottom = PizziniStyle.small).semantics { heading() })
        content()
    }
}
