package app.pizzini.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.AppGraph
import app.pizzini.android.R
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.OwnDeviceInfo
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.lock.Confirmation
import app.pizzini.android.lock.permitsSettingChange
import app.pizzini.ffi.LinkPhaseRecord
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.launch

/** The Settings row that opens the list of linked devices, with its footer. */
@Composable
fun LinkedDevicesSection(onOpen: () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(16.dp)) {
        Row(Modifier.fillMaxWidth().clickable(onClick = onOpen).heightIn(min = PizziniStyle.target).padding(vertical = PizziniStyle.small), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.linked_devices_b43508), style = MaterialTheme.typography.titleMedium)
            Text("›", modifier = Modifier.clearAndSetSemantics {}, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(
            stringResource(R.string.use_pizzini_on_more_than_one_5e45d8),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** The devices of this account: names, when they were added, link and remove (`LinkedDevicesView`). */
@Composable
fun LinkedDevicesScreen(messaging: Messaging, onBack: () -> Unit, onLink: () -> Unit) {
    val own by messaging.ownDevices.collectAsState()
    val reports by messaging.relayReports.collectAsState()
    val restoreReport by messaging.restoreReport.collectAsState()
    val main = messaging.localDevice == 1
    // Before the first list exists the account has one device: this one.
    val rows = if (own.isEmpty()) listOf(OwnDeviceInfo(1, stringResource(R.string.this_device_d05257), 0L, true)) else own
    var confirmRemove by remember { mutableStateOf<OwnDeviceInfo?>(null) }
    var confirmAll by remember { mutableStateOf(false) }
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val canLink = messaging.canLinkAnotherDevice
    val confirmDevice = rememberDeviceConfirm()
    val reasonRemove = stringResource(R.string.confirm_it_is_you_before_this_f30461)
    val reasonRemoveAll = stringResource(R.string.confirm_it_is_you_before_the_25ddac)
    var confirmError by remember { mutableStateOf<String?>(null) }
    val couldNotConfirm = stringResource(R.string.could_not_confirm_it_is_you_58874e)
    // Stays until the next attempt or until the screen is left, so a failed removal is not mistaken for a finished one.
    var removeFailed by remember { mutableStateOf(false) }
    // Removing a device makes it wipe itself and cuts it off from the account: the dialog alone is not enough, the person at the
    // phone must also pass the device lock (a phone without a screen lock has nothing to ask, and the dialog stays the only step).
    fun afterDeviceConfirm(reason: String, action: () -> Unit) {
        confirmError = null
        confirmDevice(reason) { c ->
            if (c.permitsSettingChange()) action() else confirmError = couldNotConfirm
        }
    }

    ScreenFrame(title = stringResource(R.string.linked_devices_b43508), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
            restoreReport?.let { r ->
                if (showsRestoreNotice(r, messaging.localDevice)) RestoreNotice(r, onDismiss = messaging::dismissRestoreReport)
            }
            Text(stringResource(R.string.your_devices_555eaa), style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            for (d in rows) {
                Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                    Text(d.name, style = MaterialTheme.typography.bodyLarge)
                    if (d.addedMillis > 0) {
                        Text(
                            stringResource(R.string.added_4faf1b, DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(d.addedMillis))),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (d.isLocal) {
                        Text(stringResource(R.string.this_device_d05257), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    } else if (main) {
                        TextButton(onClick = { confirmRemove = d }) { Text(stringResource(R.string.remove_c3812f), color = MaterialTheme.colorScheme.error) }
                    }
                }
                HorizontalDivider()
            }
            if (removeFailed) {
                Text(
                    stringResource(R.string.the_device_could_not_be_removed_99e6e9),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(bottom = 8.dp),
                )
            }
            confirmError?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 8.dp)) }
            Text(
                stringResource(R.string.every_linked_device_can_read_4f1e6d),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp),
            )
            Text(
                stringResource(R.string.a_removed_device_keeps_your_ceb1be),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp, bottom = 16.dp),
            )
            if (main) {
                Button(onClick = onLink, enabled = canLink, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.link_a_new_device_9407be)) }
                if (rows.size > 1) {
                    OutlinedButton(onClick = { confirmAll = true }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
                        Text(stringResource(R.string.remove_all_other_devices_7ae122), color = MaterialTheme.colorScheme.error)
                    }
                }
                val note = when {
                    messaging.deviceIdsExhausted ->
                        stringResource(R.string.all_device_numbers_of_this_3bfca1)
                    !canLink -> stringResource(R.string.an_account_can_have_up_to_5_b27c44)
                    else -> null
                }
                if (note != null) Text(note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
            } else {
                Text(stringResource(R.string.this_is_a_linked_device_to_ace66e), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }

    confirmRemove?.let { d ->
        SecureAlertDialog(
            title = stringResource(R.string.remove_this_device_7be060) + " " + d.name,
            text = stringResource(R.string.it_stops_receiving_your_messages_8a87ea),
            confirm = stringResource(R.string.remove_device_b6083c),
            onConfirm = {
                confirmRemove = null
                afterDeviceConfirm(reasonRemove) { scope.launch { removeAndReport({ messaging.removeLinkedDevice(d.id) }) { removeFailed = it } } }
            },
            onDismiss = { confirmRemove = null },
        )
    }
    if (confirmAll) {
        SecureAlertDialog(
            title = stringResource(R.string.remove_all_other_devices_620ac7),
            text = stringResource(R.string.only_this_device_keeps_your_683a7c),
            confirm = stringResource(R.string.remove_all_other_devices_7ae122),
            onConfirm = {
                confirmAll = false
                afterDeviceConfirm(reasonRemoveAll) { scope.launch { removeAndReport({ messaging.removeAllOtherDevices() }) { removeFailed = it } } }
            },
            onDismiss = { confirmAll = false },
        )
    }
}

/**
 * Main device: link a new device. Confirm it is you, scan the code the new device shows, compare the number, copy the account over
 * the local network (`LinkNewDeviceView`). The Android app can be either side: this one is the main device.
 */
@Composable
fun LinkNewDeviceScreen(graph: AppGraph, engine: PizziniEngine, onBack: () -> Unit) {
    val vm: LinkSendViewModel = viewModel(factory = AccountViewModelFactory { LinkSendViewModel(graph, engine) })
    val phase by vm.phase.collectAsState()
    val reports by engine.relayReports.collectAsState()
    var name by rememberSaveable { mutableStateOf(engine.suggestedDeviceName()) }
    var history by rememberSaveable { mutableStateOf(false) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val confirmIdentity = rememberDeviceConfirm()
    val reason = stringResource(R.string.confirm_it_is_you_before_another_423606)
    val couldNot = stringResource(R.string.could_not_confirm_it_is_you_58874e)
    val noLock = stringResource(R.string.set_a_screen_lock_on_this_phone_9a3242)
    val notACode = stringResource(R.string.that_is_not_a_code_from_pizzini_ec9145)
    val busy = phase !is LinkPhaseRecord.Idle && phase !is LinkPhaseRecord.Finished && phase !is LinkPhaseRecord.Failed

    fun confirmThenScan() {
        error = null
        vm.heldPresence = null
        confirmIdentity(reason) { r ->
            when (r) {
                is Confirmation.Confirmed -> {
                    vm.heldPresence = r.presence
                    scanning = true
                }
                Confirmation.Unavailable -> error = noLock
                Confirmation.Cancelled -> error = couldNot
            }
        }
    }

    // Leaving the screen ends a link that has not begun; turning the phone (the activity is rebuilt) does not.
    val activity = androidx.compose.ui.platform.LocalContext.current as? android.app.Activity
    androidx.activity.compose.BackHandler(enabled = busy) {}
    DisposableEffect(Unit) { onDispose { if (activity?.isChangingConfigurations != true) vm.cancel() } }

    ScreenFrame(title = stringResource(R.string.link_a_new_device_9407be), onBack = if (busy) null else onBack) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            when (val p = phase) {
                LinkPhaseRecord.Idle -> {
                    if (scanning) {
                        Text(stringResource(R.string.scan_the_code_on_the_new_device_819eca), style = MaterialTheme.typography.titleMedium)
                        CameraPart(enabled = true, onCode = { text ->
                            scanning = false
                            when (vm.start(text, name, history, vm.heldPresence)) {
                                ScanStart.STARTED -> {}
                                ScanStart.NOT_A_CODE -> error = notACode
                                ScanStart.NOT_CONFIRMED -> error = couldNot
                            }
                        })
                        OutlinedButton(onClick = { scanning = false }) { Text(stringResource(R.string.cancel_19766e)) }
                    } else {
                        Text(stringResource(R.string.use_pizzini_on_another_device_13578c), style = MaterialTheme.typography.headlineSmall)
                        Column(Modifier.fillMaxWidth()) {
                            StepText("1. " + stringResource(R.string.on_the_new_device_install_5ebc50))
                            StepText("2. " + stringResource(R.string.scan_the_code_it_shows_with_this_246cfc))
                            StepText("3. " + stringResource(R.string.both_devices_keep_working_586fd3))
                        }
                        OutlinedTextField(
                            value = name,
                            onValueChange = { name = it },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            placeholder = { Text(stringResource(R.string.name_of_the_new_device_8018dd)) },
                        )
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            val switchLabel = stringResource(R.string.also_copy_the_text_of_the_last_970886)
                            Text(switchLabel, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f).padding(end = 12.dp))
                            Switch(modifier = Modifier.semantics { contentDescription = switchLabel }, checked = history, onCheckedChange = { history = it })
                        }
                        Text(
                            stringResource(R.string.scan_only_the_code_shown_on_your_8d0e07),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.tertiary,
                        )
                        if (reports.none { it.protocolVersion >= 4 }) {
                            Text(
                                stringResource(R.string.none_of_your_relays_has_572814),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                        Button(
                            onClick = ::confirmThenScan,
                            enabled = name.isNotBlank() && engine.canLinkAnotherDevice,
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(stringResource(R.string.scan_the_code_on_the_new_device_819eca)) }
                    }
                }
                LinkPhaseRecord.Connecting -> {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.connecting_to_the_new_device_4cf129), textAlign = TextAlign.Center)
                    OutlinedButton(onClick = vm::cancel) { Text(stringResource(R.string.cancel_19766e)) }
                }
                is LinkPhaseRecord.Checking -> CheckNumberPanel(
                    number = p.number,
                    note = stringResource(R.string.the_new_device_in_front_of_you_b10d2d),
                    confirmTitle = stringResource(R.string.the_numbers_match_14908c),
                    onMatch = vm::confirm,
                    onDiffer = vm::reject,
                )
                is LinkPhaseRecord.Sending -> {
                    LinearProgressIndicator(progress = { p.progress.toFloat().coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
                    Text(stringResource(R.string.sending_your_account_to_the_new_bae924), textAlign = TextAlign.Center)
                }
                LinkPhaseRecord.WaitingForNewDevice -> {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.waiting_for_the_new_device_to_2bda7c), textAlign = TextAlign.Center)
                }
                LinkPhaseRecord.Finished -> {
                    Text("✓", style = MaterialTheme.typography.displayMedium, color = MaterialTheme.colorScheme.primary)
                    Text(stringResource(R.string.the_device_is_linked_your_c8dd75), textAlign = TextAlign.Center)
                    Button(onClick = onBack) { Text(stringResource(R.string.continue_31fbef)) }
                }
                is LinkPhaseRecord.Failed -> {
                    Text(transferFailureText(p.failure), textAlign = TextAlign.Center)
                    // A retry is a new start: it goes through the confirmation again, as the first one did.
                    Button(onClick = { vm.reset(); confirmThenScan() }) { Text(stringResource(R.string.try_again_d8b839)) }
                }
            }
        }
    }
}
