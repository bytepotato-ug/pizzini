package app.pizzini.android.ui

import androidx.activity.compose.BackHandler
import app.pizzini.android.R
import androidx.compose.ui.res.stringResource
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.AppGraph
import app.pizzini.android.backup.RestoreFailure
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.lock.Confirmation
import app.pizzini.android.transfer.TransferDoubt
import app.pizzini.ffi.NewPhaseRecord
import app.pizzini.ffi.OldPhaseRecord
import app.pizzini.ffi.SnapshotKindRecord
import java.text.DateFormat
import java.util.Date

/** What the old phone shows when it cannot know whether the new phone has everything, and what the new phone shows when it holds the identity but the old one was not told. */
@Composable
fun TransferInDoubtPanel(
    role: TransferDoubt.Role,
    checking: Boolean = false,
    onCheckAgain: (() -> Unit)? = null,
    onErase: () -> Unit,
    onResolved: () -> Unit,
) {
    var confirmErase by remember { mutableStateOf(false) }
    var confirmResolve by remember { mutableStateOf(false) }
    val old = role == TransferDoubt.Role.OLD
    val eraseTitle = if (old) stringResource(R.string.erase_this_phone_1df520) else stringResource(R.string.erase_this_copy_and_start_over_356a5d)
    val resolveTitle = if (old) stringResource(R.string.the_transfer_did_not_work_dba795) else stringResource(R.string.i_erased_the_old_phone_a03641)
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("!", style = MaterialTheme.typography.displayMedium, color = MaterialTheme.colorScheme.tertiary)
        Text(
            if (old) stringResource(R.string.the_transfer_may_have_completed_eeda50) else stringResource(R.string.your_pizzini_is_now_on_this_162a2a),
            style = MaterialTheme.typography.titleLarge,
            textAlign = TextAlign.Center,
        )
        Text(
            if (old) stringResource(R.string.all_your_data_was_sent_but_the_836d01)
            else stringResource(R.string.the_data_arrived_and_is_imported_5b7c70),
            textAlign = TextAlign.Center,
        )
        if (old && onCheckAgain != null) {
            OutlinedButton(onClick = onCheckAgain, enabled = !checking, modifier = Modifier.fillMaxWidth()) {
                if (checking) CircularProgressIndicator(Modifier.padding(end = 8.dp))
                Text(stringResource(R.string.ask_the_new_phone_again_a4f97d))
            }
        }
        Button(onClick = { confirmErase = true }, modifier = Modifier.fillMaxWidth()) { Text(eraseTitle) }
        OutlinedButton(onClick = { confirmResolve = true }, modifier = Modifier.fillMaxWidth()) { Text(resolveTitle) }
    }
    if (confirmErase) {
        SecureAlertDialog(
            title = eraseTitle,
            text = if (old) stringResource(R.string.all_pizzini_data_on_this_phone_39e788)
            else stringResource(R.string.the_copy_on_this_phone_is_erased_f38765),
            confirm = eraseTitle,
            onConfirm = { confirmErase = false; onErase() },
            onDismiss = { confirmErase = false },
        )
    }
    if (confirmResolve) {
        SecureAlertDialog(
            title = resolveTitle,
            text = if (old) stringResource(R.string.choose_this_only_if_the_new_3b03cb)
            else stringResource(R.string.choose_this_only_after_you_078a09),
            confirm = resolveTitle,
            onConfirm = { confirmResolve = false; onResolved() },
            onDismiss = { confirmResolve = false },
        )
    }
}

/** Old phone: scan the code the new phone shows, compare the number, send the account, erase this phone (`TransferToNewPhoneView`). */
@Composable
fun TransferToNewPhoneScreen(graph: AppGraph, engine: PizziniEngine, onBack: () -> Unit) {
    val vm: OldPhoneViewModel = viewModel(factory = AccountViewModelFactory { OldPhoneViewModel(graph, engine) })
    val phase by vm.phase.collectAsState()
    var scanning by rememberSaveable { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val confirm = rememberDeviceConfirm()
    val reason = stringResource(R.string.confirm_it_is_you_before_pizzini_c5a2bb)
    val couldNot = stringResource(R.string.could_not_confirm_it_is_you_58874e)
    val noLock = stringResource(R.string.set_a_screen_lock_on_this_phone_9a3242)
    val notACode = stringResource(R.string.that_is_not_a_transfer_code_from_88a4a7)

    fun confirmThenScan() {
        error = null
        vm.heldPresence = null
        confirm(reason) { r ->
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
    val busy = when (phase) {
        OldPhaseRecord.Connecting, is OldPhaseRecord.Checking, is OldPhaseRecord.Sending, OldPhaseRecord.WaitingForNewPhone, is OldPhaseRecord.Grace,
        OldPhaseRecord.Erasing, is OldPhaseRecord.MayHaveCompleted, OldPhaseRecord.HandedOver,
        -> true
        else -> false
    }
    BackHandler(enabled = busy) {}
    val activity = LocalContext.current as? android.app.Activity
    val busyNow by androidx.compose.runtime.rememberUpdatedState(busy)
    // Leaving the screen ends a transfer that has not begun; turning the phone (the activity is rebuilt) does not.
    DisposableEffect(Unit) { onDispose { if (activity?.isChangingConfigurations != true && !busyNow) vm.cancel() } }

    ScreenFrame(title = stringResource(R.string.transfer_to_a_new_phone_f11f40), onBack = if (busy) null else onBack) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            when (val p = phase) {
                OldPhaseRecord.Idle -> {
                    if (scanning) {
                        Text(stringResource(R.string.scan_the_code_on_the_new_phone_08c86d), style = MaterialTheme.typography.titleMedium)
                        CameraPart(enabled = true, onCode = { text ->
                            scanning = false
                            when (vm.start(text, vm.heldPresence)) {
                                ScanStart.STARTED -> {}
                                ScanStart.NOT_A_CODE -> error = notACode
                                ScanStart.NOT_CONFIRMED -> error = couldNot
                            }
                        })
                        OutlinedButton(onClick = { scanning = false }) { Text(stringResource(R.string.cancel_19766e)) }
                    } else {
                        Text(stringResource(R.string.move_pizzini_to_a_new_phone_ed43e2), style = MaterialTheme.typography.headlineSmall)
                        Column(Modifier.fillMaxWidth()) {
                            StepText("1. " + stringResource(R.string.on_the_new_phone_install_pizzini_aaf361))
                            StepText("2. " + stringResource(R.string.scan_the_code_it_shows_with_this_e0dd51))
                            StepText("3. " + stringResource(R.string.when_the_new_phone_has_9db0be))
                        }
                        Text(
                            stringResource(R.string.scan_only_the_code_shown_on_your_d984d7),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.tertiary,
                        )
                        error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                        Button(
                            onClick = ::confirmThenScan,
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(stringResource(R.string.scan_the_code_on_the_new_phone_08c86d)) }
                    }
                }
                OldPhaseRecord.Connecting -> {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.connecting_to_the_new_phone_keep_f52a2e), textAlign = TextAlign.Center)
                    OutlinedButton(onClick = vm::cancel) { Text(stringResource(R.string.cancel_19766e)) }
                }
                is OldPhaseRecord.Checking -> {
                    CheckNumberPanel(
                        number = p.number,
                        note = stringResource(R.string.the_new_phone_in_front_of_you_f1f2b2),
                        confirmTitle = stringResource(R.string.the_numbers_match_14908c),
                        onMatch = vm::confirm,
                        onDiffer = vm::reject,
                    )
                    Text(stringResource(R.string.after_you_confirm_here_and_on_b33b37), style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center)
                }
                is OldPhaseRecord.Sending -> {
                    LinearProgressIndicator(progress = { p.progress.toFloat().coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
                    Text(stringResource(R.string.sending_your_data_to_the_new_8b0ff7), textAlign = TextAlign.Center)
                }
                OldPhaseRecord.WaitingForNewPhone -> {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.waiting_for_the_new_phone_to_2e0aa2), textAlign = TextAlign.Center)
                }
                is OldPhaseRecord.Grace -> {
                    Text("✓", style = MaterialTheme.typography.displayMedium, color = MaterialTheme.colorScheme.primary)
                    Text(stringResource(R.string.the_new_phone_has_everything_512ccd, p.secondsLeft.toInt()), textAlign = TextAlign.Center)
                    Button(onClick = vm::eraseNow, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.erase_now_817a30)) }
                    OutlinedButton(onClick = vm::stopAfterHandover, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.stop_this_is_not_my_phone_c82e22)) }
                }
                is OldPhaseRecord.MayHaveCompleted -> TransferInDoubtPanel(
                    role = TransferDoubt.Role.OLD,
                    checking = p.checking,
                    onCheckAgain = vm::checkAgain,
                    onErase = vm::eraseNow,
                    onResolved = vm::transferDidNotHappen,
                )
                OldPhaseRecord.HandedOver -> {
                    Text("!", style = MaterialTheme.typography.displayMedium, color = MaterialTheme.colorScheme.error)
                    Text(stringResource(R.string.your_data_was_already_handed_80c350), style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
                    Text(stringResource(R.string.the_other_device_has_a_full_copy_9c72f2), textAlign = TextAlign.Center)
                    Button(onClick = vm::resetIdentityAndKeepPhone, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.make_a_new_identity_and_keep_e13613)) }
                    OutlinedButton(onClick = vm::eraseNow, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.erase_this_phone_1df520)) }
                }
                OldPhaseRecord.Erasing -> {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.the_new_phone_has_everything_2bb443), textAlign = TextAlign.Center)
                }
                OldPhaseRecord.Finished -> {
                    Text("✓", style = MaterialTheme.typography.displayMedium, color = MaterialTheme.colorScheme.primary)
                    Text(stringResource(R.string.done_pizzini_on_this_phone_has_149abc), textAlign = TextAlign.Center)
                }
                is OldPhaseRecord.Failed -> {
                    Text(transferFailureText(p.failure), textAlign = TextAlign.Center)
                    // A retry is a new start: it goes through the confirmation again, as the first one did.
                    Button(onClick = { vm.reset(); confirmThenScan() }) { Text(stringResource(R.string.try_again_d8b839)) }
                }
            }
        }
    }
}

/**
 * New phone, on a fresh install: show the code, listen on the local network, compare the number, import (`TransferFromOldPhoneView`).
 * With [kind] `LINKED_DEVICE` the same screen links this install to an account that lives on another device.
 */
@Composable
fun TransferFromOldPhoneScreen(graph: AppGraph, kind: SnapshotKindRecord, onCancel: () -> Unit) {
    val vm: NewPhoneViewModel = viewModel(key = "new-$kind", factory = AccountViewModelFactory { NewPhoneViewModel(graph, kind) })
    val phase by vm.phase.collectAsState()
    val qr by vm.qrText.collectAsState()
    val linking = kind == SnapshotKindRecord.LINKED_DEVICE
    var started by rememberSaveable { mutableStateOf(false) }
    var startFailed by remember { mutableStateOf(false) }
    val committed = phase == NewPhaseRecord.Finished || phase == NewPhaseRecord.CommittedUnconfirmed
    BackHandler(enabled = true) { if (!committed) { vm.cancel(); onCancel() } }
    LaunchedEffect(Unit) {
        if (!started) {
            started = true
            startFailed = !vm.start()
        }
    }
    // The listener and the key live only while this screen does; a rotation keeps the view model.
    val activity = LocalContext.current as? android.app.Activity
    DisposableEffect(Unit) { onDispose { if (activity?.isChangingConfigurations != true && !committed) vm.stop() } }

    ScreenFrame(title = if (linking) stringResource(R.string.link_to_my_main_device_845686) else stringResource(R.string.transfer_from_my_old_phone_d726c7), onBack = null, actions = {
        if (!committed) TextButton(onClick = { vm.cancel(); onCancel() }) { Text(stringResource(R.string.cancel_19766e)) }
    }) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            when (val p = phase) {
                NewPhaseRecord.Idle, NewPhaseRecord.Waiting -> {
                    if (startFailed) {
                        Text(transferFailureText(app.pizzini.ffi.TransferFailureRecord.NOT_ON_LOCAL_NETWORK), textAlign = TextAlign.Center)
                        Button(onClick = { startFailed = !vm.start() }) { Text(stringResource(R.string.show_a_new_code_da4299)) }
                    } else {
                        Text(
                            if (linking) stringResource(R.string.on_your_main_device_open_5d08de)
                            else stringResource(R.string.on_your_old_phone_open_settings_c49a6b),
                            textAlign = TextAlign.Center,
                        )
                        qr?.let { QrImage(it, stringResource(R.string.transfer_code_for_your_old_phone_d518a2), Modifier.widthIn(max = 300.dp)) }
                        Text(stringResource(R.string.keep_both_phones_unlocked_close_def39a), style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center)
                    }
                }
                is NewPhaseRecord.Checking -> CheckNumberPanel(
                    number = p.number,
                    note = stringResource(R.string.your_old_phone_must_show_this_fb42e0),
                    confirmTitle = stringResource(R.string.the_numbers_match_14908c),
                    onMatch = vm::confirm,
                    onDiffer = vm::reject,
                )
                is NewPhaseRecord.Receiving -> {
                    LinearProgressIndicator(progress = { p.progress.toFloat().coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
                    Text(stringResource(R.string.receiving_your_data_do_not_close_84be83), textAlign = TextAlign.Center)
                }
                NewPhaseRecord.Importing -> {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.checking_and_setting_up_your_090244), textAlign = TextAlign.Center)
                }
                NewPhaseRecord.Finished -> {
                    Text("✓", style = MaterialTheme.typography.displayMedium, color = MaterialTheme.colorScheme.primary)
                    Text(
                        if (linking) stringResource(R.string.this_device_is_linked_your_96b600)
                        else stringResource(R.string.your_chats_and_contacts_are_here_221189),
                        textAlign = TextAlign.Center,
                    )
                    Button(onClick = vm::finish) { Text(stringResource(R.string.continue_31fbef)) }
                }
                NewPhaseRecord.CommittedUnconfirmed -> TransferInDoubtPanel(
                    role = TransferDoubt.Role.NEW,
                    onErase = { vm.eraseThisPhone(); onCancel() },
                    onResolved = vm::oldPhoneIsErased,
                )
                is NewPhaseRecord.Failed -> {
                    val f = if (p.failure == app.pizzini.ffi.TransferFailureRecord.OTHER && vm.listenFailed) app.pizzini.ffi.TransferFailureRecord.NOT_ON_LOCAL_NETWORK else p.failure
                    Text(transferFailureText(f), textAlign = TextAlign.Center)
                    Button(onClick = { startFailed = !vm.start() }) { Text(stringResource(R.string.show_a_new_code_da4299)) }
                }
            }
        }
    }
}

/** After a relaunch with a transfer that was never decided: the decision screen comes before anything else (PROTOCOL 21.3, rule 4). */
@Composable
fun TransferDoubtScreen(graph: AppGraph, engine: PizziniEngine?, doubt: TransferDoubt) {
    val vm: DoubtViewModel = viewModel(key = "doubt-${doubt.atMillis}", factory = AccountViewModelFactory { DoubtViewModel(graph, engine, doubt) })
    val phase by vm.phase.collectAsState()
    val checking = (phase as? OldPhaseRecord.MayHaveCompleted)?.checking == true || phase == OldPhaseRecord.Connecting || phase is OldPhaseRecord.Checking || phase is OldPhaseRecord.Sending
    Column(Modifier.fillMaxSize()) {
        TransferInDoubtPanel(
            role = doubt.role,
            checking = checking,
            onCheckAgain = if (vm.canAskAgain()) vm::askAgain else null,
            onErase = vm::erase,
            onResolved = vm::resolved,
        )
    }
}

/** Restore a backup on a fresh install: choose the file, type the recovery key (`RestoreFromBackupView`). */
@Composable
fun RestoreFromBackupScreen(graph: AppGraph, onCancel: () -> Unit) {
    val vm: RestoreViewModel = viewModel(factory = AccountViewModelFactory { RestoreViewModel(graph) })
    val state by vm.state.collectAsState()
    val context = LocalContext.current
    var picked by rememberSaveable { mutableStateOf<String?>(null) }
    var pickedName by rememberSaveable { mutableStateOf<String?>(null) }
    var keyText by rememberSaveable { mutableStateOf("") }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            picked = uri.toString()
            pickedName = runCatching {
                context.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
            }.getOrNull() ?: uri.lastPathSegment?.substringAfterLast('/')
            vm.reset()
        }
    }
    val working = state == RestoreViewModel.State.Working
    val done = state is RestoreViewModel.State.Done
    BackHandler(enabled = working || done) {}

    ScreenFrame(title = stringResource(R.string.restore_from_backup_b89035), onBack = null, actions = {
        if (!done) TextButton(onClick = onCancel, enabled = !working) { Text(stringResource(R.string.cancel_19766e)) }
    }) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            val s = state
            if (s is RestoreViewModel.State.Done) {
                Text("✓", style = MaterialTheme.typography.displayMedium, color = MaterialTheme.colorScheme.primary, modifier = Modifier.align(Alignment.CenterHorizontally))
                Text(stringResource(R.string.restored_the_backup_from_967d91, DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(s.backupMillis))))
                Text(stringResource(R.string.messages_sent_to_you_after_that_5db4f0))
                Button(onClick = vm::finish, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.continue_31fbef)) }
            } else {
                Text(stringResource(R.string.choose_your_backup_file_and_type_4ec90e))
                OutlinedButton(onClick = { picker.launch(arrayOf("*/*")) }, enabled = !working, modifier = Modifier.fillMaxWidth()) {
                    Text(pickedName ?: stringResource(R.string.choose_backup_file_5eba2d))
                }
                Text(stringResource(R.string.recovery_key_69b969), style = MaterialTheme.typography.labelLarge)
                OutlinedTextField(
                    value = keyText,
                    onValueChange = { keyText = it },
                    placeholder = { Text(stringResource(R.string.s_8_groups_of_4_characters_fcd6bc)) },
                    minLines = 2,
                    maxLines = 4,
                    enabled = !working,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, autoCorrectEnabled = false),
                    textStyle = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (s is RestoreViewModel.State.Failed) {
                    val renew = s.failure == RestoreFailure.LIST_KEY_WOULD_BE_RENEWED
                    Text(restoreFailureText(s.failure), color = if (renew) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                    if (renew && picked != null) {
                        OutlinedButton(onClick = { vm.restore(context.contentResolver, android.net.Uri.parse(picked), keyText, true) }, modifier = Modifier.fillMaxWidth()) {
                            Text(stringResource(R.string.restore_this_backup_anyway_8dff6a), color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
                Button(
                    onClick = { vm.restore(context.contentResolver, android.net.Uri.parse(picked), keyText, false) },
                    enabled = picked != null && keyText.isNotBlank() && !working,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (working) CircularProgressIndicator(Modifier.padding(end = 8.dp))
                    Text(stringResource(R.string.restore_a76e13))
                }
            }
        }
    }
}

@Composable
fun restoreFailureText(f: RestoreFailure): String = when (f) {
    RestoreFailure.LIST_KEY_WOULD_BE_RENEWED -> stringResource(R.string.this_backup_was_made_before_1a28aa)
    RestoreFailure.RECOVERY_KEY_INCOMPLETE -> stringResource(R.string.the_recovery_key_has_32_7c723c)
    RestoreFailure.RECOVERY_KEY_INVALID -> stringResource(R.string.that_recovery_key_has_a_typing_42b799)
    RestoreFailure.WRONG_KEY_OR_DAMAGED -> stringResource(R.string.this_recovery_key_does_not_open_131c3e)
    RestoreFailure.DAMAGED -> stringResource(R.string.the_backup_file_is_damaged_or_62b45f)
    RestoreFailure.NOT_A_BACKUP -> stringResource(R.string.this_file_is_not_a_pizzini_f708fa)
    RestoreFailure.NEWER_THAN_APP -> stringResource(R.string.this_backup_was_made_by_a_newer_62a8d2)
    RestoreFailure.NOT_EMPTY -> stringResource(R.string.pizzini_already_has_data_on_this_240bcf)
    RestoreFailure.OTHER -> stringResource(R.string.the_backup_could_not_be_restored_0b9b63)
}
