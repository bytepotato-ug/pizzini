package app.pizzini.android.ui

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
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.AppGraph
import app.pizzini.android.R
import app.pizzini.android.backup.BackupReminder
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.lock.Confirmation
import app.pizzini.android.lock.ConfirmedPresence
import java.text.DateFormat
import java.util.Date

@Composable
private fun backupViewModel(graph: AppGraph, engine: PizziniEngine): BackupViewModel =
    viewModel(key = "backup", factory = AccountViewModelFactory { BackupViewModel(graph, engine) })

/** The Settings section "Backup and transfer": transfer to a new phone, create a backup now, last backup, reminder, recovery key. */
@Composable
fun BackupAndTransferSection(graph: AppGraph, engine: PizziniEngine, onTransfer: () -> Unit, onRecoveryKey: () -> Unit, onSetup: () -> Unit) {
    val vm = backupViewModel(graph, engine)
    val settings by vm.settings.collectAsState()
    val work by vm.work.collectAsState()
    val context = LocalContext.current
    val confirm = rememberDeviceConfirm()
    var error by remember { mutableStateOf<String?>(null) }
    val reason = stringResource(R.string.confirm_it_is_you_before_pizzini_1c2a66)
    val noLock = stringResource(R.string.set_a_screen_lock_on_this_phone_9a3242)
    // The confirmation is held while the system file picker is open, and is used up by the one backup it allows.
    var held by remember { mutableStateOf<ConfirmedPresence?>(null) }
    val creator = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val presence = held
        held = null
        if (uri != null) vm.create(context.contentResolver, uri, presence)
    }

    Column(Modifier.fillMaxWidth().padding(16.dp)) {
        Text(stringResource(R.string.backup_and_transfer_669cea), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(bottom = 8.dp))
        TextButton(onClick = onTransfer, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.transfer_to_a_new_phone_f11f40), modifier = Modifier.fillMaxWidth()) }
        TextButton(
            onClick = {
                error = null
                vm.dismissWork()
                confirm(reason) { r ->
                    when (r) {
                        is Confirmation.Confirmed -> if (vm.settings.value == null) onSetup() else {
                            held = r.presence
                            creator.launch(backupFileName(System.currentTimeMillis()))
                        }
                        Confirmation.Unavailable -> error = noLock
                        Confirmation.Cancelled -> {}
                    }
                }
            },
            enabled = work != BackupViewModel.Work.Working,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.create_backup_now_26c8ce), modifier = Modifier.weight(1f))
                if (work == BackupViewModel.Work.Working) CircularProgressIndicator(Modifier.padding(start = 8.dp))
            }
        }
        val s = settings
        if (s != null) {
            Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(stringResource(R.string.last_backup_8462b6), style = MaterialTheme.typography.bodyLarge)
                Text(
                    s.lastBackupMillis?.let { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(it)) } ?: stringResource(R.string.never_6300ef),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(stringResource(R.string.backup_reminder_111a70), style = MaterialTheme.typography.bodyLarge)
            for (r in BackupReminder.entries) {
                Row(Modifier.fillMaxWidth().selectable(selected = s.reminder == r, role = Role.RadioButton, onClick = { vm.setReminder(r) }).heightIn(min = PizziniStyle.target), verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = s.reminder == r, onClick = null, modifier = Modifier.padding(end = PizziniStyle.inset))
                    Text(
                        when (r) {
                            BackupReminder.OFF -> stringResource(R.string.off_ca7981)
                            BackupReminder.DAILY -> stringResource(R.string.daily_b36c26)
                            BackupReminder.WEEKLY -> stringResource(R.string.weekly_297513)
                        },
                    )
                }
            }
        }
        Column(Modifier.fillMaxWidth().clickable(onClick = onRecoveryKey).heightIn(min = PizziniStyle.target).padding(vertical = PizziniStyle.inset)) {
            Text(stringResource(R.string.recovery_key_69b969), style = MaterialTheme.typography.bodyLarge)
            Text(if (s != null) stringResource(R.string.on_130011) else stringResource(R.string.off_ca7981), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(
            stringResource(R.string.a_backup_is_one_encrypted_file_c9eda3),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp)) }
        when (work) {
            BackupViewModel.Work.Saved -> Text(stringResource(R.string.backup_saved_44312b), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp))
            BackupViewModel.Work.Failed -> Text(stringResource(R.string.the_backup_could_not_be_created_2d6c83), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp))
            else -> {}
        }
    }
}

/** The line at the top of the chat list when a backup is due (the reminder of the iOS app). */
@Composable
fun BackupReminderBanner(graph: AppGraph, engine: PizziniEngine, onOpenSettings: () -> Unit) {
    val vm = backupViewModel(graph, engine)
    val s by vm.settings.collectAsState()
    var hidden by rememberSaveable { mutableStateOf(false) }
    if (hidden || s?.reminderDue(System.currentTimeMillis()) != true) return
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
        Text(stringResource(R.string.time_for_a_backup_31c53d), style = MaterialTheme.typography.titleSmall)
        Text(stringResource(R.string.your_newest_backup_is_older_than_fa38fa), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row {
            TextButton(onClick = onOpenSettings) { Text(stringResource(R.string.open_settings_3f9401)) }
            TextButton(onClick = { hidden = true }) { Text(stringResource(R.string.not_now_a0e63d)) }
        }
    }
    HorizontalDivider()
}

/** The recovery key of the encrypted backup: on or off, make a new one, turn off (`RecoveryKeyScreen`). */
@Composable
fun RecoveryKeyScreen(graph: AppGraph, engine: PizziniEngine, onBack: () -> Unit, onSetup: () -> Unit) {
    val vm = backupViewModel(graph, engine)
    val settings by vm.settings.collectAsState()
    val confirm = rememberDeviceConfirm()
    var confirmNew by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val reason = stringResource(R.string.confirm_it_is_you_before_pizzini_7b90a6)
    val noLock = stringResource(R.string.set_a_screen_lock_on_this_phone_9a3242)
    val on = settings != null

    fun gated(action: (ConfirmedPresence) -> Unit) {
        error = null
        confirm(reason) { r ->
            when (r) {
                is Confirmation.Confirmed -> action(r.presence)
                Confirmation.Unavailable -> error = noLock
                Confirmation.Cancelled -> {}
            }
        }
    }

    ScreenFrame(title = stringResource(R.string.recovery_key_69b969), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                if (on) stringResource(R.string.encrypted_backups_are_on_pizzini_cf0afe)
                else stringResource(R.string.encrypted_backups_are_off_731eb5),
                style = MaterialTheme.typography.bodyMedium,
            )
            Button(onClick = { gated { if (on) confirmNew = true else onSetup() } }, modifier = Modifier.fillMaxWidth()) {
                Text(if (on) stringResource(R.string.make_a_new_recovery_key_5edcc0) else stringResource(R.string.turn_on_encrypted_backups_004aa2))
            }
            if (on) {
                OutlinedButton(onClick = { gated { p -> vm.disable(p) } }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.turn_off_backups_8356a5), color = MaterialTheme.colorScheme.error)
                }
            }
            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            Text(
                stringResource(R.string.a_new_recovery_key_does_not_open_2734d2),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
    if (confirmNew) {
        SecureAlertDialog(
            title = stringResource(R.string.make_a_new_recovery_key_37ccc5),
            text = stringResource(R.string.backups_you_made_with_the_old_a68f1b),
            confirm = stringResource(R.string.make_a_new_key_fbba45),
            onConfirm = { confirmNew = false; onSetup() },
            onDismiss = { confirmNew = false },
        )
    }
}

/**
 * Show the recovery key once, make the user type three of its groups, then turn backups on (`RecoveryKeySetupView`). The key is
 * shown only on this screen (a secure window: no screenshots, not in the recents) and is never stored.
 */
@Composable
fun RecoveryKeySetupScreen(graph: AppGraph, engine: PizziniEngine, onBack: () -> Unit, onEnabled: () -> Unit) {
    val vm = backupViewModel(graph, engine)
    // A fresh key every time this screen opens; it survives a rotation (the view model holds it) but not leaving the screen.
    vm.freshKey()
    val key = vm.newKey
    val activity = LocalContext.current as? android.app.Activity
    androidx.compose.runtime.DisposableEffect(Unit) { onDispose { if (activity?.isChangingConfigurations != true) vm.discardKey() } }
    var confirming by rememberSaveable { mutableStateOf(false) }
    var enabling by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val answers = remember { mutableStateOf(mapOf<Int, String>()) }
    val failed = stringResource(R.string.backups_could_not_be_turned_on_988ee3)
    val allCorrect = vm.confirmPositions.all { key.confirmsGroup(it.toUInt(), answers.value[it].orEmpty()) }

    ScreenFrame(title = stringResource(R.string.recovery_key_69b969), onBack = if (enabling) null else onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            if (!confirming) {
                Text(stringResource(R.string.write_this_key_down_on_paper_0831e7), style = MaterialTheme.typography.bodyLarge)
                val groups = key.groups()
                val columns = if (LocalDensity.current.fontScale > 1.25f) 1 else 2
                for (row in groups.chunked(columns).withIndex()) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        for ((i, g) in row.value.withIndex()) {
                            val n = row.index * columns + i + 1
                            val spoken = stringResource(R.string.group_lld_86ebfc, n, g.toList().joinToString(" "))
                            Row(Modifier.weight(1f).semantics { contentDescription = spoken }, verticalAlignment = Alignment.CenterVertically) {
                                Text("$n", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(end = 8.dp))
                                Text(g, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
                Text(stringResource(R.string.keep_it_somewhere_safe_and_d256e6), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Button(onClick = { confirming = true }, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.i_wrote_it_down_cd65f6)) }
            } else {
                Text(stringResource(R.string.to_make_sure_you_wrote_it_down_9ace26), style = MaterialTheme.typography.bodyLarge)
                for (p in vm.confirmPositions) {
                    OutlinedTextField(
                        value = answers.value[p].orEmpty(),
                        onValueChange = { answers.value = answers.value + (p to it) },
                        label = { Text(stringResource(R.string.group_lld_0528d9, p + 1)) },
                        singleLine = true,
                        enabled = !enabling,
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, autoCorrectEnabled = false),
                        textStyle = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                Button(
                    onClick = {
                        enabling = true
                        error = null
                        vm.enable { ok ->
                            enabling = false
                            if (ok) onEnabled() else error = failed
                        }
                    },
                    enabled = allCorrect && !enabling,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (enabling) CircularProgressIndicator(Modifier.padding(end = 8.dp))
                    Text(stringResource(R.string.turn_on_backups_d21bb0))
                }
                TextButton(onClick = { confirming = false }, enabled = !enabling, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.show_the_key_again_e0a05a)) }
            }
        }
    }
}
