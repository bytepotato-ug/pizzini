package app.pizzini.android.ui

import android.text.format.DateFormat
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import app.pizzini.android.AppGraph
import app.pizzini.android.R
import app.pizzini.android.engine.PizziniEngine
import app.pizzini.android.lock.AutoLock
import app.pizzini.android.lock.Confirmation
import app.pizzini.android.lock.LockController
import app.pizzini.android.lock.PasscodeError
import app.pizzini.android.lock.PasscodeException
import app.pizzini.android.lock.PasscodeRules
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Date

private enum class Flow { SET, CHANGE, REMOVE, SET_DURESS, CHANGE_DURESS, REMOVE_DURESS }

/**
 * Settings, "App passcode" and "Duress passcode" (`SecuritySettingsView.swift`, `PasscodeSetupView.swift`). The forms are secure
 * dialogs (a dialog is a window of its own and needs its own `FLAG_SECURE`, see `SecureDialog`). Nothing typed is kept by the
 * system, and the keyboard does not learn from it.
 *
 * Differences from iOS, on purpose: there is no Face ID here, so the app passcode is optional and can be turned off.
 *
 * What each change asks for: changing or removing the app passcode and setting, changing or removing the duress passcode ask for
 * the current app passcode; setting the first app passcode and making the auto lock time longer ask for the device lock (the
 * person at an open phone may not know the PIN). Making the time shorter asks for nothing.
 */
@Composable
fun PasscodeSection(graph: AppGraph, engine: PizziniEngine) {
    val controller = graph.lock.controller
    val config by controller.config.collectAsState()
    var flow by remember { mutableStateOf<Flow?>(null) }
    var pickAutoLock by remember { mutableStateOf(false) }
    val confirmDevice = rememberDeviceConfirm()
    val autoLockReason = stringResource(R.string.confirm_it_is_you_before_the_app_294cef)
    val couldNotConfirm = stringResource(R.string.could_not_confirm_it_is_you_58874e)
    val couldNotSave = stringResource(R.string.couldn_t_save_the_passcode_try_4cf8e3)
    var autoLockError by remember { mutableStateOf<String?>(null) }

    fun applyAutoLock(a: AutoLock, confirmation: Confirmation?) {
        autoLockError = try {
            controller.setAutoLock(a, confirmation)
            null
        } catch (e: PasscodeException) {
            if (e.error == PasscodeError.NOT_CONFIRMED) couldNotConfirm else couldNotSave
        }
    }

    Column(Modifier.fillMaxWidth().padding(16.dp)) {
        Text(stringResource(R.string.app_passcode_31ebda), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(bottom = 8.dp))
        if (config.hasPasscode) {
            TextButton(onClick = { flow = Flow.CHANGE }) { Text(stringResource(R.string.change_passcode_026515)) }
            TextButton(onClick = { flow = Flow.REMOVE }) { Text(stringResource(R.string.remove_passcode_9c1926), color = MaterialTheme.colorScheme.error) }
        } else {
            TextButton(onClick = { flow = Flow.SET }) { Text(stringResource(R.string.set_passcode_a98a6f)) }
        }
        Text(
            stringResource(if (config.hasPasscode) R.string.pizzini_asks_for_this_passcode_094dae else R.string.optional_when_set_pizzini_asks_9fbba1),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (config.hasPasscode) {
            Column(
                Modifier.fillMaxWidth().clickable { pickAutoLock = true }.heightIn(min = PizziniStyle.target)
                    .padding(top = PizziniStyle.section, bottom = 4.dp),
            ) {
                Text(stringResource(R.string.auto_lock_e0a303), style = MaterialTheme.typography.bodyLarge)
                Text(autoLockLabel(config.autoLock), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text(stringResource(R.string.how_long_pizzini_stays_unlocked_73fe29), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            autoLockError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
        }

        Text(
            stringResource(R.string.duress_passcode_f8eff2),
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.padding(top = 24.dp, bottom = 8.dp),
        )
        if (config.hasDuress) {
            TextButton(onClick = { flow = Flow.CHANGE_DURESS }) { Text(stringResource(R.string.change_duress_passcode_87c97b)) }
            TextButton(onClick = { flow = Flow.REMOVE_DURESS }) { Text(stringResource(R.string.remove_duress_passcode_750a92), color = MaterialTheme.colorScheme.error) }
        } else {
            TextButton(onClick = { flow = Flow.SET_DURESS }, enabled = config.hasPasscode) { Text(stringResource(R.string.set_duress_passcode_1441e2)) }
        }
        val duressFooter = stringResource(
            when {
                !config.hasPasscode -> R.string.set_an_app_passcode_first_the_d014e0
                config.hasDuress -> R.string.entering_this_passcode_at_the_d6cbda
                else -> R.string.optional_if_you_ever_enter_this_1aa9ca
            },
        )
        Text(duressFooter, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        // What the wipe does to the other devices of the account (the same notes as under "Reset identity").
        val devices by engine.ownDevices.collectAsState()
        val aboutDevices = when {
            engine.localDevice != 1 -> stringResource(R.string.it_wipes_only_this_device_your_ffcede)
            devices.size > 1 -> stringResource(R.string.it_wipes_only_this_device_your_6b3c50)
            else -> null
        }
        if (aboutDevices != null) Text(aboutDevices, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary, modifier = Modifier.padding(top = 4.dp))
    }

    flow?.let { f -> PasscodeForm(f, controller, onDone = { flow = null }) }
    if (pickAutoLock) {
        SecureMenuDialog(
            title = stringResource(R.string.auto_lock_e0a303),
            entries = AutoLock.entries.map { a ->
                MenuEntry(autoLockLabel(a)) {
                    autoLockError = null
                    // Only a longer time is a loosening: it asks the device lock first, a shorter one goes through.
                    if (config.autoLock.loosens(a)) confirmDevice(autoLockReason) { c -> applyAutoLock(a, c) } else applyAutoLock(a, null)
                }
            },
            onDismiss = { pickAutoLock = false },
        )
    }
}

@Composable
private fun autoLockLabel(a: AutoLock): String = stringResource(
    when (a) {
        AutoLock.IMMEDIATELY -> R.string.immediately_0fe556
        AutoLock.ONE_MINUTE -> R.string.after_1_minute_2c3dc5
        AutoLock.FIVE_MINUTES -> R.string.after_5_minutes_2584b3
        AutoLock.FIFTEEN_MINUTES -> R.string.after_15_minutes_a93357
    },
)

@Composable
private fun PasscodeForm(flow: Flow, controller: LockController, onDone: () -> Unit) {
    val needsCurrent = flow != Flow.SET
    val needsNew = flow != Flow.REMOVE && flow != Flow.REMOVE_DURESS
    val duress = flow == Flow.SET_DURESS || flow == Flow.CHANGE_DURESS
    var current by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var working by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val confirmDevice = rememberDeviceConfirm()
    val firstReason = stringResource(R.string.confirm_it_is_you_before_an_app_1c2c16)

    val min = PasscodeRules.MIN_LENGTH
    val messages = mapOf(
        PasscodeError.TOO_SHORT to stringResource(R.string.passcode_must_be_at_least_lld_190056, min),
        PasscodeError.TOO_WEAK to stringResource(R.string.that_passcode_is_too_easy_to_ce68dc),
        PasscodeError.REAL_INCORRECT to stringResource(R.string.that_isn_t_your_current_passcode_9347e5),
        PasscodeError.TOO_SIMILAR_TO_REAL to stringResource(R.string.too_close_to_your_real_passcode_5f9c61),
        PasscodeError.SAME_AS_EXISTING to stringResource(R.string.duress_passcode_can_t_match_your_122641),
        PasscodeError.NOT_CONFIRMED to stringResource(R.string.could_not_confirm_it_is_you_58874e),
        PasscodeError.UNAVAILABLE to stringResource(R.string.could_not_check_the_passcode_e35a20),
    )
    val context = LocalContext.current
    val generic = stringResource(R.string.couldn_t_save_the_passcode_try_4cf8e3)

    val canSave = (!needsCurrent || current.isNotEmpty()) &&
        (!needsNew || (new.isNotEmpty() && PasscodeRules.length(new) >= min && new == confirm))

    fun perform(confirmation: Confirmation?) {
        working = true
        error = null
        val cur = current
        val next = new
        scope.launch {
            try {
                // Argon2id, a quarter of a second or more: not on the main thread.
                withContext(Dispatchers.Default) {
                    when (flow) {
                        Flow.SET -> controller.setPasscode(next, null, confirmation)
                        Flow.CHANGE -> controller.setPasscode(next, cur)
                        Flow.REMOVE -> controller.removePasscode(cur)
                        Flow.SET_DURESS, Flow.CHANGE_DURESS -> controller.setDuressPasscode(next, cur)
                        Flow.REMOVE_DURESS -> controller.removeDuressPasscode(cur)
                    }
                }
                current = ""
                new = ""
                confirm = ""
                onDone()
            } catch (e: PasscodeException) {
                error = if (e.error == PasscodeError.LOCKED_OUT) {
                    context.getString(R.string.too_many_failed_attempts_try_009a74, DateFormat.getTimeFormat(context).format(Date(e.retryAtMillis)))
                } else {
                    messages[e.error] ?: generic
                }
            } finally {
                working = false
            }
        }
    }

    fun save() {
        if (!canSave || working) return
        // The first passcode has no current one to ask for, so the device lock is asked instead; every other form asks for the passcode.
        if (flow == Flow.SET) {
            confirmDevice(firstReason) { c -> if (c is Confirmation.Cancelled) error = messages[PasscodeError.NOT_CONFIRMED] else perform(c) }
        } else {
            perform(null)
        }
    }

    val title = stringResource(
        when (flow) {
            Flow.SET, Flow.CHANGE -> R.string.set_app_passcode_5d0944
            Flow.REMOVE -> R.string.remove_passcode_9c1926
            Flow.REMOVE_DURESS -> R.string.remove_duress_passcode_750a92
            Flow.SET_DURESS, Flow.CHANGE_DURESS -> R.string.set_duress_passcode_1441e2
        },
    )
    SecureDialog(
        title = title,
        onDismiss = { if (!working) onDone() },
        confirm = { TextButton(onClick = ::save, enabled = canSave && !working) { Text(stringResource(R.string.save_1509f5)) } },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (duress) Text(stringResource(R.string.confirm_your_real_passcode_to_65ec80), style = MaterialTheme.typography.bodySmall)
            if (needsCurrent) SecretField(stringResource(R.string.current_passcode_ff27d4), current, !working, if (needsNew) ImeAction.Next else ImeAction.Done, ::save) { current = it }
            if (needsNew) {
                SecretField(stringResource(if (duress) R.string.new_duress_passcode_644072 else R.string.new_passcode_b3e041), new, !working, ImeAction.Next, ::save) { new = it }
                SecretField(stringResource(R.string.confirm_eebdd2), confirm, !working, ImeAction.Done, ::save) { confirm = it }
                Text(
                    if (duress) stringResource(R.string.at_least_lld_characters_if_you_fca806, min) else stringResource(R.string.at_least_lld_characters_pizzini_8b4c0a, min),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            error?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
        }
    }
}

@Composable
private fun SecretField(label: String, value: String, enabled: Boolean, ime: ImeAction, onDone: () -> Unit, onChange: (String) -> Unit) {
    NoKeyboardLearning {
        OutlinedTextField(
            value = value,
            onValueChange = onChange,
            label = { Text(label) },
            singleLine = true,
            enabled = enabled,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ime, autoCorrectEnabled = false),
            keyboardActions = KeyboardActions(onDone = { onDone() }),
            modifier = Modifier.fillMaxWidth(),
        )
    }
}
