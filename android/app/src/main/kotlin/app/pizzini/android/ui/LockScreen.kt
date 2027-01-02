package app.pizzini.android.ui

import android.text.format.DateFormat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.lock.LockCoordinator
import app.pizzini.android.lock.PasscodeOutcome
import app.pizzini.android.security.CompatState
import app.pizzini.android.security.KeystoreCompat
import java.util.Date
import kotlinx.coroutines.launch

/**
 * The lock screen (`LockOverlayView.swift` and `PasscodeEntryView.swift`). It REPLACES the app's screens while the lock is up
 * (nothing underneath is composed, so there is nothing for a screen reader or a layout inspector to find), and it is part of the
 * activity's window, so `FLAG_SECURE` covers it.
 *
 * There is no hint that a duress passcode exists, and a duress entry looks exactly like an unlock: the same spinner for the
 * same time ([LockCoordinator.LATENCY_CEILING_MILLIS]), then the app, which is now empty. The entry is never saved by the
 * system (`remember`, not `rememberSaveable`) and the keyboard does not learn from it.
 */
@Composable
fun LockScreen(lock: LockCoordinator) {
    var entry by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val focus = remember { FocusRequester() }
    val context = LocalContext.current
    val incorrect = stringResource(R.string.incorrect_passcode_fa9b45)
    val asksForCredential = KeystoreCompat.of(context.noBackupFilesDir).state().let { it == CompatState.NEEDED || it == CompatState.ASKED || it == CompatState.DB_RELAXED }
    val unavailable = stringResource(
        if (asksForCredential) R.string.this_phone_only_releases_pizzini_4f649a
        else R.string.pizzini_can_t_unlock_its_719f6d,
    )
    val tooMany = R.string.too_many_failed_attempts_try_009a74

    fun submit() {
        // Synchronously against re-entry, before the coroutine starts: a panicked second tap must not get in behind the first.
        if (entry.isEmpty() || working) return
        working = true
        error = null
        val typed = entry
        scope.launch {
            // The coordinator reports a failing lock state as Unavailable; this is the last net so no entry can end the app.
            val outcome = try {
                lock.submit(typed)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                PasscodeOutcome.Unavailable
            }
            entry = ""
            working = false
            error = when (outcome) {
                PasscodeOutcome.Wrong -> incorrect
                is PasscodeOutcome.LockedOut -> context.getString(tooMany, DateFormat.getTimeFormat(context).format(Date(outcome.retryAtMillis)))
                PasscodeOutcome.Unavailable -> {
                    // The lock key shares the marker: once its request for the credential unlock was on screen, the user has been asked.
                    if (asksForCredential) runCatching { KeystoreCompat.of(context.noBackupFilesDir).markAsked() }
                    unavailable
                }
                PasscodeOutcome.Unlocked, PasscodeOutcome.Duress -> null
            }
        }
    }

    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }

    Column(
        Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing).imePadding()
            .verticalScroll(rememberScrollState()).padding(PizziniStyle.page),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(stringResource(R.string.pizzini_is_locked_01d76d), style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
        Text(
            stringResource(R.string.enter_your_passcode_to_read_your_285850),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 8.dp),
        )
        Spacer(Modifier.height(24.dp))
        NoKeyboardLearning {
            OutlinedTextField(
                value = entry,
                onValueChange = { if (!working) entry = it },
                label = { Text(stringResource(R.string.passcode_56c371)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Go, autoCorrectEnabled = false),
                keyboardActions = KeyboardActions(onGo = { submit() }),
                enabled = !working,
                modifier = Modifier.fillMaxWidth().focusRequester(focus),
            )
        }
        error?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 12.dp).semantics { liveRegion = LiveRegionMode.Polite })
        }
        Spacer(Modifier.height(24.dp))
        Button(onClick = ::submit, enabled = !working && entry.isNotEmpty(), modifier = Modifier.fillMaxWidth()) {
            if (working) CircularProgressIndicator(Modifier.height(20.dp)) else Text(stringResource(R.string.unlock_4ac709))
        }
    }
}
