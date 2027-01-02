package app.pizzini.android.ui

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.pizzini.android.R
import app.pizzini.android.lock.Confirmation
import app.pizzini.android.lock.ConfirmedPresence
import app.pizzini.android.qr.QrCodes
import app.pizzini.android.qr.QrMatrix
import app.pizzini.ffi.TransferFailureRecord

/**
 * "Confirm it is you" (the Android counterpart of Face ID or the passcode before a backup, a transfer or a link): the system's
 * confirm device credential screen, which takes the PIN, pattern or password of the phone and the biometrics it allows. Every call
 * asks afresh and hands back its own [ConfirmedPresence], which the sensitive action redeems; nothing is remembered between calls.
 * Without a screen lock there is nothing to confirm with, and the caller says so. No new library: this is `KeyguardManager`.
 */
@Composable
fun rememberDeviceConfirm(): (reason: String, result: (Confirmation) -> Unit) -> Unit {
    val context = LocalContext.current
    var pending by remember { mutableStateOf<((Confirmation) -> Unit)?>(null) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        val cb = pending
        pending = null
        // The token is issued here, when the screen returns, so its 120 seconds start at the confirmation and not at the tap.
        cb?.invoke(if (r.resultCode == Activity.RESULT_OK) Confirmation.Confirmed(ConfirmedPresence(SystemClock::elapsedRealtime)) else Confirmation.Cancelled)
    }
    val title = stringResource(R.string.pizzini_a05644)
    return { reason, result ->
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val intent = if (km.isDeviceSecure) km.createConfirmDeviceCredentialIntent(title, reason) else null
        if (intent == null) {
            result(Confirmation.Unavailable)
        } else {
            pending = result
            launcher.launch(intent)
        }
    }
}

/** A QR code, black on white with a quiet zone in light and dark mode (scanners need the contrast). */
@Composable
fun QrImage(text: String, description: String, modifier: Modifier = Modifier) {
    val matrix: QrMatrix? = remember(text) { runCatching { QrCodes.encode(text) }.getOrNull() }
    if (matrix == null) {
        Text(stringResource(R.string.could_not_render_qr_a57099))
        return
    }
    Canvas(modifier.fillMaxWidth().aspectRatio(1f).background(Color.White).padding(12.dp).semantics { contentDescription = description }) {
        val cell = size.width / matrix.size
        for (y in 0 until matrix.size) for (x in 0 until matrix.size) {
            if (matrix[x, y]) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
        }
    }
}

/** The six digits both devices show, and the two answers (`CheckNumberView`). */
@Composable
fun CheckNumberPanel(number: String, note: String, confirmTitle: String, onMatch: () -> Unit, onDiffer: () -> Unit) {
    val spoken = number.toList().joinToString(" ")
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(stringResource(R.string.compare_the_numbers_b01a0c), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text(stringResource(R.string.both_phones_must_show_the_same_e62c38), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        Text(note, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
        Text(
            number,
            fontSize = 44.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(vertical = 8.dp).semantics { contentDescription = spoken },
        )
        Button(onClick = onMatch, modifier = Modifier.fillMaxWidth()) { Text(confirmTitle) }
        OutlinedButton(onClick = onDiffer, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.the_numbers_are_different_85cddf)) }
    }
}

/** What went wrong in a transfer or a link, in the words of the iOS app. */
@Composable
fun transferFailureText(f: TransferFailureRecord): String = when (f) {
    TransferFailureRecord.NOT_FOUND -> stringResource(R.string.couldn_t_find_the_new_phone_keep_8ea5ad)
    TransferFailureRecord.CANCELLED -> stringResource(R.string.the_transfer_was_cancelled_58cc06)
    TransferFailureRecord.NUMBERS_DIFFER -> stringResource(R.string.the_numbers_did_not_match_so_the_02eb59)
    TransferFailureRecord.CONNECTION_LOST -> stringResource(R.string.the_connection_was_lost_before_14ddd0)
    TransferFailureRecord.REJECTED_BY_NEW_PHONE -> stringResource(R.string.the_new_phone_could_not_take_0529d9)
    TransferFailureRecord.NOT_EMPTY -> stringResource(R.string.pizzini_already_has_data_on_this_a2342b)
    TransferFailureRecord.NEWER_THAN_APP -> stringResource(R.string.the_other_phone_has_a_newer_a7f322)
    TransferFailureRecord.NOT_ON_LOCAL_NETWORK -> stringResource(R.string.the_other_phone_is_not_on_your_0bbce9)
    TransferFailureRecord.NOT_ENOUGH_SPACE -> stringResource(R.string.this_phone_does_not_have_enough_ebdacd)
    TransferFailureRecord.TOO_MANY_ATTEMPTS -> stringResource(R.string.several_connection_attempts_to_3de2f2)
    TransferFailureRecord.OTHER -> stringResource(R.string.the_transfer_failed_nothing_was_d5c6e0)
}

/** A line of text with a space above it, for the intro steps. */
@Composable
fun StepText(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp))
}

@Composable
fun GapSmall() = Spacer(Modifier.height(8.dp))
