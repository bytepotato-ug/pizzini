package app.pizzini.android.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.engine.Messaging
import app.pizzini.android.qr.QrCodes
import app.pizzini.android.qr.QrMatrix

/** The own contact card: QR code and copyable text (PROTOCOL 4.2). The other side scans it, then shows theirs. */
@Composable
fun MyCardScreen(messaging: Messaging, onBack: () -> Unit) {
    val text = remember { messaging.ownCardText() }
    val matrix: QrMatrix? = remember(text) { runCatching { QrCodes.encode(text) }.getOrNull() }
    val context = LocalContext.current
    var copied by remember { mutableStateOf(false) }
    val qrDescription = stringResource(R.string.pizzini_contact_qr_e1977d)
    ScreenFrame(title = stringResource(R.string.your_qr_code_38dfcd), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(stringResource(R.string.show_this_only_to_the_person_you_c9b37e), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(bottom = 16.dp))
            if (matrix == null) {
                Text(stringResource(R.string.could_not_render_qr_a57099))
            } else {
                // Always black on white with a quiet zone, also in dark mode: scanners need the contrast.
                Canvas(
                    Modifier.widthIn(max = 400.dp).fillMaxWidth().aspectRatio(1f).background(Color.White).padding(16.dp).semantics { contentDescription = qrDescription },
                ) {
                    val cell = size.width / matrix.size
                    for (y in 0 until matrix.size) for (x in 0 until matrix.size) {
                        if (matrix[x, y]) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
                    }
                }
            }
            Spacer(Modifier.height(PizziniStyle.section))
            Button(onClick = {
                copySensitive(context, text)
                copied = true
            }) { Text(if (copied) stringResource(R.string.copied_8d525e) else stringResource(R.string.copy_as_text_a1e9fc)) }
            Text(
                stringResource(R.string.they_scan_this_with_pizzini_then_78610f),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 16.dp),
            )
            Text(
                text,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.padding(vertical = 16.dp),
            )
        }
    }
}

/**
 * Copy [text], tell Android it is sensitive (the keyboard and the clipboard preview do not show it), and take it off the
 * clipboard again after [ClipboardExpiry.LIFETIME_MILLIS].
 */
fun copySensitive(context: Context, text: String) {
    val cm = context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    // The label tells our copy apart later without reading the content, which Android would announce to the user.
    val label = "Pizzini-${SystemClock.elapsedRealtimeNanos()}"
    val clip = ClipData.newPlainText(label, text)
    val sensitive = if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE"
    clip.description.extras = PersistableBundle().apply { putBoolean(sensitive, true) }
    cm.setPrimaryClip(clip)
    copiedCard.copied(label, { cm.primaryClipDescription?.label?.toString() }, cm::clearPrimaryClip)
    Handler(Looper.getMainLooper()).postDelayed({ copiedCard.check() }, ClipboardExpiry.LIFETIME_MILLIS)
}
