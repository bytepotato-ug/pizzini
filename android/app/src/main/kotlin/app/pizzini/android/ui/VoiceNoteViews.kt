package app.pizzini.android.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import app.pizzini.android.R
import app.pizzini.android.engine.AttachmentInfo
import app.pizzini.android.voice.CafAudio
import app.pizzini.android.voice.VoiceNotes
import app.pizzini.android.voice.VoicePlayback
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Wires the recorder to this chat: the microphone permission, the send path, leaving the screen (recording and draft are
 * dropped) and going to the background (a recording is discarded, never sent).
 */
@Composable
fun VoiceNoteBinding(onSend: (VoiceNotes.Draft) -> Boolean) {
    val context = LocalContext.current
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { VoiceNotes.permissionResolved(it) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {
        VoiceNotes.onFinished = onSend
        VoiceNotes.requestPermission = {
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                VoiceNotes.permissionResolved(true)
            } else {
                permission.launch(Manifest.permission.RECORD_AUDIO)
            }
        }
        val obs = LifecycleEventObserver { _, e ->
            if (e == Lifecycle.Event.ON_STOP) { VoiceNotes.backgrounded(); VoicePlayback.stop() }
        }
        lifecycle.addObserver(obs)
        onDispose {
            lifecycle.removeObserver(obs)
            VoiceNotes.leaveScreen()
            VoicePlayback.stop()
        }
    }
}

/** The microphone: press and hold to record, slide left to cancel, let go to send. */
@Composable
fun MicButton() {
    val density = LocalDensity.current
    val label = stringResource(R.string.record_a_voice_message_970f8d)
    val hint = stringResource(R.string.touch_and_hold_to_record_slide_d1eb5a)
    val ui by VoiceNotes.ui.collectAsState()
    Box(
        Modifier
            .size(PizziniStyle.target)
            .clip(CircleShape)
            .background(if (ui.recording) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
            .semantics { contentDescription = label; stateDescription = hint }
            .pointerInput(Unit) {
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)
                    down.consume()
                    VoiceNotes.pressBegan()
                    var ended = false
                    try {
                        while (true) {
                            val ev = awaitPointerEvent()
                            val c = ev.changes.firstOrNull { it.id == down.id }
                            if (c == null) { VoiceNotes.touchCancelled(); ended = true; break }
                            val dx = with(density) { (c.position.x - down.position.x).toDp().value }
                            VoiceNotes.dragMoved(dx)
                            c.consume()
                            if (!c.pressed) { VoiceNotes.released(); ended = true; break }
                        }
                    } finally {
                        // The gesture was cancelled (the button left the screen, the system took the touch): never send.
                        if (!ended) VoiceNotes.touchCancelled()
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            painterResource(R.drawable.ic_mic),
            contentDescription = null,
            tint = if (ui.recording) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onPrimary,
        )
    }
}

/** Replaces the text field while recording: the elapsed time and how to cancel. */
@Composable
fun RecordingStrip(ui: VoiceNotes.Ui, modifier: Modifier = Modifier) {
    val desc = stringResource(R.string.recording_16c188, VoiceNotes.format(ui.elapsed))
    Row(
        modifier.semantics { contentDescription = desc }.padding(horizontal = 8.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(10.dp).clip(CircleShape).background(MaterialTheme.colorScheme.error))
        Text(VoiceNotes.format(ui.elapsed), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
        Text(
            if (ui.willCancel) stringResource(R.string.release_to_cancel_c7386f) else "‹ " + stringResource(R.string.slide_to_cancel_9dbad6),
            style = MaterialTheme.typography.bodyMedium,
            color = if (ui.willCancel) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** A recording that waits to be sent (limit reached, or the send failed): send or discard, never sent on its own. */
@Composable
fun DraftStrip(seconds: Double, modifier: Modifier = Modifier) {
    val discard = stringResource(R.string.discard_voice_message_61fd2b)
    Row(modifier.padding(horizontal = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        ToolbarAction(R.drawable.ic_close, discard, VoiceNotes::discardDraft)
        Text(stringResource(R.string.voice_message_830c1e, VoiceNotes.format(seconds)), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        val sendLabel = stringResource(R.string.send_message_93a26b)
        FilledIconButton(onClick = VoiceNotes::sendDraft, modifier = Modifier.size(PizziniStyle.target)) {
            Icon(painterResource(R.drawable.ic_send), sendLabel)
        }
    }
}

/** The one line hint above the message field. */
@Composable
fun VoiceHint(hint: VoiceNotes.Hint) {
    val context = LocalContext.current
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(
                when (hint) {
                    VoiceNotes.Hint.PERMISSION_DENIED -> stringResource(R.string.microphone_access_is_off_turn_it_33a1c7)
                    VoiceNotes.Hint.TOO_SHORT -> stringResource(R.string.touch_and_hold_the_microphone_to_099160)
                    VoiceNotes.Hint.LIMIT_REACHED -> stringResource(R.string.the_five_minute_limit_was_b3c4cb)
                    VoiceNotes.Hint.SEND_FAILED -> stringResource(R.string.couldn_t_send_the_voice_message_a19e79)
                },
                style = MaterialTheme.typography.labelMedium,
                color = if (hint == VoiceNotes.Hint.SEND_FAILED) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (hint == VoiceNotes.Hint.PERMISSION_DENIED) {
                TextButton(onClick = {
                    context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                }) { Text(stringResource(R.string.open_settings_3f9401)) }
            }
        }
        val dismiss = stringResource(R.string.dismiss_48845b)
        ToolbarAction(R.drawable.ic_close, dismiss, VoiceNotes::clearHint)
    }
}

/**
 * A voice note in a bubble. The duration comes from the CAF header (read with the bounds-checked parser, no decoder);
 * the audio is decoded only on a tap of play, and only when the header says it is a short Opus voice note. A tap elsewhere
 * on the tile opens the file dialog ("Save a copy") as for any file.
 */
@Composable
fun VoiceNoteTile(rowId: String, a: AttachmentInfo, onFile: () -> Unit, bytes: (String) -> ByteArray?) {
    val header by produceState<CafAudio.Info?>(initialValue = null, rowId, a.available) {
        if (!a.available || a.size > CafAudio.MAX_FILE_BYTES) return@produceState
        value = withContext(Dispatchers.IO) {
            try { bytes(rowId)?.let { CafAudio.info(it) } } catch (e: CafAudio.CafException) { null }
        }
    }
    val now by VoicePlayback.now.collectAsState()
    val playing = now?.key == rowId
    val scope = rememberCoroutineScope()
    var failed by remember(rowId) { mutableStateOf(false) }
    val playable = header?.let { CafAudio.isPlayableVoiceNote(it) } == true
    val playLabel = if (playing) stringResource(R.string.pause_voice_message_bc3690) else stringResource(R.string.play_voice_message_85e5f0)
    Row(
        Modifier.clickable(onClick = onFile).padding(bottom = 4.dp).width(304.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier
                .size(PizziniStyle.target)
                .clip(CircleShape)
                .border(1.dp, MaterialTheme.colorScheme.outline, CircleShape)
                .clickable(enabled = a.available && playable) {
                    if (playing) {
                        VoicePlayback.stop()
                    } else {
                        scope.launch {
                            val data = withContext(Dispatchers.IO) { bytes(rowId) }
                            failed = data == null || !VoicePlayback.play(rowId, data)
                        }
                    }
                }
                .semantics { contentDescription = playLabel },
            contentAlignment = Alignment.Center,
        ) { Text(if (playing) "❚❚" else "▶", style = MaterialTheme.typography.titleSmall) }
        Column(Modifier.weight(1f)) {
            LinearProgressIndicator(
                progress = { (now?.takeIf { playing }?.progress ?: 0.0).toFloat() },
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(2.dp)),
            )
            Text(
                when {
                    a.saveFailed -> stringResource(R.string.this_file_could_not_be_saved_on_099486)
                    !a.available -> stringResource(R.string.audio_is_no_longer_on_this_phone_21c782)
                    failed || (header != null && !playable) -> stringResource(R.string.can_t_play_this_voice_message_19855a)
                    else -> header?.durationSeconds?.let(VoiceNotes::format) ?: stringResource(R.string.voice_message_f6933d)
                },
                style = MaterialTheme.typography.labelSmall,
                color = if (!a.available || failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp),
            )
        }
    }
}
