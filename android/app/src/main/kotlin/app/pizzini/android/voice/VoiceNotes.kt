package app.pizzini.android.voice

import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The press and hold recorder of a chat (counterpart of `VoiceNoteRecorder.swift`). It owns the microphone and the
 * recording in progress; every decision is [VoiceNoteMachine]'s. The recording lives in memory only and is dropped when it is
 * cancelled, discarded, sent, or the chat is left. Nothing is ever written to a shared location.
 *
 * Main thread only.
 */
object VoiceNotes {
    enum class Hint { PERMISSION_DENIED, TOO_SHORT, LIMIT_REACHED, SEND_FAILED }

    /** A finished recording that was not sent; it is sent only by an explicit tap and dropped when the chat is left. */
    class Draft(val caf: ByteArray, val seconds: Double)

    data class Ui(
        val recording: Boolean = false,
        val awaitingPermission: Boolean = false,
        val elapsed: Double = 0.0,
        val willCancel: Boolean = false,
        val hint: Hint? = null,
        val draftSeconds: Double? = null,
    )

    private val main = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val machine = VoiceNoteMachine()
    private var recorder: OpusCodec.Recorder? = null
    private var ticker: Job? = null
    private var draft: Draft? = null
    private var hint: Hint? = null
    private val _ui = MutableStateFlow(Ui())
    val ui: StateFlow<Ui> = _ui.asStateFlow()

    /** Asks for the microphone; must end in [permissionResolved]. Set by the chat screen. */
    var requestPermission: (() -> Unit)? = null

    /** Takes a finished recording; true when it took responsibility for sending it. Set by the chat screen. */
    var onFinished: ((Draft) -> Boolean)? = null

    /** Test seam: starts the microphone. */
    internal var recorderFactory: () -> OpusCodec.Recorder = { OpusCodec.Recorder() }

    fun pressBegan() { hint = null; send(VoiceNoteMachine.Event.PressBegan) }
    fun dragMoved(dp: Float) = send(VoiceNoteMachine.Event.DragMoved(dp))
    fun released() = send(VoiceNoteMachine.Event.Released)
    fun touchCancelled() = send(VoiceNoteMachine.Event.Cancelled)
    fun permissionResolved(granted: Boolean) = send(VoiceNoteMachine.Event.PermissionResolved(granted))
    fun backgrounded() = send(VoiceNoteMachine.Event.Backgrounded)
    fun clearHint() { hint = null; publish() }

    /** Leaving the chat: stop and discard the recording and any draft. */
    fun leaveScreen() {
        if (machine.isBusy) send(VoiceNoteMachine.Event.Interrupted)
        draft = null
        hint = null
        requestPermission = null
        onFinished = null
        publish()
    }

    /** The duress wipe and Reset identity: stop recording and playback, drop the draft. Safe from any thread. */
    fun wipe() {
        val run = Runnable {
            send(VoiceNoteMachine.Event.Wipe)
            draft = null
            hint = null
            publish()
            VoicePlayback.stop()
        }
        if (Looper.myLooper() == Looper.getMainLooper()) run.run() else main.post(run)
    }

    fun sendDraft() {
        val d = draft ?: return
        if (onFinished?.invoke(d) == true) { draft = null; hint = null } else hint = Hint.SEND_FAILED
        publish()
    }

    fun discardDraft() { draft = null; publish() }

    /** The send path could not take the recording after all: keep it as a draft with the hint. */
    fun keepAsDraft(d: Draft) { draft = d; hint = Hint.SEND_FAILED; publish() }

    private fun send(event: VoiceNoteMachine.Event) {
        for (e in machine.handle(event)) perform(e)
        publish()
    }

    private fun perform(effect: VoiceNoteMachine.Effect) {
        when (effect) {
            VoiceNoteMachine.Effect.REQUEST_PERMISSION -> requestPermission?.invoke() ?: send(VoiceNoteMachine.Event.PermissionResolved(false))
            VoiceNoteMachine.Effect.START_RECORDER -> startRecorder()
            VoiceNoteMachine.Effect.STOP_AND_SEND -> finish(send = true)
            VoiceNoteMachine.Effect.STOP_AND_KEEP_DRAFT -> finish(send = false).also { hint = Hint.LIMIT_REACHED }
            VoiceNoteMachine.Effect.STOP_AND_DISCARD -> { ticker?.cancel(); recorder?.cancel(); recorder = null }
            VoiceNoteMachine.Effect.SHOW_PERMISSION_DENIED -> hint = Hint.PERMISSION_DENIED
            VoiceNoteMachine.Effect.SHOW_TOO_SHORT -> hint = Hint.TOO_SHORT
        }
    }

    private fun startRecorder() {
        VoicePlayback.stop()
        val r = recorderFactory()
        if (!r.start()) {
            send(VoiceNoteMachine.Event.RecorderFailed)
            return
        }
        recorder = r
        ticker = scope.launch {
            while (isActive) {
                delay(100)
                send(VoiceNoteMachine.Event.Tick(r.elapsedSeconds))
            }
        }
    }

    private fun finish(send: Boolean) {
        ticker?.cancel()
        val r = recorder ?: return
        recorder = null
        scope.launch {
            val rec = withContext(Dispatchers.IO) { r.stop() }
            if (rec == null) {
                send(VoiceNoteMachine.Event.RecorderFailed)
                return@launch
            }
            val d = Draft(rec.caf, rec.seconds)
            if (send && onFinished?.invoke(d) == true) {
                draft = null
            } else {
                draft = d
                if (send) hint = Hint.SEND_FAILED
            }
            publish()
        }
    }

    private fun publish() {
        val s = machine.state
        _ui.value = Ui(
            recording = s is VoiceNoteMachine.State.Recording,
            awaitingPermission = s is VoiceNoteMachine.State.AwaitingPermission,
            elapsed = (s as? VoiceNoteMachine.State.Recording)?.elapsed ?: 0.0,
            willCancel = (s as? VoiceNoteMachine.State.Recording)?.willCancel ?: false,
            hint = hint,
            draftSeconds = draft?.seconds,
        )
    }

    /** "m:ss", as `VoiceNote.format` on iOS. */
    fun format(seconds: Double): String {
        val s = seconds.toLong().coerceAtLeast(0)
        return "%d:%02d".format(s / 60, s % 60)
    }
}

/** One voice note plays at a time. A received note is decoded only when the user taps play. */
object VoicePlayback {
    data class Now(val key: String, val progress: Double)

    private val _now = MutableStateFlow<Now?>(null)
    val now: StateFlow<Now?> = _now.asStateFlow()
    private var player: OpusCodec.Player? = null
    /** The decoder, replaceable so a test can make it fail the way a low-memory device does. */
    internal var decoder: (ByteArray) -> OpusCodec.Decoded = OpusCodec::decode
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    /** Decodes and plays [caf]; false when it is not a playable voice note (the header is checked before any decoding). */
    suspend fun play(key: String, caf: ByteArray): Boolean {
        stop()
        val decoded = withContext(Dispatchers.Default) {
            try {
                if (!CafAudio.isPlayableVoiceNote(CafAudio.info(caf))) null else decoder(caf)
            } catch (e: Throwable) {
                // Includes OutOfMemoryError: a note that cannot be decoded is not played, it must not take the app down.
                null
            }
        } ?: return false
        _now.value = Now(key, 0.0)
        val p = OpusCodec.Player(decoded,
            onProgress = { f -> scope.launch { if (_now.value?.key == key) _now.value = Now(key, f) } },
            onEnd = { scope.launch { if (_now.value?.key == key) _now.value = null } })
        player = p
        p.start()
        return true
    }

    fun stop() {
        player?.stop()
        player = null
        _now.value = null
    }
}
