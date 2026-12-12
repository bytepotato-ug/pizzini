package app.pizzini.android.voice

/**
 * Hardware free state machine of the press and hold voice recorder, rule for rule the one of
 * `pizzini/pizzini/VoiceNotes/VoiceNoteMachine.swift`:
 * - Press and hold starts the flow; the first press may wait for the microphone permission prompt. A finger lifted while the
 *   prompt is up records nothing.
 * - Sliding left past [CANCEL_THRESHOLD_DP] arms cancel; letting go there discards. Sliding back disarms it.
 * - Letting go before [MIN_SECONDS] discards (and hints).
 * - Reaching [MAX_SECONDS] stops and KEEPS the recording as a draft that is never sent on its own.
 * - Going to the background, a lost touch, an audio interruption, a recorder failure and the wipe stop and DISCARD;
 *   none of them ever sends.
 */
class VoiceNoteMachine {
    companion object {
        const val MAX_SECONDS = 5 * 60.0
        const val MIN_SECONDS = 1.0
        /** Horizontal drag (dp, negative is left) that arms cancel; iOS uses -80 points. */
        const val CANCEL_THRESHOLD_DP = -80f
    }

    sealed interface State {
        data object Idle : State
        /** [held] is false once the finger was lifted during the prompt. */
        data class AwaitingPermission(val held: Boolean) : State
        data class Recording(val elapsed: Double, val willCancel: Boolean) : State
    }

    sealed interface Event {
        data object PressBegan : Event
        data class PermissionResolved(val granted: Boolean) : Event
        data class DragMoved(val horizontalDp: Float) : Event
        data class Tick(val elapsed: Double) : Event
        data object Released : Event
        /** The touch was cancelled by the system or the button went away. */
        data object Cancelled : Event
        /** The app left the screen (the permission dialog does not count: Android keeps the activity resumed under it). */
        data object Backgrounded : Event
        data object Interrupted : Event
        data object RecorderFailed : Event
        data object Wipe : Event
    }

    enum class Effect { REQUEST_PERMISSION, START_RECORDER, STOP_AND_SEND, STOP_AND_KEEP_DRAFT, STOP_AND_DISCARD, SHOW_PERMISSION_DENIED, SHOW_TOO_SHORT }

    var state: State = State.Idle
        private set

    val isRecording: Boolean get() = state is State.Recording
    val isBusy: Boolean get() = state != State.Idle

    fun handle(event: Event): List<Effect> {
        val s = state
        return when {
            s is State.Idle && event is Event.PressBegan -> {
                state = State.AwaitingPermission(held = true)
                listOf(Effect.REQUEST_PERMISSION)
            }
            s is State.AwaitingPermission && event is Event.PermissionResolved -> when {
                !event.granted -> { state = State.Idle; listOf(Effect.SHOW_PERMISSION_DENIED) }
                !s.held -> { state = State.Idle; listOf(Effect.SHOW_TOO_SHORT) }
                else -> { state = State.Recording(0.0, false); listOf(Effect.START_RECORDER) }
            }
            s is State.AwaitingPermission && (event is Event.Released || event is Event.Cancelled) -> {
                state = State.AwaitingPermission(held = false)
                emptyList()
            }
            s is State.Recording && event is Event.DragMoved -> {
                state = State.Recording(s.elapsed, event.horizontalDp <= CANCEL_THRESHOLD_DP)
                emptyList()
            }
            s is State.Recording && event is Event.Tick -> {
                if (event.elapsed >= MAX_SECONDS) {
                    state = State.Idle
                    listOf(if (s.willCancel) Effect.STOP_AND_DISCARD else Effect.STOP_AND_KEEP_DRAFT)
                } else {
                    state = State.Recording(event.elapsed, s.willCancel)
                    emptyList()
                }
            }
            s is State.Recording && event is Event.Released -> {
                state = State.Idle
                when {
                    s.willCancel -> listOf(Effect.STOP_AND_DISCARD)
                    s.elapsed < MIN_SECONDS -> listOf(Effect.STOP_AND_DISCARD, Effect.SHOW_TOO_SHORT)
                    else -> listOf(Effect.STOP_AND_SEND)
                }
            }
            s is State.Recording && (event is Event.Backgrounded || event is Event.Interrupted || event is Event.Cancelled ||
                event is Event.RecorderFailed || event is Event.Wipe) -> {
                state = State.Idle
                listOf(Effect.STOP_AND_DISCARD)
            }
            s is State.AwaitingPermission && (event is Event.Backgrounded || event is Event.Interrupted ||
                event is Event.RecorderFailed || event is Event.Wipe) -> {
                state = State.Idle
                emptyList()
            }
            else -> emptyList()
        }
    }
}
