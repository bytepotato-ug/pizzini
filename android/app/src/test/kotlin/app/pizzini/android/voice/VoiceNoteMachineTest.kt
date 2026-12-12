package app.pizzini.android.voice

import app.pizzini.android.voice.VoiceNoteMachine.Effect
import app.pizzini.android.voice.VoiceNoteMachine.Event
import app.pizzini.android.voice.VoiceNoteMachine.State
import org.junit.Assert.assertEquals
import org.junit.Test

/** The rules of `VoiceNoteMachine.swift`, the cases of `pizzini/pizziniTests/VoiceNoteTests.swift`. */
class VoiceNoteMachineTest {
    private fun recording(): VoiceNoteMachine = VoiceNoteMachine().apply {
        handle(Event.PressBegan); handle(Event.PermissionResolved(true))
    }

    @Test
    fun pressHoldAndReleaseSends() {
        val m = VoiceNoteMachine()
        assertEquals(listOf(Effect.REQUEST_PERMISSION), m.handle(Event.PressBegan))
        assertEquals(listOf(Effect.START_RECORDER), m.handle(Event.PermissionResolved(true)))
        m.handle(Event.Tick(3.0))
        assertEquals(listOf(Effect.STOP_AND_SEND), m.handle(Event.Released))
        assertEquals(State.Idle, m.state)
    }

    @Test
    fun tooShortIsDiscardedWithAHint() {
        val m = recording()
        m.handle(Event.Tick(0.5))
        assertEquals(listOf(Effect.STOP_AND_DISCARD, Effect.SHOW_TOO_SHORT), m.handle(Event.Released))
    }

    @Test
    fun slideLeftCancelsAndSlidingBackDisarms() {
        val m = recording()
        m.handle(Event.Tick(4.0))
        m.handle(Event.DragMoved(-81f))
        assertEquals(State.Recording(4.0, true), m.state)
        m.handle(Event.DragMoved(-20f))
        assertEquals(State.Recording(4.0, false), m.state)
        m.handle(Event.DragMoved(-80f))
        assertEquals(listOf(Effect.STOP_AND_DISCARD), m.handle(Event.Released))
    }

    @Test
    fun theLimitKeepsADraftAndNeverSends() {
        val m = recording()
        assertEquals(listOf(Effect.STOP_AND_KEEP_DRAFT), m.handle(Event.Tick(300.0)))
        assertEquals(emptyList<Effect>(), m.handle(Event.Released))
        val c = recording()
        c.handle(Event.DragMoved(-100f))
        assertEquals(listOf(Effect.STOP_AND_DISCARD), c.handle(Event.Tick(300.0)))
    }

    @Test
    fun nothingButAReleaseEverSends() {
        for (e in listOf(Event.Backgrounded, Event.Interrupted, Event.Cancelled, Event.RecorderFailed, Event.Wipe)) {
            val m = recording()
            m.handle(Event.Tick(10.0))
            assertEquals("$e", listOf(Effect.STOP_AND_DISCARD), m.handle(e))
            assertEquals(State.Idle, m.state)
        }
    }

    @Test
    fun liftingDuringThePromptRecordsNothing() {
        val m = VoiceNoteMachine()
        m.handle(Event.PressBegan)
        m.handle(Event.Released)
        assertEquals(State.AwaitingPermission(false), m.state)
        assertEquals(listOf(Effect.SHOW_TOO_SHORT), m.handle(Event.PermissionResolved(true)))
        assertEquals(State.Idle, m.state)
    }

    @Test
    fun aDeniedPermissionHintsEvenAfterTheFingerLeft() {
        val m = VoiceNoteMachine()
        m.handle(Event.PressBegan)
        m.handle(Event.Cancelled)
        assertEquals(listOf(Effect.SHOW_PERMISSION_DENIED), m.handle(Event.PermissionResolved(false)))
    }

    @Test
    fun aSecondPressWhileBusyAndLateEventsChangeNothing() {
        val m = recording()
        assertEquals(emptyList<Effect>(), m.handle(Event.PressBegan))
        val idle = VoiceNoteMachine()
        for (e in listOf(Event.Released, Event.Tick(5.0), Event.Wipe, Event.PermissionResolved(true))) {
            assertEquals(emptyList<Effect>(), idle.handle(e))
        }
        val waiting = VoiceNoteMachine().apply { handle(Event.PressBegan) }
        assertEquals(emptyList<Effect>(), waiting.handle(Event.Wipe))
        assertEquals(State.Idle, waiting.state)
    }
}
