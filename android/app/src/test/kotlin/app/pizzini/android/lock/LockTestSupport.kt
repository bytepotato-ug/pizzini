package app.pizzini.android.lock

import app.pizzini.android.security.KeyUnavailableException
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger

/** A cheap, deterministic password hash for the tests of the lock logic (the real Argon2id is tested in [PasscodeVerifierTest]). */
class FakeKdf : Kdf {
    val calls = AtomicInteger()

    override fun derive(passphrase: ByteArray, salt: ByteArray): ByteArray {
        calls.incrementAndGet()
        return MessageDigest.getInstance("SHA-256").digest(salt + passphrase)
    }
}

/** A lock state store in memory that counts what is done to it. */
class MemoryLockStore : LockStateStore {
    var saved: LockState? = null
    val saves = AtomicInteger()
    var erased = false
    var failSave = false

    /** Makes the first [failNextSaves] writes fail, then writes work again. */
    var failNextSaves = 0
    var unavailable = false

    /** When set, load and save fail with it (a provider error that is not a Keystore refusal). */
    var broken: RuntimeException? = null
    override var wasReset = false

    override fun load(): LockState {
        broken?.let { throw it }
        if (unavailable) throw KeyUnavailableException("device locked")
        return saved ?: LockState.EMPTY
    }

    override fun save(state: LockState): Boolean {
        broken?.let { throw it }
        if (failSave) return false
        if (failNextSaves > 0) {
            failNextSaves--
            return false
        }
        saved = state
        saves.incrementAndGet()
        return true
    }

    override fun erase() {
        erased = true
        saved = null
    }
}

/** Clocks the tests move by hand. */
class Clocks(var wall: Long = 1_700_000_000_000, var uptime: Long = 10_000, var boot: Long = 7)

fun controller(store: LockStateStore, clocks: Clocks, kdf: Kdf = FakeKdf(), policy: LockoutPolicy = LockoutPolicy.PRODUCTION) =
    LockController(store, PasscodeVerifier(kdf), { clocks.wall }, { clocks.uptime }, { clocks.boot }, policy)

/** A fresh device confirmation, as the confirm device credential screen would hand back (a fixed clock: it does not age). */
fun confirmed(): Confirmation = Confirmation.Confirmed(ConfirmedPresence { 0L })
