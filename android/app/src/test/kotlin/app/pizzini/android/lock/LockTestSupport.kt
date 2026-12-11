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
    var unavailable = false

    override fun load(): LockState {
        if (unavailable) throw KeyUnavailableException("device locked")
        return saved ?: LockState.EMPTY
    }

    override fun save(state: LockState): Boolean {
        if (failSave) return false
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
class Clocks(var wall: Long = 1_700_000_000_000, var uptime: Long = 10_000)

fun controller(store: LockStateStore, clocks: Clocks, kdf: Kdf = FakeKdf(), policy: LockoutPolicy = LockoutPolicy.PRODUCTION) =
    LockController(store, PasscodeVerifier(kdf), { clocks.wall }, { clocks.uptime }, policy)
