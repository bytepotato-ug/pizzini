package app.pizzini.android.lock

import app.pizzini.ffi.argon2idDerive
import java.security.SecureRandom

/** The password hash. A seam so the unit tests can run a cheap one; the app uses [FfiKdf], the Argon2id of the core. */
interface Kdf {
    fun derive(passphrase: ByteArray, salt: ByteArray): ByteArray
}

/** Argon2id of the Rust core with the parameters of iOS (`Argon2id.Params.production`): M = 64 MiB, T = 3, P = 1, 32 bytes out. */
object FfiKdf : Kdf {
    const val MEMORY_KIB = 65_536u
    const val TIME_COST = 3u
    const val PARALLELISM = 1u

    override fun derive(passphrase: ByteArray, salt: ByteArray): ByteArray =
        argon2idDerive(salt, passphrase, MEMORY_KIB, TIME_COST, PARALLELISM, PasscodeVerifier.HASH_LEN.toUInt())
}

/**
 * Passcode slots and the check, ported from `AppPasscode.swift`.
 *
 * A slot is `salt (32 random bytes) || Argon2id hash (32 bytes)` in one array, so the two halves cannot get out of step. The
 * passcode itself is never stored. The slots live inside the sealed lock state (`SealedLockStore`), so reading the file needs the
 * Keystore as well as the passcode guess.
 *
 * [check] always runs TWO derivations, one per slot, in a fixed order. An unset slot is checked against a zero salt and a zero hash,
 * so the cost of "nothing matched", "app passcode" and "duress passcode" is the same and a stopwatch tells them apart no better
 * than the screen does. The comparison is constant time and both are done without short cut; duress wins over real.
 */
class PasscodeVerifier(private val kdf: Kdf = FfiKdf, private val random: SecureRandom = SecureRandom()) {
    /** A new slot for [passcode] with a fresh salt. */
    fun makeSlot(passcode: String): ByteArray {
        val salt = ByteArray(SALT_LEN).also(random::nextBytes)
        val pass = passcode.toByteArray(Charsets.UTF_8)
        try {
            val hash = kdf.derive(pass, salt)
            require(hash.size == HASH_LEN) { "hash length" }
            return salt + hash
        } finally {
            pass.fill(0)
        }
    }

    /** True when [entry] opens [slot]. An empty entry never does. */
    fun verify(entry: String, slot: ByteArray): Boolean {
        if (entry.isEmpty() || slot.size != SLOT_LEN) return false
        val pass = entry.toByteArray(Charsets.UTF_8)
        try {
            val derived = kdf.derive(pass, slot.copyOfRange(0, SALT_LEN))
            return constantTimeEquals(derived, slot.copyOfRange(SALT_LEN, SLOT_LEN))
        } catch (e: Exception) {
            return false
        } finally {
            pass.fill(0)
        }
    }

    /** Which passcode [entry] is, given the two slots (null when unset). Always two derivations. */
    fun check(entry: String, real: ByteArray?, duress: ByteArray?): Match {
        val (realSalt, realExpected, realSet) = material(real)
        val (duressSalt, duressExpected, duressSet) = material(duress)
        val pass = entry.toByteArray(Charsets.UTF_8)
        try {
            val failed = ByteArray(HASH_LEN) { 0xFF.toByte() }
            val realDerived = runCatching { kdf.derive(pass, realSalt) }.getOrDefault(failed)
            val duressDerived = runCatching { kdf.derive(pass, duressSalt) }.getOrDefault(failed)
            val realEq = constantTimeEquals(realDerived, realExpected)
            val duressEq = constantTimeEquals(duressDerived, duressExpected)
            // A slot that is not set can never match, and nothing matches an empty entry.
            val nonEmpty = entry.isNotEmpty()
            val realMatch = realEq and realSet and nonEmpty
            val duressMatch = duressEq and duressSet and nonEmpty
            return when {
                duressMatch -> Match.DURESS
                realMatch -> Match.REAL
                else -> Match.NEITHER
            }
        } finally {
            pass.fill(0)
        }
    }

    private fun material(slot: ByteArray?): Triple<ByteArray, ByteArray, Boolean> =
        if (slot != null && slot.size == SLOT_LEN) {
            Triple(slot.copyOfRange(0, SALT_LEN), slot.copyOfRange(SALT_LEN, SLOT_LEN), true)
        } else {
            Triple(ByteArray(SALT_LEN), ByteArray(HASH_LEN), false)
        }

    companion object {
        const val SALT_LEN = 32
        const val HASH_LEN = 32
        const val SLOT_LEN = SALT_LEN + HASH_LEN

        /** Byte equality that looks at every byte (no early exit). */
        fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
            if (a.size != b.size) return false
            var diff = 0
            for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
            return diff == 0
        }
    }
}
