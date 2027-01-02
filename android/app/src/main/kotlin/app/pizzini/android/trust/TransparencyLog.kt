package app.pizzini.android.trust

import android.util.Log
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.transparencyEvaluateLog
import java.util.Base64

/** What the log says about the binary a relay reports. Only entries for `pizzini-relay` can make a binary [VERIFIED]. */
enum class Verdict {
    VERIFIED,

    /** The log is valid and does not name this binary (most often a relay newer than this app). */
    MISMATCH,

    /** The operator withdrew this binary with a signed entry. */
    REVOKED,

    /** There is no usable log, so nothing can be said. */
    UNVERIFIABLE,
}

/**
 * The operator signed transparency log of relay binaries (docs/PROTOCOL.md 15), judged as a whole by the shared Rust code:
 * both signatures on every line, the chain of lines, and the revocations. One bad line discards the whole log, because
 * dropping only that line could bring a withdrawn build back.
 *
 * The log is bundled in the APK (copied from the repository root at build time) and the operator keys are compiled in
 * ([TrustAnchors]). There is no network fetch: the app opens no socket of its own (docs/ANDROID-APP.md), so a relay that runs
 * a build newer than this app's log shows as unknown until the app is updated. That is the failure that errs towards distrust.
 */
class TransparencyLog internal constructor(
    private val relayBuilds: Set<String>,
    private val revoked: Set<String>,
    private val usable: Boolean,
    /** Why the log was refused (`code:line`), null when it was accepted. */
    val failure: String?,
) {
    /** The relay builds the log vouches for and has not withdrawn. */
    val verifiedCount: Int get() = (relayBuilds - revoked).size

    fun verdict(binarySha256: ByteArray): Verdict {
        if (!usable) return Verdict.UNVERIFIABLE
        val h = hex(binarySha256)
        return when {
            h in revoked -> Verdict.REVOKED
            h in relayBuilds -> Verdict.VERIFIED
            else -> Verdict.MISMATCH
        }
    }

    companion object {
        private const val RELAY_BINARY = "pizzini-relay"

        /** No log at all (asset missing or refused): every relay then reads as unverifiable. */
        val EMPTY = TransparencyLog(emptySet(), emptySet(), false, null)

        private fun key(b64: String): ByteArray = Base64.getDecoder().decode(b64)

        /**
         * The core wants a recovery pair, and none is pinned yet. 32 zero bytes can not verify an SLH-DSA signature, and a
         * line needs both signatures, so every line signed by a recovery key is refused.
         */
        private val unpinned get() = ByteArray(32)

        fun evaluate(
            log: ByteArray,
            ed: ByteArray = key(TrustAnchors.OPERATOR_ED25519_B64),
            slh: ByteArray = key(TrustAnchors.OPERATOR_SLH_DSA_B64),
            recoveryEd: ByteArray = unpinned,
            recoverySlh: ByteArray = unpinned,
        ): TransparencyLog = try {
            val s = transparencyEvaluateLog(log, ed, slh, recoveryEd, recoverySlh)
            TransparencyLog(
                s.builds.filter { it.binary == RELAY_BINARY }.map { it.binarySha256.lowercase() }.toSet(),
                s.revoked.map { it.lowercase() }.toSet(),
                true,
                null,
            )
        } catch (e: PizziniException) {
            val why = if (e is PizziniException.TransparencyLog) "${e.code}:${e.line}" else e.javaClass.simpleName
            // The code and the line number only; nothing of this is about a user.
            Log.w("Pizzini", "transparency log refused: $why")
            TransparencyLog(emptySet(), emptySet(), false, why)
        }

        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
    }
}
