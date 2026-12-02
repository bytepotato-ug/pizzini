package app.pizzini.android.trust

import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.publicKeyFromPem
import app.pizzini.ffi.transparencyVerifyEntry

/**
 * The operator signed transparency log of relay binaries (docs/PROTOCOL.md 15), verified with the shared Rust code the way
 * `TransparencyLog.swift` does it: an entry counts only when BOTH the Ed25519 and the SLH-DSA signature verify against the
 * two operator public keys of this repository. A line that fails either one is dropped and counted, never trusted.
 *
 * The log and the two keys are bundled in the APK (copied from the repository root at build time). There is no network
 * fetch: the app opens no socket of its own (docs/ANDROID-APP.md), so a relay that runs a build newer than this app's log
 * shows as "not found" until the app is updated. That is the failure that errs towards distrust.
 */
class TransparencyLog private constructor(
    /** Lowercase hex SHA-256 of every verified entry's binary. */
    val verifiedBinaries: Set<String>,
    val verifiedCount: Int,
    val rejectedCount: Int,
) {
    /** Does a relay that reports this binary digest run a build the operator signed? */
    fun contains(binarySha256: ByteArray): Boolean = hex(binarySha256) in verifiedBinaries

    companion object {
        /** No log at all (assets missing): every relay then reads as "not verified". */
        val EMPTY = TransparencyLog(emptySet(), 0, 0)

        fun build(ndjson: String, ed25519Pem: String, slhDsaPem: String): TransparencyLog {
            val ed = publicKeyFromPem(ed25519Pem)
            val slh = publicKeyFromPem(slhDsaPem)
            val ok = LinkedHashSet<String>()
            var rejected = 0
            var count = 0
            for (line in ndjson.lineSequence()) {
                if (line.isBlank()) continue
                try {
                    val e = transparencyVerifyEntry(line, ed, slh)
                    ok.add(e.binarySha256.lowercase())
                    count++
                } catch (e: PizziniException) {
                    rejected++
                }
            }
            return TransparencyLog(ok, count, rejected)
        }

        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
    }
}
