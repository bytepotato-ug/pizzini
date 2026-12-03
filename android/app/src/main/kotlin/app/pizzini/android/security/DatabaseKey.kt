package app.pizzini.android.security

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The SQLCipher key of the app, derived from the random 32 byte master key that the Android Keystore wraps
 * (`dbkey.wrap`, the same key that has always sealed the files of the app).
 *
 * Decision (docs/ANDROID.md 3.6 and 4.1): HKDF-SHA256 with a fixed label, no Argon2id.
 *
 * * The iOS app puts Argon2id (64 MiB, 3 passes) between the hardware wrapped seed and the database key
 *   (`pizzini/pizzini/DBKey.swift`). Its reasons are a per install salt that can be rotated weekly without touching the
 *   Secure Enclave key (`rotateKeyMaterial`, `PRAGMA rekey`), and parameters that can be raised later. None of them is
 *   about the strength of the key: the input is a uniformly random 256 bit seed, and a memory hard function adds nothing
 *   to an input that cannot be guessed. Argon2id earns its cost where a low entropy secret (a passcode) goes in.
 * * Android has no such input yet. The cost would be paid at every start and at every push wake-up (64 MiB and a quarter of
 *   a second on a mid range phone) for no gain. The day an app passcode becomes part of the key, Argon2id over passcode and
 *   master key goes in here and `PizziniStorage.rekey` moves the file, which is what the iOS rotation already does.
 * * What the derivation does give: the database key and the key of the sealed attachment files are different keys of one
 *   master, so neither opens what the other protects, and the master key itself never touches SQLCipher.
 *
 * The caller wipes the result (`ByteArray.fill(0)`) as soon as the database is open.
 */
object DatabaseKey {
    private val LABEL = "pizzini-sqlcipher-key-v1".toByteArray(Charsets.US_ASCII)

    fun derive(master: ByteArray): ByteArray {
        require(master.size == Sealer.KEY_SIZE) { "master key must be 32 bytes" }
        return hkdfSha256(master, ByteArray(32), LABEL, 32)
    }

    /** RFC 5869 with HMAC-SHA-256. [length] is at most 255 * 32. */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "hkdf length" }
        val prk = hmac(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        try {
            val out = ByteArray(length)
            var t = ByteArray(0)
            var filled = 0
            var counter = 1
            while (filled < length) {
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(prk, "HmacSHA256"))
                mac.update(t)
                mac.update(info)
                mac.update(counter.toByte())
                t = mac.doFinal()
                val n = minOf(t.size, length - filled)
                t.copyInto(out, filled, 0, n)
                filled += n
                counter++
            }
            t.fill(0)
            return out
        } finally {
            prk.fill(0)
        }
    }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }
}
