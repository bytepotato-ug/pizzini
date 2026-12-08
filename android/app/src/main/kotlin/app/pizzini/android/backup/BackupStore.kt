package app.pizzini.android.backup

import app.pizzini.android.storage.AppStorage
import app.pizzini.ffi.BackupParamsRecord
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

/** How often the app reminds the user to make a backup (an in app banner; Pizzini sends no notification for it). */
enum class BackupReminder(val wire: Int, val intervalMillis: Long?) {
    OFF(0, null),
    DAILY(1, 24L * 3600 * 1000),
    WEEKLY(2, 7L * 24 * 3600 * 1000),
    ;

    companion object {
        fun of(wire: Int): BackupReminder = entries.firstOrNull { it.wire == wire } ?: OFF
    }
}

/**
 * The key material of the backup set that stays on this phone: the Argon2id output for the current recovery key, its salt and the
 * parameters. The recovery key itself is never stored and this value cannot be turned back into it. It lets the app write later
 * backups without asking for the key again. It lives in the sealed database of the app (the same wrap as every other secret of the
 * app, bound to this phone, not part of any Android backup) and goes with the wipe.
 */
class BackupSettings(
    val params: BackupParamsRecord,
    val setSalt: ByteArray,
    val setKey: ByteArray,
    val enabledAtMillis: Long,
    val lastBackupMillis: Long?,
    val reminder: BackupReminder,
) {
    fun copy(lastBackupMillis: Long? = this.lastBackupMillis, reminder: BackupReminder = this.reminder) =
        BackupSettings(params, setSalt, setKey, enabledAtMillis, lastBackupMillis, reminder)

    /** `BackupManager.isReminderDue`: the reminder is on and the last backup (or the day backups were turned on) is older than its interval. */
    fun reminderDue(now: Long): Boolean {
        val interval = reminder.intervalMillis ?: return false
        return now - (lastBackupMillis ?: enabledAtMillis) >= interval
    }

    fun encode(): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            d.writeByte(1)
            d.writeInt(params.memoryKib.toInt())
            d.writeInt(params.iterations.toInt())
            d.writeInt(params.parallelism.toInt())
            d.write(setSalt)
            d.write(setKey)
            d.writeLong(enabledAtMillis)
            d.writeLong(lastBackupMillis ?: -1L)
            d.writeByte(reminder.wire)
        }
        return out.toByteArray()
    }

    companion object {
        /** Null for anything that is not a version 1 record of the right size. */
        fun decode(b: ByteArray?): BackupSettings? {
            if (b == null || b.size != 1 + 12 + 32 + 32 + 8 + 8 + 1) return null
            return try {
                DataInputStream(ByteArrayInputStream(b)).use { d ->
                    if (d.readUnsignedByte() != 1) return null
                    val m = d.readInt().toUInt()
                    val t = d.readInt().toUInt()
                    val p = d.readInt().toUInt()
                    val salt = ByteArray(32).also { d.readFully(it) }
                    val key = ByteArray(32).also { d.readFully(it) }
                    val enabled = d.readLong()
                    val last = d.readLong().takeIf { it >= 0 }
                    BackupSettings(BackupParamsRecord(m, t, p), salt, key, enabled, last, BackupReminder.of(d.readUnsignedByte()))
                }
            } catch (e: Exception) {
                null
            }
        }
    }
}

/** Reads and writes [BackupSettings] in the app's storage (a named, sealed state blob). */
class BackupStore(private val storage: AppStorage) {
    fun load(): BackupSettings? = BackupSettings.decode(storage.loadState(NAME))
    fun save(s: BackupSettings) = storage.saveState(NAME, s.encode())
    fun clear() = storage.deleteState(NAME)

    companion object {
        const val NAME = "backup"
    }
}
