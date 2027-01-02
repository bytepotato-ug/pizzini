package app.pizzini.android.storage

import java.io.File

/**
 * Removes what an interrupted operation left under [noBackupDir]. Call once at process start, when nothing of this process can
 * be using it: the spool of a phone transfer is sealed under a key that only lived in the memory of the process that wrote it,
 * and the files an import staged are only linked to their rows by that same import.
 */
fun sweepLeftovers(noBackupDir: File) {
    File(noBackupDir, "transfer/spool").deleteRecursively()
    // Exactly the names the import gives (backup/SealedAttachmentFiles.kt): the prefix and 28 hex digits.
    File(noBackupDir, "pizzini").listFiles { f -> STAGED_IMPORT.matches(f.name) }?.forEach { it.delete() }
}

private val STAGED_IMPORT = Regex("att-imp[0-9a-f]{28}\\.blob")
