package app.pizzini.android.storage

import java.io.File

/**
 * Removes what an interrupted operation left under [noBackupDir]. Call once at process start, when nothing of this process can
 * be using it: the spool of a phone transfer is sealed under a key that only lived in the memory of the process that wrote it.
 */
fun sweepLeftovers(noBackupDir: File) {
    File(noBackupDir, "transfer/spool").deleteRecursively()
}
