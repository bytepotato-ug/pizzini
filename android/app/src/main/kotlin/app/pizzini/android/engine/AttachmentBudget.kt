package app.pizzini.android.engine

/**
 * How much space received files may take, so that a contact can not fill the phone. Counted are the files others sent; the
 * oldest goes first, and its row stays and says that the file is gone. A file saved before its time was recorded is left alone:
 * an update must not delete what was already there. The sizes are a choice, not a measurement.
 */
object AttachmentBudget {
    const val PER_SENDER_BYTES = 256L * 1024 * 1024
    const val TOTAL_BYTES = 1024L * 1024 * 1024

    /** The row ids whose files have to go. [ownHex]: the own identity, whose files are not counted. */
    fun evictions(
        files: Map<String, AttachmentMeta>,
        ownHex: String,
        perSender: Long = PER_SENDER_BYTES,
        total: Long = TOTAL_BYTES,
    ): List<String> {
        val newestFirst = files.entries
            .filter { it.value.state == FileState.STORED && it.value.storedAtMillis > 0 && it.value.fromHex != ownHex }
            .sortedByDescending { it.value.storedAtMillis }
        val bySender = HashMap<String, Long>()
        var all = 0L
        val over = ArrayList<String>()
        // Newest first: once a limit is reached, everything older that would pass it goes.
        val fullSenders = HashSet<String>()
        var full = false
        for ((id, file) in newestFirst) {
            val sender = file.fromHex
            val senderBytes = (bySender[sender] ?: 0L) + file.size
            if (senderBytes > perSender) fullSenders.add(sender)
            if (all + file.size > total) full = true
            if (full || sender in fullSenders) {
                over.add(id)
            } else {
                bySender[sender] = senderBytes
                all += file.size
            }
        }
        return over.asReversed()
    }
}

/** Write a file, and once more after a pause: a busy or briefly full disk often takes the second try. False when both failed. */
fun saveWithRetry(pauseMillis: Long = 250, save: () -> Unit): Boolean {
    repeat(2) { attempt ->
        try {
            save()
            return true
        } catch (e: Exception) {
            if (attempt == 0) Thread.sleep(pauseMillis)
        }
    }
    return false
}
