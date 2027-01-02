package app.pizzini.android.engine

import app.pizzini.ffi.RestoreReportRecord

/**
 * The core's restore report as the screen needs it: device numbers sorted and without repeats. An empty report (nothing kept, nothing
 * dropped) is no report, so the screen never shows a notice that says nothing.
 */
internal fun restoreReportOf(record: RestoreReportRecord?): RestoreReportInfo? {
    if (record == null) return null
    val kept = record.kept.map { it.toInt() and 0xff }.distinct().sorted()
    val dropped = record.dropped.map { it.toInt() and 0xff }.distinct().sorted()
    if (kept.isEmpty() && dropped.isEmpty()) return null
    return RestoreReportInfo(kept, dropped)
}
