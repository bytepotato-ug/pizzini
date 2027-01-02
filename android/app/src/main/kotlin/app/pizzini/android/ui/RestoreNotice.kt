package app.pizzini.android.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.engine.RestoreReportInfo

/** The device numbers of a restore report as the names the list uses for a device that was never named ("Device 2, Device 3"). */
internal fun restoreDeviceNames(ids: List<Int>): String = ids.joinToString(", ") { "Device $it" }

/**
 * Whether the restore notice is shown. Only the main device restores a device list, and a report that names no device says nothing
 * the person could act on.
 */
internal fun showsRestoreNotice(report: RestoreReportInfo?, localDevice: Int): Boolean =
    localDevice == 1 && report != null && (report.kept.isNotEmpty() || report.dropped.isNotEmpty())

/**
 * The notice at the top of the linked devices screen after a backup was restored on the main device: which devices stay on the list,
 * which were left off it (the person links them again), and the plea to know every device that is listed. It stays until dismissed.
 */
@Composable
fun RestoreNotice(report: RestoreReportInfo, onDismiss: () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(bottom = 16.dp)) {
        if (report.kept.isNotEmpty()) {
            Text(stringResource(R.string.after_the_restore_these_devices_7a01fb, restoreDeviceNames(report.kept)), style = MaterialTheme.typography.bodyMedium)
        }
        if (report.dropped.isNotEmpty()) {
            Text(
                stringResource(R.string.these_devices_did_not_answer_and_328a75, restoreDeviceNames(report.dropped)),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        Text(stringResource(R.string.check_that_you_know_every_device_9c7add), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 8.dp))
        TextButton(onClick = onDismiss) { Text(stringResource(R.string.dismiss_48845b)) }
    }
}
