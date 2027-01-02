package app.pizzini.android.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.pizzini.android.AppGraph
import app.pizzini.android.R

/** The warnings about the phone itself, in the chat list and under Security in Settings. */
@Composable
fun DeviceWarningLines(graph: AppGraph, modifier: Modifier = Modifier) {
    val warnings by graph.deviceWarnings.collectAsState()
    val lines = listOfNotNull(
        R.string.this_phone_has_no_screen_lock_so_452225.takeIf { warnings.noScreenLock },
        R.string.this_phone_may_be_rooted_apps_c761df.takeIf { warnings.possiblyRooted },
    )
    for (line in lines) {
        Column(modifier.fillMaxWidth().padding(vertical = 4.dp)) {
            Text(stringResource(line), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
    }
}
