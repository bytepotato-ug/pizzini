package app.pizzini.android.ui

import android.app.NotificationManager
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.pizzini.android.R

/**
 * Said where something is switched on that wants to tell the user about a message, while Android shows none of the app's
 * notifications (refused at the question, or switched off later), with the way to the system setting.
 */
@Composable
fun NotificationHint(wanted: Boolean) {
    val context = LocalContext.current
    // Read again when the window gets the focus back, which is how the user returns from the system settings.
    val focused = LocalWindowInfo.current.isWindowFocused
    val enabled = remember(focused, wanted) { context.getSystemService(NotificationManager::class.java).areNotificationsEnabled() }
    if (!wanted || enabled) return
    Column(Modifier.padding(top = 8.dp)) {
        Text(stringResource(R.string.notifications_are_off_for_ca9848), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        TextButton(onClick = {
            context.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName))
        }) { Text(stringResource(R.string.open_notification_settings_c6885c)) }
    }
}
