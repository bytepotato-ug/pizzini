package app.pizzini.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.R
import app.pizzini.android.engine.Messaging

/** The row of Settings that opens the list: how many contacts are blocked ("None" when nobody is). */
@Composable
fun BlockedContactsSection(messaging: Messaging, onOpen: () -> Unit) {
    val blocked by messaging.blockedContacts.collectAsState()
    Column(Modifier.fillMaxWidth().padding(16.dp)) {
        Text(stringResource(R.string.blocked_contacts_a7940c), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(bottom = 8.dp))
        Row(Modifier.fillMaxWidth().clickable(onClick = onOpen).heightIn(min = PizziniStyle.target).padding(vertical = PizziniStyle.small), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text(if (blocked.isEmpty()) stringResource(R.string.none_dc937b) else blocked.size.toString(), style = MaterialTheme.typography.bodyLarge)
            Text("›", modifier = Modifier.clearAndSetSemantics {}, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/**
 * Settings, Blocked contacts (`BlockedContactsView.swift`): everyone the user blocked, with a one tap unblock. Unlike iOS, which removes
 * the contact when it blocks and can only show a fingerprint, the core keeps the contact on Android, so the list shows the name and
 * unblocking brings the chat back as it was.
 */
@Composable
fun BlockedContactsScreen(messaging: Messaging, onBack: () -> Unit) {
    val vm: BlockedContactsViewModel = viewModel(factory = PizziniViewModelFactory(messaging))
    val blocked by vm.blocked.collectAsState()
    ScreenFrame(title = stringResource(R.string.blocked_contacts_a7940c), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
            if (blocked.isEmpty()) {
                Text(stringResource(R.string.no_one_is_blocked_a0c785), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(16.dp))
                Text(stringResource(R.string.block_someone_on_the_safety_6e2c6f), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = 16.dp))
            } else {
                for (c in blocked) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = PizziniStyle.section, vertical = PizziniStyle.small)) {
                        Text(displayName(c), style = MaterialTheme.typography.titleMedium)
                        // The short form of the identity, as on iOS (4 bytes, 2 bytes), so two entries can be told apart.
                        Text(shortIdentity(c.idHex), style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(stringResource(R.string.blocked_6973dd), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        TextButton(onClick = { vm.unblock(c.idHex) }) { Text(stringResource(R.string.unblock_712da6)) }
                    }
                    HorizontalDivider()
                }
                Text(stringResource(R.string.unblocking_brings_the_chat_back_171e7b), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(16.dp))
            }
        }
    }
}

/** 4 bytes head and 2 bytes tail of the identity (`BlockedContactsView.fingerprint`); the hex id has a leading 05 type byte, which counts as the first byte. */
fun shortIdentity(idHex: String): String =
    if (idHex.length < 12) idHex else idHex.take(8) + "…" + idHex.takeLast(4)
