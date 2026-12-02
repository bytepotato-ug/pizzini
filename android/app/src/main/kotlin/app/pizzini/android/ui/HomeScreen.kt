package app.pizzini.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.background
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.engine.ConnectionState
import app.pizzini.android.engine.ContactInfo
import app.pizzini.android.engine.Messaging

/** The line under the title that says how far the connection is. Null when nothing is running. */
@Composable
fun connectionLabel(c: ConnectionState): String? = when {
    !c.running -> null
    c.torFailed -> stringResource(R.string.couldn_t_reach_any_relay_64e1b2)
    !c.torReady && c.torPercent == 0 -> stringResource(R.string.starting_tor_0b3bc8)
    !c.torReady -> stringResource(R.string.connecting_to_tor_lld_1c1944, c.torPercent)
    c.relaysOnline == 0 -> stringResource(R.string.connecting_to_relays_0_lld_f02671, c.relaysTotal)
    c.relaysOnline < c.relaysTotal -> stringResource(R.string.lld_lld_relays_online_ed55d7, c.relaysOnline, c.relaysTotal)
    else -> stringResource(R.string.all_relays_online_74c543)
}

@Composable
fun HomeScreen(
    messaging: Messaging,
    onOpenChat: (String) -> Unit,
    onAdd: () -> Unit,
    onMyCard: () -> Unit,
    onSettings: () -> Unit,
) {
    val contacts by messaging.contacts.collectAsState()
    val connection by messaging.connection.collectAsState()
    ScreenFrame(
        title = stringResource(R.string.chats_ef5b40),
        actions = { TextButton(onClick = onSettings) { Text(stringResource(R.string.settings_74a883)) } },
    ) {
        Column(Modifier.fillMaxSize()) {
            connectionLabel(connection)?.let {
                Text(it, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
            }
            Box(Modifier.weight(1f).fillMaxWidth()) {
                if (contacts.isEmpty()) {
                    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(stringResource(R.string.no_contacts_yet_645a0f), style = MaterialTheme.typography.titleMedium)
                        Text(
                            stringResource(R.string.no_phone_numbers_pair_with_qr_45aa53),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 8.dp),
                        )
                    }
                } else {
                    LazyColumn(Modifier.fillMaxSize()) {
                        items(contacts, key = { it.idHex }) { c ->
                            ContactRow(c, onClick = { onOpenChat(c.idHex) })
                            HorizontalDivider()
                        }
                    }
                }
            }
            Row(Modifier.fillMaxWidth().padding(16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(onClick = onAdd, modifier = Modifier.weight(1f)) { Text(stringResource(R.string.add_contact_a02ce0)) }
                OutlinedButton(onClick = onMyCard, modifier = Modifier.weight(1f)) { Text(stringResource(R.string.show_my_qr_b3e12f)) }
            }
        }
    }
}

@Composable
fun displayName(c: ContactInfo): String = c.name.ifBlank { stringResource(R.string.contact_d3347e, c.idHex.substring(2, 10)) }

@Composable
private fun ContactRow(c: ContactInfo, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(displayName(c), style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Spacer(Modifier.height(2.dp))
            val sub = when {
                !c.sessionReady && c.lastText == null -> stringResource(R.string.waiting_for_them_to_scan_you_1cf8d7)
                c.lastText != null -> c.lastText
                else -> stringResource(R.string.say_hi_e276e5)
            }
            Text(sub, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (c.unread > 0) {
            Box(Modifier.background(MaterialTheme.colorScheme.primary, CircleShape).padding(horizontal = 8.dp, vertical = 2.dp)) {
                Text(c.unread.toString(), color = MaterialTheme.colorScheme.onPrimary, style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}
