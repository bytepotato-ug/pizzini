package app.pizzini.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.engine.ConnectionState
import app.pizzini.android.engine.ContactInfo
import app.pizzini.android.engine.GroupInfo
import app.pizzini.android.engine.Messaging
import app.pizzini.android.search.ChatSearch
import app.pizzini.android.trust.Verdict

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
    onNewGroup: () -> Unit = {},
    onOpenHit: (String, ChatSearch.Focus) -> Unit = { _, _ -> },
    storageNotice: Boolean = false,
    backgroundFailed: Boolean = false,
    counterWarning: Boolean = false,
    rollbackNotice: Boolean = false,
    onRollbackNoticeSeen: () -> Unit = {},
    lockResetNotice: Boolean = false,
    onLockResetNoticeSeen: () -> Unit = {},
    keyMoveNotice: Boolean = false,
    onKeyMoveNoticeSeen: () -> Unit = {},
    banner: @Composable () -> Unit = {},
) {
    val contacts by messaging.contacts.collectAsState()
    val groups by messaging.groups.collectAsState()
    // One list, newest first: groups and contacts mixed; invitations on top (Pending invitations, ContactsListView.swift).
    val invitations = groups.filter { it.invitation }
    val chats = (contacts.map { it.lastTimeMillis to (it as Any) } + groups.filter { !it.invitation }.map { it.lastTimeMillis to (it as Any) }).sortedByDescending { it.first }.map { it.second }
    val connection by messaging.connection.collectAsState()
    val relayReports by messaging.relayReports.collectAsState()
    // The search of the chat list. The query is plain state: it is not saved with the screen.
    var searching by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    ScreenFrame(
        title = stringResource(R.string.chats_ef5b40),
        actions = {
            ToolbarAction(R.drawable.ic_search, stringResource(R.string.search_49c266)) { searching = true }
            ToolbarAction(R.drawable.ic_settings, stringResource(R.string.settings_74a883), onSettings)
        },
    ) {
        Column(Modifier.fillMaxSize()) {
            if (storageNotice) {
                Text(
                    stringResource(R.string.your_messages_are_kept_the_old_9b7f3e),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
            if (backgroundFailed || connection.failed) {
                Text(
                    stringResource(R.string.something_went_wrong_in_the_b5d5eb),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
            if (counterWarning) {
                Text(
                    stringResource(R.string.pizzini_cant_currently_notice_if_d2485b),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
            if (rollbackNotice) {
                // The local data was older than this phone's own last commit; the sessions are being renewed (storage-core rollback.rs).
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
                    Text(
                        stringResource(R.string.pizzini_found_that_the_saved_c07bd3),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    TextButton(onClick = onRollbackNoticeSeen) { Text(stringResource(R.string.dismiss_48845b)) }
                }
            }
            if (lockResetNotice) {
                // The key that sealed the app lock was lost, so the lock started afresh: no passcode until the user sets one again.
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
                    Text(
                        stringResource(R.string.the_app_lock_was_reset_because_b14a0e),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    TextButton(onClick = onLockResetNoticeSeen) { Text(stringResource(R.string.dismiss_48845b)) }
                }
            }
            if (keyMoveNotice) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
                    Text(
                        stringResource(R.string.pizzini_moved_its_keys_to_a_411c41),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    TextButton(onClick = onKeyMoveNoticeSeen) { Text(stringResource(R.string.dismiss_48845b)) }
                }
            }
            // A relay that says it runs a withdrawn or an unknown program: told where the chats are, not only in Settings.
            relayWarning(relayReports)?.let { verdict ->
                Text(
                    stringResource(
                        if (verdict == Verdict.REVOKED) R.string.the_operator_withdrew_the_build_9072cb
                        else R.string.this_relay_runs_a_build_this_app_0e536e,
                    ),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
            banner()
            connectionLabel(connection)?.let {
                Row(
                    Modifier.padding(horizontal = PizziniStyle.section, vertical = PizziniStyle.small),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(PizziniStyle.small),
                ) {
                    val statusColor = when {
                        connection.torFailed -> PizziniStyle.danger
                        !connection.torReady || connection.relaysOnline == 0 -> MaterialTheme.colorScheme.outline
                        connection.relaysOnline < connection.relaysTotal -> PizziniStyle.warning
                        else -> PizziniStyle.verified
                    }
                    Box(Modifier.size(10.dp).background(statusColor, CircleShape))
                    Text(it, style = PizziniStyle.status, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            if (searching) Box(Modifier.weight(1f).fillMaxWidth()) {
                ChatSearchPanel(
                    messaging, query, onQuery = { query = it }, onClose = { searching = false; query = "" },
                    onOpenChat = onOpenChat, onOpenHit = onOpenHit,
                )
            } else Box(Modifier.weight(1f).fillMaxWidth()) {
                if (contacts.isEmpty() && groups.isEmpty()) {
                    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(PizziniStyle.page), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(painterResource(R.drawable.ic_launcher_foreground), null, modifier = Modifier.size(72.dp))
                        Text(stringResource(R.string.no_contacts_yet_645a0f), style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
                        Text(
                            stringResource(R.string.no_phone_numbers_pair_with_qr_45aa53),
                            style = MaterialTheme.typography.bodyMedium,
                            textAlign = TextAlign.Center,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 8.dp),
                        )
                    }
                } else {
                    LazyColumn(Modifier.fillMaxSize()) {
                        if (invitations.isNotEmpty()) {
                            item(key = "invitations") {
                                Text(stringResource(R.string.invitations_14210e), style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
                            }
                            items(invitations, key = { "i" + it.idHex }) { g ->
                                GroupRow(g, onClick = { onOpenChat(g.idHex) })
                                HorizontalDivider()
                            }
                        }
                        items(chats, key = { if (it is ContactInfo) it.idHex else (it as GroupInfo).idHex }) { item ->
                            if (item is ContactInfo) ContactRow(item, onClick = { onOpenChat(item.idHex) }) else GroupRow(item as GroupInfo, onClick = { onOpenChat(item.idHex) })
                            HorizontalDivider()
                        }
                    }
                }
            }
            Column(
                Modifier.fillMaxWidth().heightIn(max = 248.dp).verticalScroll(rememberScrollState())
                    .padding(horizontal = PizziniStyle.section, vertical = PizziniStyle.small),
                verticalArrangement = Arrangement.spacedBy(PizziniStyle.small),
            ) {
                val action = Modifier.fillMaxWidth().heightIn(min = PizziniStyle.target)
                Button(onClick = onAdd, modifier = action) {
                    Text(stringResource(R.string.add_contact_a02ce0), textAlign = TextAlign.Center)
                }
                OutlinedButton(onClick = onMyCard, modifier = action) {
                    Text(stringResource(R.string.show_my_qr_b3e12f), textAlign = TextAlign.Center)
                }
                if (contacts.isNotEmpty()) {
                    TextButton(onClick = onNewGroup, modifier = action) {
                        Text(stringResource(R.string.new_group_ce58c1), textAlign = TextAlign.Center)
                    }
                }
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
            Text(displayName(c), style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(2.dp))
            val sub = when {
                c.reconnecting && c.lastText == null -> stringResource(R.string.setting_up_a_new_secure_session_892999)
                !c.sessionReady && c.lastText == null -> stringResource(R.string.waiting_for_them_to_scan_you_1cf8d7)
                c.lastText != null -> c.lastText
                else -> stringResource(R.string.say_hi_e276e5)
            }
            Text(sub, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        UnreadBadge(c.unread)
    }
}

@Composable
private fun GroupRow(g: GroupInfo, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(g.name, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(2.dp))
            val sub = when {
                g.invitation -> stringResource(R.string.group_invitation_373387)
                g.lastText != null -> g.lastText
                else -> pluralStringResource(R.plurals.lld_members_52eea2, g.memberCount, g.memberCount)
            }
            Text(sub, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        UnreadBadge(g.unread)
    }
}

@Composable
private fun UnreadBadge(count: Int) {
    if (count <= 0) return
    val label = pluralStringResource(R.plurals.lld_unread_56f305, count, count)
    Text(
        count.toString(),
        color = MaterialTheme.colorScheme.onPrimary,
        style = MaterialTheme.typography.labelMedium,
        modifier = Modifier.padding(start = PizziniStyle.small)
            .background(MaterialTheme.colorScheme.primary, CircleShape)
            .padding(horizontal = PizziniStyle.small, vertical = 2.dp)
            .clearAndSetSemantics { contentDescription = label },
    )
}
