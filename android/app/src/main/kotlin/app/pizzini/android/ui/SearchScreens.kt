package app.pizzini.android.ui

import android.text.format.DateFormat
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.engine.Messaging
import app.pizzini.android.search.ChatSearch
import java.util.Date

/**
 * The search of the chat list (`ContactsListView.swift` and `SearchResultsView.swift`): one field, and under it the chats whose name
 * matches and then every matching message of every chat, newest first. A tap opens the chat; a tap on a message opens it at that
 * message with the query already in the find bar. The query lives in memory only ([query] is the caller's plain state).
 *
 * It searches the rows the app already holds, nothing is indexed or stored. Blocked contacts and groups the user has not joined are
 * not in the list of chats and are not searched. [onOpenHit] gets the chat and where to land.
 */
@Composable
fun ChatSearchPanel(
    messaging: Messaging,
    query: String,
    onQuery: (String) -> Unit,
    onClose: () -> Unit,
    onOpenChat: (String) -> Unit,
    onOpenHit: (String, ChatSearch.Focus) -> Unit,
) {
    val contacts by messaging.contacts.collectAsState()
    val groups by messaging.groups.collectAsState()
    val names = contacts.map { displayName(it) }
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }

    // Read when the list of chats changes, which is whenever a row of any chat changes what its line shows.
    val sources = remember(contacts, groups, names) {
        contacts.mapIndexed { i, c -> ChatSearch.Source(c.idHex, names[i], false, messaging.chat(c.idHex).value) } +
            groups.filter { !it.invitation }.map { g -> ChatSearch.Source(g.idHex, g.name, true, messaging.chat(g.idHex).value) }
    }
    val chatHits = remember(sources, query) { ChatSearch.searchChatNames(sources, query) }
    val hits = remember(sources, query) { ChatSearch.searchAll(sources, query) }

    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            NoKeyboardLearning {
                OutlinedTextField(
                    value = query,
                    onValueChange = onQuery,
                    modifier = Modifier.weight(1f).focusRequester(focus),
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.search_chats_and_messages_f3cf8d)) },
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
                )
            }
            TextButton(onClick = onClose) { Text(stringResource(R.string.cancel_19766e)) }
        }
        if (query.isBlank()) return@Column
        if (chatHits.isEmpty() && hits.isEmpty()) {
            Column(Modifier.fillMaxWidth().padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(stringResource(R.string.no_matches_for_9bfc3f, query.trim()), style = MaterialTheme.typography.titleMedium)
                Text(
                    stringResource(R.string.search_runs_across_all_chats_b6ad42),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
            return@Column
        }
        val context = LocalContext.current
        LazyColumn(Modifier.fillMaxSize()) {
            if (chatHits.isNotEmpty()) {
                item(key = "h-chats") { SectionHeader(stringResource(R.string.chats_ef5b40)) }
                items(chatHits, key = { "c" + it.scopeHex }) { c ->
                    Row(Modifier.fillMaxWidth().clickable { onOpenChat(c.scopeHex) }.padding(horizontal = 16.dp, vertical = 12.dp)) {
                        Text(highlighted(c.name, query), style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    HorizontalDivider()
                }
            }
            if (hits.isNotEmpty()) {
                item(key = "h-messages") { SectionHeader(stringResource(R.string.messages_04d7b4)) }
                items(hits, key = { "m" + it.scopeHex + "/" + it.rowId }) { r ->
                    Column(Modifier.fillMaxWidth().clickable { onOpenHit(r.scopeHex, ChatSearch.Focus(query.trim(), r.rowId)) }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                        Row {
                            Text(r.chatName, style = MaterialTheme.typography.labelLarge, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                            Text(
                                DateFormat.getMediumDateFormat(context).format(Date(r.timeMillis)),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(highlighted(r.snippet, query), style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                    HorizontalDivider()
                }
            }
        }
    }
}

@Composable
private fun SectionHeader(title: String) {
    Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
}

/** [text] with every match of [query] in bold on a tinted background (the original text is what is shown; case and accents are kept). */
@Composable
private fun highlighted(text: String, query: String) = buildAnnotatedString {
    val ranges = ChatSearch.highlightRanges(text, query)
    val style = SpanStyle(fontWeight = FontWeight.Bold, background = MaterialTheme.colorScheme.tertiaryContainer)
    var at = 0
    for (r in ranges) {
        append(text.substring(at, r.first))
        withStyle(style) { append(text.substring(r.first, r.last + 1)) }
        at = r.last + 1
    }
    append(text.substring(at))
}
