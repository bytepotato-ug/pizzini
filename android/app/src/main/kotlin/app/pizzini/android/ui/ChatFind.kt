package app.pizzini.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.search.ChatSearch

/**
 * The find bar of one chat (`ChatView.swift`, in-chat find): the query, the rows that match, and the one the user is on. Plain state
 * in memory; leaving the chat forgets it. [matches] is the ring (oldest first) the previous and next buttons walk, wrapping at the ends.
 */
class ChatFindState(query: String = "", current: String? = null) {
    var query by mutableStateOf(query)

    /** The user opened the field (the search button), as opposed to arriving from a hit of the chat list search with the query already set. */
    var opened by mutableStateOf(false)
    var current by mutableStateOf(current)

    val visible: Boolean get() = opened || query.isNotBlank()

    fun previous(matches: List<String>) {
        if (matches.isEmpty()) return
        val i = matches.indexOf(current).let { if (it < 0) matches.size - 1 else it }
        current = matches[(i - 1 + matches.size) % matches.size]
    }

    fun next(matches: List<String>) {
        if (matches.isEmpty()) return
        val i = matches.indexOf(current).let { if (it < 0) 0 else it }
        current = matches[(i + 1) % matches.size]
    }

    fun close() {
        query = ""
        current = null
        opened = false
    }
}

/** How the bubble of a row shows the find: not at all, as a match, or as the match the user is on. */
enum class FindMark { NONE, MATCH, CURRENT }

/** The bar above the composer: the field, "n of m" or "No matches", previous and next, and the exit. [rows] are the rows of the chat. */
@Composable
fun ChatFindBar(state: ChatFindState, rows: List<ChatRow>, matches: List<String>) {
    val focus = remember { FocusRequester() }
    LaunchedEffect(state.opened) { if (state.opened) runCatching { focus.requestFocus() } }
    val previous = stringResource(R.string.previous_match_daa2f8)
    val next = stringResource(R.string.next_match_825e5a)
    val exit = stringResource(R.string.exit_search_1655ed)
    val clear = stringResource(R.string.clear_search_3b7ea5)
    Column(Modifier.fillMaxWidth().padding(horizontal = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            NoKeyboardLearning {
                OutlinedTextField(
                    value = state.query,
                    onValueChange = { state.query = it; state.current = ChatSearch.findIds(rows, it).lastOrNull() },
                    modifier = Modifier.weight(1f).focusRequester(focus),
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.find_in_this_chat_49be9b)) },
                    trailingIcon = {
                        if (state.query.isNotEmpty()) {
                            ToolbarAction(R.drawable.ic_close, clear) { state.query = ""; state.current = null }
                        }
                    },
                )
            }
        }
        if (state.query.isNotBlank()) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                val position = matches.indexOf(state.current).let { if (it < 0) matches.size else it + 1 }
                Text(
                    if (matches.isEmpty()) stringResource(R.string.no_matches_2df01a) else stringResource(R.string.lld_of_lld_e82419, position, matches.size),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = { state.previous(matches) }, enabled = matches.isNotEmpty()) {
                    Icon(painterResource(R.drawable.ic_send), previous)
                }
                IconButton(onClick = { state.next(matches) }, enabled = matches.isNotEmpty()) {
                    Icon(painterResource(R.drawable.ic_send), next, modifier = Modifier.rotate(180f))
                }
                ToolbarAction(R.drawable.ic_close, exit) { state.close() }
            }
        } else {
            TextButton(onClick = { state.close() }, modifier = Modifier.semantics { contentDescription = exit }) { Text(stringResource(R.string.cancel_19766e)) }
        }
    }
}
