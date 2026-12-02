package app.pizzini.android.ui

import android.text.format.DateFormat
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.R
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.MessageState
import java.util.Date

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ChatScreen(messaging: Messaging, peerHex: String, onBack: () -> Unit, onInfo: (String) -> Unit) {
    val vm: ChatViewModel = viewModel(key = "chat-$peerHex", factory = PizziniViewModelFactory(messaging, peerHex))
    val rows by vm.rows.collectAsState()
    val contact by vm.contact.collectAsState()
    val problem by vm.problem.collectAsState()
    var draft by rememberSaveable { mutableStateOf("") }
    val listState = rememberLazyListState()

    LaunchedEffect(rows.size) {
        if (rows.isNotEmpty()) listState.animateScrollToItem(rows.lastIndex)
        vm.opened()
    }

    val title = contact?.let { displayName(it) } ?: ""
    ScreenFrame(
        title = title,
        onBack = onBack,
        actions = { TextButton(onClick = { onInfo(peerHex) }) { Text(stringResource(R.string.safety_number_97a2aa)) } },
    ) {
        Column(Modifier.fillMaxSize().imePadding()) {
            Box(Modifier.weight(1f).fillMaxWidth()) {
                if (rows.isEmpty()) {
                    val waiting = contact?.sessionReady == false
                    Text(
                        if (waiting) stringResource(R.string.session_not_established_yet_37766f) else stringResource(R.string.say_hi_e276e5),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.align(Alignment.Center).padding(24.dp),
                    )
                } else {
                    val lastOutgoing = rows.lastOrNull { it is ChatRow.Message && it.outgoing } as? ChatRow.Message
                    LazyColumn(state = listState, modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(6.dp), contentPadding = androidx.compose.foundation.layout.PaddingValues(12.dp)) {
                        items(rows, key = { rowKey(it) }) { row ->
                            when (row) {
                                is ChatRow.Message -> Bubble(row, showStatus = row === lastOutgoing || row.state == MessageState.FAILED)
                                is ChatRow.Session -> Text(
                                    if (row.renewed) stringResource(R.string.the_secure_session_was_renewed_80a521) else stringResource(R.string.secure_session_established_22bf6f),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                                )
                            }
                        }
                    }
                }
            }
            problem?.let {
                Text(
                    when (it) {
                        SendProblem.NO_SESSION -> stringResource(R.string.session_not_established_yet_37766f)
                        SendProblem.NO_RELAY -> stringResource(R.string.couldn_t_send_this_right_now_try_44d595)
                        SendProblem.QUEUE_FULL -> stringResource(R.string.too_many_messages_queued_while_0960b9)
                        SendProblem.ENCRYPT_FAILED -> stringResource(R.string.couldn_t_encrypt_this_message_18b495)
                    },
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
            Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                NoKeyboardLearning {
                    OutlinedTextField(
                        value = draft,
                        onValueChange = { draft = it },
                        modifier = Modifier.weight(1f),
                        placeholder = { Text(stringResource(R.string.type_a_message_745cbc)) },
                        maxLines = 5,
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences, autoCorrectEnabled = false),
                    )
                }
                val sendLabel = stringResource(R.string.send_message_93a26b)
                Button(
                    onClick = { vm.send(draft) { draft = "" } },
                    enabled = draft.isNotBlank(),
                    modifier = Modifier.semantics { contentDescription = sendLabel },
                ) { Text("↑") }
            }
        }
    }
}

private fun rowKey(r: ChatRow): String = when (r) {
    is ChatRow.Message -> "m${r.idHex}"
    is ChatRow.Session -> "s${r.timeMillis}${r.renewed}"
}

@Composable
private fun Bubble(m: ChatRow.Message, showStatus: Boolean) {
    val context = LocalContext.current
    val time = remember(m.timeMillis) { DateFormat.getTimeFormat(context).format(Date(m.timeMillis)) }
    Column(Modifier.fillMaxWidth(), horizontalAlignment = if (m.outgoing) Alignment.End else Alignment.Start) {
        Box(
            Modifier
                .background(if (m.outgoing) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(16.dp))
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            Column {
                Text(m.text, style = MaterialTheme.typography.bodyLarge)
                Text(time, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.align(Alignment.End))
            }
        }
        if (m.outgoing && showStatus) {
            val (glyph, text) = when (m.state) {
                MessageState.SENDING -> "…" to stringResource(R.string.sending_b8ed52)
                MessageState.RELAYED -> "✓" to stringResource(R.string.sent_to_the_relay_af2efe)
                MessageState.DELIVERED -> "✓✓" to stringResource(R.string.delivered_to_their_phone_086abe)
                MessageState.FAILED -> "!" to stringResource(R.string.expired_before_reaching_them_2b5970)
                MessageState.RECEIVED -> "" to ""
            }
            Text(
                "$glyph $text",
                style = MaterialTheme.typography.labelSmall,
                color = if (m.state == MessageState.FAILED) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 2.dp, end = 4.dp),
            )
        }
    }
}
