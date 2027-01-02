package app.pizzini.android.ui

import android.provider.DocumentsContract
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.provider.OpenableColumns
import android.text.format.DateFormat
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.R
import app.pizzini.android.engine.AttachmentInfo
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.FileWarning
import app.pizzini.android.engine.MessageState
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.QuoteInfo
import app.pizzini.android.engine.ReactionGroup
import app.pizzini.android.engine.Verification
import app.pizzini.android.media.AttachmentPrep
import app.pizzini.android.qr.QrCodes
import app.pizzini.android.qr.QrMatrix
import app.pizzini.android.search.ChatSearch
import app.pizzini.android.voice.VoiceNotes
import app.pizzini.android.voice.isVoiceNote
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The emoji of the quick row and of "More emoji" (`QuickReactions`, MessageActionViews.swift): the same set as on iOS. */
object ReactionEmoji {
    val quick = listOf("👍", "❤️", "😂", "😮", "😢", "🙏")
    val more = listOf(
        "🔥", "🎉", "👏", "🙌", "💯", "✅", "👀", "🤔",
        "😍", "😅", "🥹", "😡", "👎", "💔", "🤝", "🫡",
        "😊", "😎", "🤣", "😭", "🥳", "😴", "🤷", "🙈",
        "💪", "🌟", "☕️", "🍕", "🎶", "🌈", "⚡️", "🫶",
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ChatScreen(messaging: Messaging, scopeHex: String, onBack: () -> Unit, onInfo: (String) -> Unit, focus: ChatSearch.Focus? = null) {
    val vm: ChatViewModel = viewModel(key = "chat-$scopeHex", factory = PizziniViewModelFactory(messaging, scopeHex))
    val rows by vm.rows.collectAsState()
    val contact by vm.contact.collectAsState()
    val group by vm.group.collectAsState()
    val problem by vm.problem.collectAsState()
    val fileIssue by vm.fileIssue.collectAsState()
    val banner by vm.banner.collectAsState()
    val sessionHeld by vm.sessionHeld.collectAsState()
    val needsPairAgain by vm.needsPairAgain.collectAsState()
    var repairCode by remember { mutableStateOf<String?>(null) }
    var scanningCode by remember { mutableStateOf(false) }
    val editText by vm.editText.collectAsState()
    val confirm by vm.confirm.collectAsState()
    var draft by rememberSaveable { mutableStateOf("") }
    // The find bar: in memory only. It arrives filled when the user tapped a hit of the chat list search.
    val find = remember { ChatFindState(focus?.query.orEmpty(), focus?.rowId) }
    val matches = remember(rows, find.query) { ChatSearch.findIds(rows, find.query) }
    val matchSet = remember(matches) { matches.toSet() }
    val listState = rememberLazyListState()
    var menuRow by remember { mutableStateOf<ChatRow.Message?>(null) }
    var emojiRow by remember { mutableStateOf<ChatRow.Message?>(null) }
    var deleteRow by remember { mutableStateOf<ChatRow.Message?>(null) }
    var fileRow by remember { mutableStateOf<ChatRow.Message?>(null) }
    val showThumbnails by vm.inlineThumbnails.collectAsState()
    // Switching previews off drops every decoded picture from memory, whatever chat they came from.
    LaunchedEffect(showThumbnails) { if (!showThumbnails) ThumbnailCache.clear() }
    var attachMenu by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val unlock = LocalUnlock.current
    VoiceNoteBinding(onSend = { unlock.requireFullUse() && vm.sendVoice(it) })
    val voice by VoiceNotes.ui.collectAsState()

    // The picked file is read, checked and cleaned off the main thread; the user is asked only when something needs saying.
    fun picked(uri: Uri?) {
        if (uri == null) return
        scope.launch {
            val outcome = withContext(Dispatchers.IO) { prepareFromUri(context, uri) }
            when (outcome) {
                is AttachmentPrep.Outcome.Ready -> vm.fileReady(outcome.file)
                is AttachmentPrep.Outcome.Blocked -> vm.fileRefused(FileIssue.Blocked(outcome.filename))
                is AttachmentPrep.Outcome.TooLarge -> vm.fileRefused(FileIssue.TooLarge(outcome.filename, outcome.size, outcome.max))
                is AttachmentPrep.Outcome.CouldNotProcess -> vm.fileRefused(FileIssue.CouldNotProcess(outcome.filename))
                is AttachmentPrep.Outcome.UnsupportedMedia -> vm.fileRefused(FileIssue.UnsupportedMedia(outcome.filename))
            }
        }
    }
    val pickMedia = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { picked(it) }
    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { picked(it) }

    LaunchedEffect(rows.size) {
        // Not while the user is on a match: a new message must not pull the chat away from it.
        if (rows.isNotEmpty() && find.current == null) listState.animateScrollToItem(rows.lastIndex)
        vm.opened()
    }
    LaunchedEffect(find.current, rows.isNotEmpty()) {
        val at = rows.indexOfFirst { it is ChatRow.Message && it.rowId == find.current }
        if (at >= 0) listState.animateScrollToItem(at)
    }
    LaunchedEffect(editText) {
        editText?.let {
            draft = it
            vm.editTextShown()
        }
    }

    if (vm.isGroup && group?.invitation == true) {
        GroupInvitationScreen(messaging, scopeHex, onBack = onBack, onDone = {})
        return
    }

    val title = if (vm.isGroup) group?.name.orEmpty() else contact?.let { displayName(it) }.orEmpty()
    ScreenFrame(
        title = title,
        onBack = onBack,
        actions = {
            ToolbarAction(R.drawable.ic_search, stringResource(R.string.search_49c266)) { find.opened = true }
            ToolbarAction(
                if (vm.isGroup) R.drawable.ic_settings else R.drawable.ic_shield,
                stringResource(if (vm.isGroup) R.string.group_settings_ba4062 else R.string.safety_number_97a2aa),
            ) { onInfo(scopeHex) }
        },
    ) {
        Column(Modifier.fillMaxSize().imePadding()) {
            if (sessionHeld) {
                SessionHeldBanner(
                    needsPairAgain = needsPairAgain,
                    onShowCode = { repairCode = vm.repairCode() },
                    onScan = { scanningCode = true },
                    onSafetyNumber = { onInfo(scopeHex) },
                    onAccept = vm::acceptHeldSession,
                    onIgnore = vm::ignoreHeldSession,
                )
            }
            // A contact that was scanned or pasted and not yet compared: the strip that opens the safety number (VerificationBanner).
            if (!vm.isGroup) VerificationStrip(contact?.verification ?: Verification.UNKNOWN, onClick = { onInfo(scopeHex) })
            if (contact?.blocked == true) BlockedStrip(onUnblock = { vm.setBlocked(false) })
            repairCode?.let { code -> RepairCodeDialog(code) { repairCode = null } }
            if (scanningCode) {
                SecureContentDialog(
                    title = null,
                    onDismiss = { scanningCode = false },
                    confirm = null,
                    dismiss = { OutlinedButton(onClick = { scanningCode = false }) { Text(stringResource(R.string.cancel_19766e)) } },
                ) { CameraPart(enabled = true, onCode = { scanningCode = false; vm.pairAgainWithCode(it) }) }
            }
            Box(Modifier.weight(1f).fillMaxWidth()) {
                if (rows.isEmpty()) {
                    val waiting = !vm.isGroup && contact?.sessionReady == false
                    Text(
                        when {
                            waiting && contact?.reconnecting == true -> stringResource(R.string.setting_up_a_new_secure_session_9c757f)
                            waiting -> stringResource(R.string.session_not_established_yet_37766f)
                            else -> stringResource(R.string.say_hi_e276e5)
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.align(Alignment.Center).padding(24.dp),
                    )
                } else {
                    val lastOutgoing = rows.lastOrNull { it is ChatRow.Message && it.outgoing } as? ChatRow.Message
                    LazyColumn(
                        state = listState,
                        modifier = Modifier.fillMaxSize(),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        contentPadding = PaddingValues(12.dp),
                    ) {
                        items(rows, key = { it.key }) { row ->
                            when (row) {
                                is ChatRow.Message -> Bubble(
                                    row,
                                    showStatus = row === lastOutgoing || row.state == MessageState.FAILED,
                                    group = vm.isGroup,
                                    onMenu = { if (!row.rowId.startsWith("pending")) menuRow = row },
                                    onReact = { emoji -> vm.react(row, emoji) },
                                    onFile = { fileRow = row },
                                    bytes = vm::attachmentBytes,
                                    showThumbnails = showThumbnails,
                                    findMark = when {
                                        row.rowId == find.current -> FindMark.CURRENT
                                        row.rowId in matchSet -> FindMark.MATCH
                                        else -> FindMark.NONE
                                    },
                                )
                                is ChatRow.Session -> Note(
                                    when {
                                        row.kind == 3 -> stringResource(R.string.the_safety_number_with_this_a47562)
                                        row.kind == 2 -> stringResource(R.string.the_safety_number_with_this_935295)
                                        row.kind == 1 -> stringResource(R.string.the_safety_number_with_this_bab18b)
                                        row.renewed -> stringResource(R.string.the_secure_session_was_renewed_80a521)
                                        else -> stringResource(R.string.secure_session_established_22bf6f)
                                    },
                                )
                                is ChatRow.Note -> Note(noteText(row.text))
                            }
                        }
                    }
                }
            }
            if (find.visible) ChatFindBar(find, rows, matches)
            sendProblemText(problem, reconnecting = contact?.reconnecting == true)?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) }
            fileIssueText(fileIssue)?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) }
            banner?.let { b ->
                BannerView(b, authorOf = { r -> if (r.outgoing) stringResource(R.string.you_08b041) else (r.senderName.ifBlank { contact?.let { displayName(it) } ?: stringResource(R.string.contact_d3347e, (r.senderIdHex ?: "").take(10).drop(2)) }) }, onCancel = {
                    vm.cancelBanner()
                    if (b is Banner.Edit) draft = ""
                })
            }
            voice.hint?.let { VoiceHint(it) }
            val voiceDraft = voice.draftSeconds
            // One row whose trailing microphone stays at the same place in the composition while a recording starts: a new
            // button would end the press gesture, and a cancelled press discards the recording.
            Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (banner !is Banner.Edit && !voice.recording && voiceDraft == null) {
                    val attachLabel = stringResource(R.string.attach_a_file_21298c)
                    ToolbarAction(R.drawable.ic_plus, attachLabel) { if (unlock.requireFullUse()) attachMenu = true }
                }
                if (voice.recording) {
                    RecordingStrip(voice, Modifier.weight(1f))
                } else if (voiceDraft != null) {
                    DraftStrip(voiceDraft, Modifier.weight(1f))
                } else {
                    PrivateTextField(
                        value = draft,
                        onValueChange = { draft = it },
                        modifier = Modifier.weight(1f),
                        placeholder = { Text(stringResource(R.string.type_a_message_745cbc)) },
                        maxLines = 5,
                        shape = PizziniStyle.field,
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences, autoCorrectEnabled = false),
                    )
                }
                val sendLabel = if (banner is Banner.Edit) stringResource(R.string.save_edit_a7fde1) else stringResource(R.string.send_message_93a26b)
                if (voice.recording || (voiceDraft == null && draft.isBlank() && banner !is Banner.Edit)) {
                    MicButton()
                } else if (voiceDraft == null) {
                    FilledIconButton(
                        // An edit is always possible; a new message needs the trial or the purchase, and the draft stays.
                        onClick = { if (banner is Banner.Edit || unlock.requireFullUse()) vm.send(draft) { draft = "" } },
                        enabled = draft.isNotBlank(),
                        modifier = Modifier.size(PizziniStyle.target),
                    ) {
                        Icon(painterResource(if (banner is Banner.Edit) R.drawable.ic_check else R.drawable.ic_send), sendLabel)
                    }
                }
            }
        }
    }

    // ───── dialogs: every one of them secure ─────
    menuRow?.let { r ->
        val entries = buildList {
            if (!r.deleted) {
                if (r.referenceHex.isNotEmpty()) add(MenuEntry(stringResource(R.string.reply_c253f4)) { vm.startReply(r) })
                add(MenuEntry(stringResource(R.string.react_01fad9)) { emojiRow = r })
                if (r.canEdit) add(MenuEntry(stringResource(R.string.edit_464c4f)) { vm.startEdit(r) })
            }
            if (!r.deleted && r.canDeleteForEveryone) add(MenuEntry(stringResource(R.string.delete_for_everyone_c8ff94), destructive = true) { deleteRow = r })
        }
        if (entries.isEmpty()) menuRow = null else SecureMenuDialog(null, entries, onDismiss = { menuRow = null })
    }
    emojiRow?.let { r ->
        EmojiDialog(selected = r.reactions.firstOrNull { it.mine }?.emoji, onPick = { emojiRow = null; vm.react(r, it) }, onDismiss = { emojiRow = null })
    }
    deleteRow?.let { r ->
        SecureAlertDialog(
            title = stringResource(R.string.delete_this_message_for_everyone_fc9f59),
            text = stringResource(R.string.it_is_replaced_by_a_note_that_it_7874ee),
            confirm = stringResource(R.string.delete_for_everyone_c8ff94),
            onConfirm = { deleteRow = null; vm.deleteForEveryone(r) },
            onDismiss = { deleteRow = null },
        )
    }
    if (attachMenu) {
        SecureMenuDialog(
            stringResource(R.string.attach_a_file_21298c),
            listOf(
                MenuEntry(stringResource(R.string.photo_or_video_4e9145)) { pickMedia.launch(arrayOf("image/*", "video/*")) },
                MenuEntry(stringResource(R.string.file_50009c)) { pickFile.launch(arrayOf("*/*")) },
            ),
            onDismiss = { attachMenu = false },
        )
    }
    confirm?.let { c ->
        val f = c.file
        SecureAlertDialog(
            title = f.filename,
            text = buildString {
                if (f.metadataStripped) appendLine(stringResource(R.string.pizzini_removed_location_and_40dec8))
                when (f.warning) {
                    FileWarning.AUTHOR_INFO -> appendLine(stringResource(R.string.this_file_may_contain_hidden_4b2f91))
                    FileWarning.EXECUTABLE -> appendLine(stringResource(R.string.this_file_is_executable_do_not_801f8e))
                    FileWarning.NONE -> Unit
                }
            }.trim(),
            confirm = stringResource(R.string.send_message_93a26b),
            onConfirm = { vm.confirmFile() },
            onDismiss = { vm.dismissFile() },
        )
    }
    fileRow?.let { r -> FileDialog(r, vm, onDismiss = { fileRow = null }) }
}

/** Name, size and type of the picked file, then the whole prepare step ([AttachmentPrep]). No storage permission: the system picker hands over one file. */
private fun prepareFromUri(context: Context, uri: Uri): AttachmentPrep.Outcome {
    var name = "file"
    return AttachmentPrep.guarded({ name }) {
        var size: Long? = null
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                c.getColumnIndex(OpenableColumns.DISPLAY_NAME).takeIf { it >= 0 }?.let { name = c.getString(it) ?: name }
                c.getColumnIndex(OpenableColumns.SIZE).takeIf { it >= 0 && !c.isNull(it) }?.let { size = c.getLong(it) }
            }
        }
        AttachmentPrep.prepare(name, context.contentResolver.getType(uri), size) { context.contentResolver.openInputStream(uri) }
    }
}

/** A blocked contact whose chat is open (a notification or a link led here): it stays readable, nothing leaves until the block is lifted. */
@Composable
private fun BlockedStrip(onUnblock: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(R.string.you_blocked_this_contact_424287), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.error, modifier = Modifier.weight(1f))
        TextButton(onClick = onUnblock) { Text(stringResource(R.string.unblock_712da6)) }
    }
}

@Composable
private fun sendProblemText(p: SendProblem?, reconnecting: Boolean): String? = when (p) {
    null -> null
    SendProblem.BLOCKED -> stringResource(R.string.you_blocked_this_contact_424287)
    SendProblem.NO_SESSION ->
        if (reconnecting) stringResource(R.string.setting_up_a_new_secure_session_9c757f) else stringResource(R.string.session_not_established_yet_37766f)
    SendProblem.NO_RELAY -> stringResource(R.string.couldn_t_send_this_right_now_try_44d595)
    SendProblem.QUEUE_FULL -> stringResource(R.string.too_many_messages_queued_while_0960b9)
    SendProblem.ENCRYPT_FAILED -> stringResource(R.string.couldn_t_encrypt_this_message_18b495)
    SendProblem.GROUP_NOT_READY -> stringResource(R.string.group_encryption_isn_t_ready_yet_53ce14)
    SendProblem.NOT_MEMBER -> stringResource(R.string.you_are_no_longer_a_member_of_6071d9)
    SendProblem.EDIT_REFUSED -> stringResource(R.string.couldn_t_change_this_message_it_24839a)
}

@Composable
private fun fileIssueText(i: FileIssue?): String? = when (i) {
    null -> null
    is FileIssue.Blocked -> stringResource(R.string.can_t_send_files_of_this_type_7c0af4, i.name)
    is FileIssue.TooLarge -> stringResource(R.string.is_too_large_lld_bytes_max_lld_deb873, i.name, i.size, i.max)
    is FileIssue.CouldNotProcess -> stringResource(R.string.couldn_t_process_before_sending_77964d, i.name)
    is FileIssue.UnsupportedMedia -> stringResource(R.string.pizzini_can_t_remove_hidden_info_ba7f46)
    FileIssue.Refreshing -> stringResource(R.string.refreshing_connection_re_attach_62cca0)
}

@Composable
private fun Note(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
    )
}

@Composable
private fun BannerView(b: Banner, authorOf: @Composable (ChatRow.Message) -> String, onCancel: () -> Unit) {
    val row = when (b) {
        is Banner.Reply -> b.row
        is Banner.Edit -> b.row
    }
    val title = when (b) {
        is Banner.Reply -> stringResource(R.string.replying_to_9f6129, authorOf(row))
        is Banner.Edit -> stringResource(R.string.editing_message_7dbfd4)
    }
    Row(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant).padding(horizontal = 14.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary)
            Text(row.attachment?.filename ?: row.text, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        val cancel = if (b is Banner.Reply) stringResource(R.string.cancel_reply_2355f7) else stringResource(R.string.cancel_editing_d07a5a)
        ToolbarAction(R.drawable.ic_close, cancel, onCancel)
    }
}

@OptIn(ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)
@Composable
private fun Bubble(
    m: ChatRow.Message,
    showStatus: Boolean,
    group: Boolean,
    onMenu: () -> Unit,
    onReact: (String) -> Unit,
    onFile: () -> Unit,
    bytes: (String) -> ByteArray?,
    showThumbnails: Boolean,
    findMark: FindMark = FindMark.NONE,
) {
    val context = LocalContext.current
    val time = remember(m.timeMillis) { DateFormat.getTimeFormat(context).format(Date(m.timeMillis)) }
    Column(Modifier.fillMaxWidth(), horizontalAlignment = if (m.outgoing) Alignment.End else Alignment.Start) {
        if (group && !m.outgoing) {
            val name = m.senderName.ifBlank { stringResource(R.string.contact_d3347e, (m.senderIdHex ?: "").take(10).drop(2)) }
            Text(name, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(start = 4.dp, bottom = 2.dp))
        }
        Box(
            Modifier
                .widthIn(max = 400.dp)
                .clip(PizziniStyle.bubble)
                .background(if (m.outgoing) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant)
                .then(
                    when (findMark) {
                        FindMark.NONE -> Modifier
                        FindMark.MATCH -> Modifier.border(1.dp, MaterialTheme.colorScheme.tertiary, PizziniStyle.bubble)
                        FindMark.CURRENT -> Modifier.border(3.dp, MaterialTheme.colorScheme.tertiary, PizziniStyle.bubble)
                    },
                )
                .combinedClickable(onClick = {}, onLongClick = onMenu)
                .heightIn(min = PizziniStyle.target)
                .padding(horizontal = PizziniStyle.inset, vertical = PizziniStyle.small),
        ) {
            Column {
                m.quote?.let { QuoteView(it) }
                if (m.deleted) {
                    Text(
                        if (m.outgoing) stringResource(R.string.you_deleted_this_message_531e1c) else stringResource(R.string.this_message_was_deleted_877be1),
                        style = MaterialTheme.typography.bodyLarge,
                        fontStyle = FontStyle.Italic,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    m.attachment?.let {
                        if (isVoiceNote(it.filename, it.mime)) VoiceNoteTile(m.rowId, it, onFile = onFile, bytes = bytes)
                        else AttachmentTile(m.rowId, it, showThumbnails = showThumbnails, onClick = onFile, bytes = bytes)
                    }
                    if (m.text.isNotBlank()) Text(m.text, style = MaterialTheme.typography.bodyLarge)
                }
                Row(Modifier.align(Alignment.End), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (m.edited && !m.deleted) Text(stringResource(R.string.edited_1fb9f4), style = MaterialTheme.typography.labelSmall, fontStyle = FontStyle.Italic, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(time, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        if (m.reactions.isNotEmpty()) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.padding(top = 2.dp)) {
                for (g in m.reactions) ReactionChip(g, onClick = { onReact(g.emoji) })
            }
        }
        if (m.outgoing && showStatus) {
            val (glyph, text) = when {
                m.readByPeer -> "👁" to stringResource(R.string.read_9b9a8d)
                m.state == MessageState.SENDING -> "…" to stringResource(R.string.sending_b8ed52)
                m.state == MessageState.RELAYED -> "✓" to stringResource(R.string.sent_to_the_relay_af2efe)
                m.state == MessageState.DELIVERED -> "✓✓" to stringResource(R.string.delivered_to_their_phone_086abe)
                m.state == MessageState.FAILED -> "!" to stringResource(R.string.expired_before_reaching_them_2b5970)
                else -> "" to ""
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

@Composable
private fun ReactionChip(g: ReactionGroup, onClick: () -> Unit) {
    Row(
        Modifier
            .clip(RoundedCornerShape(50))
            .background(if (g.mine) MaterialTheme.colorScheme.primary.copy(alpha = 0.18f) else MaterialTheme.colorScheme.surfaceVariant)
            .border(1.dp, if (g.mine) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(50))
            .clickable(onClick = onClick)
            .sizeIn(minWidth = PizziniStyle.target, minHeight = PizziniStyle.target)
            .padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(3.dp, Alignment.CenterHorizontally),
    ) {
        Text(g.emoji, style = MaterialTheme.typography.bodyMedium)
        if (g.count > 1) Text(g.count.toString(), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun QuoteView(q: QuoteInfo) {
    Row(Modifier.padding(bottom = 6.dp).height(androidx.compose.foundation.layout.IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Box(Modifier.width(3.dp).fillMaxSize().background(MaterialTheme.colorScheme.primary, RoundedCornerShape(2.dp)))
        Column {
            if (q.text == null) {
                Text(stringResource(R.string.original_message_not_available_b86ef4), style = MaterialTheme.typography.bodySmall, fontStyle = FontStyle.Italic, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    val who = when {
                        q.authorIsMe -> stringResource(R.string.you_08b041)
                        q.author.isBlank() -> stringResource(R.string.contact_d3347e, q.authorIdHex.take(10).drop(2))
                        else -> q.author
                    }
                    Text(who, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary)
                    if (q.edited) Text(stringResource(R.string.edited_1fb9f4), style = MaterialTheme.typography.labelSmall, fontStyle = FontStyle.Italic, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text(q.text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

// ───── attachments ───────────────────────────────────────────────────

/** Decoded thumbnails, in memory only, bounded. A thumbnail is made from the sealed file by an explicit load of the row on screen. */
private object ThumbnailCache {
    private val cache = object : LinkedHashMap<String, Bitmap>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Bitmap>?): Boolean = size > 24
    }

    @Synchronized
    fun get(key: String): Bitmap? = cache[key]

    @Synchronized
    fun put(key: String, b: Bitmap) {
        cache[key] = b
    }

    /** Called when previews are switched off, so no decoded picture stays in memory. */
    @Synchronized
    fun clear() {
        cache.clear()
    }
}

/** Largest file a thumbnail is decoded from: a hostile image should not be able to cost much memory. */
private const val THUMBNAIL_MAX_BYTES = 16L * 1024 * 1024
private const val THUMBNAIL_EDGE = 512

private fun decodeThumbnail(data: ByteArray): Bitmap? {
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(data, 0, data.size, bounds)
    if (bounds.outWidth <= 0 || bounds.outHeight <= 0 || bounds.outWidth.toLong() * bounds.outHeight > 100_000_000L) return null
    var sample = 1
    while (bounds.outWidth / sample > THUMBNAIL_EDGE * 2 || bounds.outHeight / sample > THUMBNAIL_EDGE * 2) sample *= 2
    return BitmapFactory.decodeByteArray(data, 0, data.size, BitmapFactory.Options().apply { inSampleSize = sample })
}

/**
 * Reads and decodes a picture for the preview, but only when previews are on. With them off nothing received is read or
 * handed to the platform decoder: the tile stays a plain name and size and the tap opens the save dialog.
 */
internal suspend fun loadThumbnail(show: Boolean, rowId: String, a: AttachmentInfo, bytes: (String) -> ByteArray?): Bitmap? {
    if (!show || !a.isImage || !a.available || a.size > THUMBNAIL_MAX_BYTES) return null
    return withContext(Dispatchers.IO) {
        val data = bytes(rowId) ?: return@withContext null
        decodeThumbnail(data)?.also { ThumbnailCache.put(rowId, it) }
    }
}

@Composable
private fun AttachmentTile(rowId: String, a: AttachmentInfo, showThumbnails: Boolean, onClick: () -> Unit, bytes: (String) -> ByteArray?) {
    val context = LocalContext.current
    val thumb by produceState<Bitmap?>(initialValue = if (showThumbnails) ThumbnailCache.get(rowId) else null, rowId, a.available, showThumbnails) {
        if (value != null) return@produceState
        value = loadThumbnail(showThumbnails, rowId, a, bytes)
    }
    Column(Modifier.clickable(onClick = onClick).padding(bottom = 4.dp)) {
        val t = thumb
        if (t != null) {
            Image(
                t.asImageBitmap(),
                contentDescription = a.filename,
                contentScale = ContentScale.Crop,
                modifier = Modifier.size(width = 220.dp, height = 160.dp).clip(RoundedCornerShape(10.dp)),
            )
        } else {
            Column(Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(10.dp)).padding(10.dp)) {
                Text(a.filename, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                if (!a.available) Text(stringResource(if (a.saveFailed) R.string.this_file_could_not_be_saved_on_099486 else R.string.attachment_is_no_longer_8f1127), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
            }
        }
        Text(
            Formatter.formatShortFileSize(context, a.size),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 2.dp),
        )
        when (a.warning) {
            FileWarning.EXECUTABLE -> Text(stringResource(R.string.this_file_is_executable_do_not_801f8e), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
            FileWarning.AUTHOR_INFO -> Text(stringResource(R.string.this_file_may_contain_hidden_4b2f91), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            FileWarning.NONE -> Unit
        }
    }
}

/**
 * What a tap on a file does: nothing opens by itself. The dialog names the file and offers "Save a copy", which writes the
 * decrypted bytes to a place the user picks with the system file picker. Pizzini never hands a file to another app on its own.
 */
@Composable
private fun FileDialog(row: ChatRow.Message, vm: ChatViewModel, onDismiss: () -> Unit) {
    val a = row.attachment ?: run { onDismiss(); return }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var failed by remember { mutableStateOf(false) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument(a.mime.ifBlank { "application/octet-stream" })) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                val discard = { DocumentsContract.deleteDocument(context.contentResolver, uri); Unit }
                val data = try {
                    vm.attachmentBytes(row.rowId)
                } catch (e: java.io.IOException) {
                    null
                }
                if (data == null) {
                    runCatching(discard)
                    false
                } else {
                    writeOrDiscard({ context.contentResolver.openOutputStream(uri) }, data, discard)
                }
            }
            if (ok) onDismiss() else failed = true
        }
    }
    SecureDialog(
        title = a.filename,
        onDismiss = onDismiss,
        confirm = if (a.available) ({ TextButton(onClick = { save.launch(a.filename) }) { Text(stringResource(R.string.save_a_copy_2c2a76)) } }) else null,
    ) {
        Column {
            Text(Formatter.formatShortFileSize(context, a.size), style = MaterialTheme.typography.bodyMedium)
            when (a.warning) {
                FileWarning.EXECUTABLE -> Text(stringResource(R.string.this_file_is_executable_do_not_801f8e), color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 8.dp))
                FileWarning.AUTHOR_INFO -> Text(stringResource(R.string.this_file_may_contain_hidden_4b2f91), modifier = Modifier.padding(top = 8.dp))
                FileWarning.NONE -> Unit
            }
            if (!a.available) Text(stringResource(if (a.saveFailed) R.string.this_file_could_not_be_saved_on_099486 else R.string.attachment_is_no_longer_8f1127), color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 8.dp))
            if (failed) Text(stringResource(R.string.couldn_t_save_this_file_940df9), color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 8.dp))
        }
    }
}

// ───── emoji ─────────────────────────────────────────────────────────

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EmojiDialog(selected: String?, onPick: (String) -> Unit, onDismiss: () -> Unit) {
    var more by remember { mutableStateOf(false) }
    SecureDialog(title = stringResource(R.string.react_01fad9), onDismiss = onDismiss) {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                for (e in ReactionEmoji.quick) EmojiButton(e, e == selected) { onPick(e) }
            }
            if (!more) {
                TextButton(onClick = { more = true }) { Text(stringResource(R.string.more_emoji_28d6ab)) }
            } else {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.padding(top = 8.dp)) {
                    for (e in ReactionEmoji.more) EmojiButton(e, e == selected) { onPick(e) }
                }
            }
        }
    }
}

@Composable
private fun EmojiButton(emoji: String, selected: Boolean, onClick: () -> Unit) {
    Box(
        Modifier
            .sizeIn(minWidth = PizziniStyle.target, minHeight = PizziniStyle.target)
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.2f) else MaterialTheme.colorScheme.surfaceVariant)
            .clickable(onClick = onClick)
            .semantics { this.selected = selected },
        contentAlignment = Alignment.Center,
    ) { Text(emoji, style = MaterialTheme.typography.titleLarge) }
}

/** A new secure session of this contact is on hold (docs/PROTOCOL.md 11.8, "Session replacement"): compare, then decide. */
/** The strip above the message box for a contact whose safety number was not compared: orange when scanned, red when pasted. */
@Composable
internal fun VerificationStrip(state: Verification, onClick: () -> Unit) {
    val (text, color) = when (state) {
        Verification.SCANNED -> stringResource(R.string.compare_safety_number_to_fully_72c23c) to PizziniStyle.warning
        Verification.PASTED -> stringResource(R.string.identity_was_pasted_verify_5fffe1) to PizziniStyle.danger
        else -> return
    }
    Text(
        text,
        color = androidx.compose.ui.graphics.Color.White,
        style = MaterialTheme.typography.labelLarge,
        modifier = Modifier.fillMaxWidth().padding(horizontal = PizziniStyle.inset, vertical = PizziniStyle.small)
            .clip(RoundedCornerShape(PizziniStyle.inset)).background(color)
            .clickable(role = Role.Button, onClick = onClick)
            .heightIn(min = PizziniStyle.target, max = 160.dp).verticalScroll(rememberScrollState())
            .padding(horizontal = PizziniStyle.inset, vertical = PizziniStyle.inset),
    )
}

@Composable
internal fun SessionHeldBanner(needsPairAgain: Boolean, onShowCode: () -> Unit, onScan: () -> Unit, onSafetyNumber: () -> Unit, onAccept: () -> Unit, onIgnore: () -> Unit) {
    Column(
        Modifier.fillMaxWidth().heightIn(max = 240.dp).verticalScroll(rememberScrollState())
            .background(MaterialTheme.colorScheme.errorContainer).padding(horizontal = PizziniStyle.inset, vertical = PizziniStyle.small),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        // A contact that proved the pair key (PROTOCOL 11.10) gets no "accept": a thief of the identity key passes a safety
        // number check. The way back is to scan their code again in person.
        Text(
            if (needsPairAgain) stringResource(R.string.this_contact_could_not_prove_it_d2219d)
            else stringResource(R.string.a_new_secure_session_from_this_ddf582),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onErrorContainer,
        )
        Column(verticalArrangement = Arrangement.spacedBy(PizziniStyle.small)) {
            OutlinedButton(onClick = onSafetyNumber) { Text(stringResource(R.string.safety_number_97a2aa)) }
            if (needsPairAgain) {
                Button(onClick = onShowCode) { Text(stringResource(R.string.show_my_code_e3a812)) }
                Button(onClick = onScan) { Text(stringResource(R.string.scan_their_code_5d0587)) }
            } else {
                Button(onClick = onAccept) { Text(stringResource(R.string.accept_new_session_555e4c)) }
            }
            OutlinedButton(onClick = onIgnore) { Text(stringResource(R.string.ignore_fce77c)) }
        }
    }
}

/** The pairing code as a QR code (PROTOCOL 11.10, "Re-pairing"): shown to the contact in person, who scans it. */
@Composable
internal fun RepairCodeDialog(code: String, onDone: () -> Unit) {
    val matrix: QrMatrix? = remember(code) { runCatching { QrCodes.encode(code) }.getOrNull() }
    SecureContentDialog(
        title = stringResource(R.string.show_my_code_e3a812),
        onDismiss = onDone,
        confirm = { Button(onClick = onDone) { Text(stringResource(R.string.done_11a676)) } },
        dismiss = null,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(stringResource(R.string.show_this_code_to_your_contact_07c686), style = MaterialTheme.typography.bodyMedium)
            if (matrix != null) {
                // Always black on white with a quiet zone, also in dark mode: scanners need the contrast.
                Canvas(Modifier.fillMaxWidth().aspectRatio(1f).background(Color.White).padding(16.dp)) {
                    val cell = size.width / matrix.size
                    for (y in 0 until matrix.size) for (x in 0 until matrix.size) {
                        if (matrix[x, y]) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
                    }
                }
            }
        }
    }
}
