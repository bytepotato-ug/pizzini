package app.pizzini.android.ui

import android.text.format.DateUtils
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.R
import app.pizzini.android.engine.GroupAction
import app.pizzini.android.engine.MemberInfo
import app.pizzini.android.engine.Messaging

@Composable
private fun memberName(m: MemberInfo): String = when {
    m.isMe -> stringResource(R.string.you_08b041)
    m.name.isNotBlank() -> m.name
    else -> stringResource(R.string.contact_d3347e, m.idHex.drop(2).take(8))
}

@Composable
private fun memberCaption(m: MemberInfo): String? = when {
    m.isMe -> null
    m.inContacts -> stringResource(R.string.verified_1_1_4b246f)
    m.addedByMe -> stringResource(R.string.added_by_not_verified_in_person_f9ded9, stringResource(R.string.you_bb0347))
    m.addedBy.isNotBlank() -> stringResource(R.string.added_by_not_verified_in_person_f9ded9, m.addedBy)
    else -> stringResource(R.string.added_by_another_admin_not_134c67)
}

@Composable
private fun MemberRow(m: MemberInfo, onClick: (() -> Unit)?) {
    Row(
        Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(memberName(m), style = MaterialTheme.typography.bodyLarge)
                if (m.admin) Text(stringResource(R.string.admin_8c6976), style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary)
                if (m.pendingKeys) Text("⏳ " + stringResource(R.string.waiting_for_keys_80b699), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary)
            }
            memberCaption(m)?.let { Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
    }
    HorizontalDivider()
}

// ───── new group ─────────────────────────────────────────────────────

@Composable
fun NewGroupScreen(messaging: Messaging, onBack: () -> Unit, onCreated: (String) -> Unit) {
    val vm: NewGroupViewModel = viewModel(key = "newgroup", factory = PizziniViewModelFactory(messaging))
    val contacts by vm.contacts.collectAsState()
    val selected by vm.selected.collectAsState()
    val state by vm.state.collectAsState()
    var name by rememberSaveable { mutableStateOf("") }
    val created = (state as? GroupFormState.Created)?.groupHex
    androidx.compose.runtime.LaunchedEffect(created) { if (created != null) onCreated(created) }

    ScreenFrame(title = stringResource(R.string.new_group_df796c), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                singleLine = true,
                label = { Text(stringResource(R.string.group_name_762ebb)) },
                modifier = Modifier.fillMaxWidth(),
            )
            Text(stringResource(R.string.members_1044a4), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 20.dp, bottom = 4.dp))
            if (contacts.isEmpty()) {
                Text(
                    stringResource(R.string.pair_some_contacts_first_groups_8adf55),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                for (c in contacts) {
                    val checked = c.idHex in selected
                    Row(
                        Modifier.fillMaxWidth().toggleable(checked, role = Role.Checkbox) { vm.toggle(c.idHex) }.heightIn(min = PizziniStyle.target),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = checked, onCheckedChange = null, modifier = Modifier.padding(end = PizziniStyle.inset))
                        Text(displayName(c), style = MaterialTheme.typography.bodyLarge)
                    }
                }
            }
            Text(
                stringResource(R.string.you_re_added_as_admin_443686, NewGroupViewModel.MAX_MEMBERS),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp),
            )
            when (state) {
                GroupFormState.Failed -> Text(stringResource(R.string.couldn_t_create_the_group_664181), color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 8.dp))
                GroupFormState.NoRelay -> Text(stringResource(R.string.couldn_t_send_this_right_now_try_44d595), color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 8.dp))
                else -> Unit
            }
            Button(
                onClick = { vm.create(name) },
                enabled = vm.canCreate(name) && state != GroupFormState.Working,
                modifier = Modifier.padding(top = 16.dp),
            ) { Text(stringResource(R.string.create_475949)) }
        }
    }
}

// ───── invitation ────────────────────────────────────────────────────

@Composable
fun GroupInvitationScreen(messaging: Messaging, groupHex: String, onBack: () -> Unit, onDone: () -> Unit) {
    val vm: GroupViewModel = viewModel(key = "group-$groupHex", factory = PizziniViewModelFactory(messaging, groupHex))
    val g by vm.group.collectAsState()
    val error by vm.error.collectAsState()
    var confirmDecline by remember { mutableStateOf(false) }
    val group = g
    ScreenFrame(title = stringResource(R.string.group_invitation_373387), onBack = onBack) {
        if (group == null) {
            CenteredMessage(stringResource(R.string.group_invitation_373387))
            return@ScreenFrame
        }
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
            Column(Modifier.padding(16.dp)) {
                Text(stringResource(R.string.invitation_af4ea0), style = MaterialTheme.typography.titleMedium)
                Text(group.name, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.padding(top = 8.dp))
                Text(pluralStringResource(R.plurals.lld_members_52eea2, group.members.size, group.members.size), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                val inviter = group.invitedBy.ifBlank { null } ?: if (group.members.any { it.isMe }) stringResource(R.string.another_admin_a7539f) else null
                inviter?.let {
                    Text(stringResource(R.string.invited_by_c7a6f1) + ": " + it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
                }
                Text(
                    stringResource(R.string.you_were_added_to_this_group_by_a8033b),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 12.dp),
                )
            }
            Text(stringResource(R.string.members_1044a4), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
            for (m in group.members) MemberRow(m, onClick = null)
            error?.let {
                Text(
                    if (it.offline) stringResource(R.string.couldn_t_send_this_right_now_try_44d595) else stringResource(R.string.couldn_t_encrypt_this_message_18b495),
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(16.dp),
                )
            }
            if (!group.iAmActive) {
                Text(
                    stringResource(R.string.this_invitation_is_no_longer_7ee42b),
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(16.dp),
                )
                OutlinedButton(onClick = { vm.run(GroupAction.Decline) { onBack() } }, modifier = Modifier.padding(horizontal = 16.dp)) { Text(stringResource(R.string.dismiss_48845b)) }
            } else {
                Column(Modifier.padding(PizziniStyle.section), verticalArrangement = Arrangement.spacedBy(PizziniStyle.small)) {
                    Button(onClick = { vm.run(GroupAction.Accept) { onDone() } }) { Text(stringResource(R.string.join_group_48a258)) }
                    OutlinedButton(onClick = { confirmDecline = true }) { Text(stringResource(R.string.decline_a2d285), color = MaterialTheme.colorScheme.error) }
                }
            }
        }
    }
    if (confirmDecline) {
        SecureAlertDialog(
            title = stringResource(R.string.decline_this_invitation_d7a34b),
            text = stringResource(R.string.the_group_disappears_from_this_08eee1),
            confirm = stringResource(R.string.decline_a2d285),
            onConfirm = { confirmDecline = false; vm.run(GroupAction.Decline) { onBack() } },
            onDismiss = { confirmDecline = false },
        )
    }
}

// ───── settings ──────────────────────────────────────────────────────

@Composable
fun GroupSettingsScreen(messaging: Messaging, groupHex: String, onBack: () -> Unit, onLeft: () -> Unit) {
    val vm: GroupViewModel = viewModel(key = "group-$groupHex", factory = PizziniViewModelFactory(messaging, groupHex))
    val g by vm.group.collectAsState()
    val error by vm.error.collectAsState()
    val context = LocalContext.current
    var rename by remember { mutableStateOf(false) }
    var add by remember { mutableStateOf(false) }
    var leave by remember { mutableStateOf(false) }
    var memberMenu by remember { mutableStateOf<MemberInfo?>(null) }
    val group = g
    ScreenFrame(
        title = stringResource(R.string.group_settings_ba4062),
        onBack = onBack,
        actions = {
            if (group?.iAmAdmin == true) ToolbarAction(R.drawable.ic_plus, stringResource(R.string.add_member_171084)) { add = true }
        },
    ) {
        if (group == null) {
            CenteredMessage(stringResource(R.string.group_settings_ba4062))
            return@ScreenFrame
        }
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
            Column(Modifier.padding(16.dp)) {
                Text(stringResource(R.string.name_dcd1d5), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(group.name, style = MaterialTheme.typography.titleLarge)
                if (group.iAmAdmin) TextButton(onClick = { rename = true }) { Text(stringResource(R.string.rename_group_98d254)) }
                Text(pluralStringResource(R.plurals.lld_members_52eea2, group.members.size, group.members.size), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
                Text(
                    stringResource(R.string.created_d70b9e) + ": " + DateUtils.formatDateTime(context, group.createdMillis, DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_ABBREV_MONTH or DateUtils.FORMAT_SHOW_YEAR),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    stringResource(if (group.postQuantumAuthentication) R.string.post_quantum_group_5c3520 else R.string.legacy_group_with_classical_458a34),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            error?.let { e ->
                Text(
                    when {
                        e.offline -> stringResource(R.string.couldn_t_send_this_right_now_try_44d595)
                        e.refusal == GroupRefusal.OUTRANKED -> stringResource(R.string.only_an_admin_who_has_been_in_d65e24)
                        e.refusal == GroupRefusal.CANNOT_PROMOTE_OLDER -> stringResource(R.string.only_a_newer_member_can_be_made_1fa0c0)
                        e.action is GroupAction.Rename -> stringResource(R.string.couldn_t_rename_the_group_try_d46f27)
                        e.action is GroupAction.Remove -> stringResource(R.string.couldn_t_remove_this_member_try_9d8da4)
                        e.action is GroupAction.Promote -> stringResource(R.string.couldn_t_promote_this_member_try_edfeae)
                        e.action is GroupAction.Demote -> stringResource(R.string.couldn_t_demote_this_admin_try_8f48a0)
                        e.action is GroupAction.ResendKeys -> stringResource(R.string.couldn_t_resend_keys_try_again_f454b5)
                        else -> stringResource(R.string.couldn_t_encrypt_this_message_18b495)
                    },
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
            Text(stringResource(R.string.members_1044a4), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
            for (m in group.members) {
                // The same rules as iOS: an admin may act on the others; the last admin cannot be removed or demoted.
                val canAct = group.iAmAdmin && !m.isMe
                val onlyAdmin = m.admin && !group.moreThanOneAdmin
                MemberRow(m, onClick = if (canAct && !onlyAdmin) ({ memberMenu = m }) else null)
            }
            if (group.iAmActive) {
                Text(stringResource(R.string.sender_key_hygiene_f75bb1), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 20.dp))
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.run(GroupAction.RotateKey) }) { Text(stringResource(R.string.rotate_my_sender_key_now_50e34f)) }
                    if (group.anyMemberPendingKeys) OutlinedButton(onClick = { vm.run(GroupAction.ResendKeys) }) { Text(stringResource(R.string.resend_my_key_to_members_waiting_970916)) }
                    Text(
                        stringResource(R.string.generates_a_fresh_chain_and_031211),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Column(Modifier.padding(16.dp)) {
                OutlinedButton(onClick = { leave = true }) { Text(stringResource(R.string.leave_group_347539), color = MaterialTheme.colorScheme.error) }
                Text(
                    stringResource(R.string.removes_the_group_from_this_64462d),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
        }
    }
    memberMenu?.let { m ->
        val entries = buildList {
            if (!m.admin) add(MenuEntry(stringResource(R.string.promote_to_admin_ae687c)) { vm.run(GroupAction.Promote(m.idHex)) })
            if (m.admin && g?.moreThanOneAdmin == true) add(MenuEntry(stringResource(R.string.demote_to_member_67b5c7)) { vm.run(GroupAction.Demote(m.idHex)) })
            add(MenuEntry(stringResource(R.string.remove_c3812f), destructive = true) { vm.run(GroupAction.Remove(m.idHex)) })
        }
        SecureMenuDialog(memberName(m), entries, onDismiss = { memberMenu = null })
    }
    if (rename) {
        var draft by rememberSaveable { mutableStateOf(group?.name.orEmpty()) }
        SecureDialog(
            title = stringResource(R.string.rename_group_98d254),
            onDismiss = { rename = false },
            confirm = {
                TextButton(
                    enabled = draft.isNotBlank() && draft.trim() != group?.name,
                    onClick = { rename = false; vm.run(GroupAction.Rename(draft.trim())) },
                ) { Text(stringResource(R.string.save_1509f5)) }
            },
        ) {
            OutlinedTextField(value = draft, onValueChange = { draft = it }, singleLine = true, label = { Text(stringResource(R.string.new_name_04eea2)) })
        }
    }
    if (add) {
        SecureDialog(title = stringResource(R.string.add_member_171084), onDismiss = { add = false }) {
            Column {
                val candidates = group?.addCandidates.orEmpty()
                if (candidates.isEmpty()) {
                    Text(stringResource(R.string.no_more_contacts_to_add_every_1_a8fe05), style = MaterialTheme.typography.bodyMedium)
                }
                for (c in candidates) {
                    TextButton(onClick = { add = false; vm.run(GroupAction.Invite(c.idHex)) }, modifier = Modifier.fillMaxWidth()) {
                        Text(displayName(c), modifier = Modifier.fillMaxWidth())
                    }
                }
            }
        }
    }
    if (leave) {
        SecureAlertDialog(
            title = stringResource(R.string.leave_this_group_on_this_device_e10408),
            text = stringResource(R.string.the_group_disappears_from_this_fd3fc7),
            confirm = stringResource(R.string.leave_group_347539),
            onConfirm = { leave = false; vm.run(GroupAction.Leave) { onLeft() } },
            onDismiss = { leave = false },
        )
    }
}
