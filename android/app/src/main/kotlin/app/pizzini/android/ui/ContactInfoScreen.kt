package app.pizzini.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.R
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.PqIdentityAuthentication
import app.pizzini.android.engine.ReceiptMode
import app.pizzini.android.engine.Verification

/** One contact: its name (changeable) and the safety number to compare in person (PROTOCOL 4.4). */
@Composable
fun ContactInfoScreen(messaging: Messaging, peerHex: String, onBack: () -> Unit, onBlocked: () -> Unit = onBack) {
    val vm: ChatViewModel = viewModel(key = "chat-$peerHex", factory = PizziniViewModelFactory(messaging, peerHex))
    val contact by vm.contact.collectAsState()
    var name by rememberSaveable { mutableStateOf(contact?.name.orEmpty()) }
    val number = vm.safetyNumber()
    var confirmBlock by remember { mutableStateOf(false) }
    ScreenFrame(title = stringResource(R.string.safety_number_97a2aa), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
            val who0 = contact?.let { displayName(it) } ?: ""
            VerificationBannerBox(contact?.verification ?: Verification.UNKNOWN, who0, contact?.verifiedAtMillis ?: 0L)
            Text(stringResource(R.string.name_dcd1d5), style = MaterialTheme.typography.labelLarge)
            Row {
                OutlinedTextField(value = name, onValueChange = { name = it }, singleLine = true, modifier = Modifier.weight(1f), placeholder = { Text(stringResource(R.string.name_e_g_alice_880ffb)) })
            }
            Button(onClick = { vm.rename(name) }, modifier = Modifier.padding(top = 8.dp)) { Text(stringResource(R.string.rename_3064d7)) }

            val receipts by vm.defaultReceipts.collectAsState()
            val mode = contact?.readReceipts ?: ReceiptMode.DEFAULT
            Text(stringResource(R.string.send_read_receipts_b03759), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
            for (m in ReceiptMode.entries) {
                val label = when (m) {
                    ReceiptMode.DEFAULT -> stringResource(R.string.read_receipts_default_b7c745, if (receipts) stringResource(R.string.on_130011) else stringResource(R.string.off_ca7981))
                    ReceiptMode.ON -> stringResource(R.string.read_receipts_on_for_this_chat_dc2f9b)
                    ReceiptMode.OFF -> stringResource(R.string.read_receipts_off_for_this_chat_ab8bfe)
                }
                Row(
                    Modifier.fillMaxWidth().selectable(mode == m, role = Role.RadioButton) { vm.setReadReceipts(m) }.heightIn(min = PizziniStyle.target),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = mode == m, onClick = null, modifier = Modifier.padding(end = PizziniStyle.inset))
                    Text(label, style = MaterialTheme.typography.bodyLarge)
                }
            }

            Text(stringResource(R.string.compare_the_numbers_b01a0c), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
            Text(
                number ?: "",
                style = MaterialTheme.typography.titleLarge,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
            )
            Text(stringResource(R.string.both_phones_must_show_the_same_e62c38), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val authentication = when (messaging.pqIdentityAuthentication(peerHex)) {
                PqIdentityAuthentication.SCANNED_AND_PROVEN -> R.string.post_quantum_identity_matched_a_a331af
                PqIdentityAuthentication.FIRST_SEEN_ONLINE -> R.string.post_quantum_identity_first_seen_4d3250
                PqIdentityAuthentication.SCANNED_AWAITING_PROOF -> R.string.scanned_post_quantum_identity_35409c
                PqIdentityAuthentication.UNKNOWN -> R.string.post_quantum_identity_not_147ee8
            }
            Text(
                stringResource(authentication),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp),
            )

            // The two lines the digits do not cover on their own: the key that signs the contact's device list, and the contact's
            // post-quantum identity, which safety number version 2 commits to (docs/PROTOCOL.md 11.9, 11.11, 14).
            Text(stringResource(R.string.why_this_matters_8893df), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
            Text(
                stringResource(R.string.the_60_digits_below_are_computed_6d7f24, who0),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val lines = remember(peerHex, number) { vm.identityLines() }
            val who = contact?.let { displayName(it) } ?: ""
            if (lines != null) {
                Text(stringResource(R.string.device_list_key_d64ed8), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
                if (lines.listKey != null) {
                    Text(lines.listKey, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
                    Text(
                        if (lines.listKeyFromList) stringResource(R.string.from_the_device_list_sent_both_720344, who, who)
                        else stringResource(R.string.from_the_qr_code_you_scanned_has_5aadc1, who),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Text(
                        stringResource(R.string.has_no_device_list_yet_until_one_c36a40, who, who, who),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(stringResource(R.string.post_quantum_identity_463c3e), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
                if (lines.pqFingerprint != null) {
                    Text(lines.pqFingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
                }
                Text(
                    when {
                        lines.numberIsV2 && lines.pqFromCard -> stringResource(R.string.the_digits_above_include_the_0a95a3, who)
                        lines.numberIsV2 -> stringResource(R.string.the_digits_above_include_the_c56e9d, who, who)
                        else -> stringResource(R.string.has_not_shown_a_post_quantum_d6294c, who)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Text(stringResource(R.string.how_to_compare_deab2b), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
            Text(stringResource(R.string.s_1_call_voice_or_video_not_a_c52086, who0), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(stringResource(R.string.s_2_read_the_digits_to_each_other_6a4e61), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(stringResource(R.string.s_3_if_every_group_matches_tap_2312b4), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (contact?.verification != Verification.VERIFIED) {
                Button(onClick = { vm.setVerified(true) }, modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) { Text(stringResource(R.string.they_match_mark_as_verified_95eb36)) }
                OutlinedButton(onClick = { vm.setVerified(false) }, modifier = Modifier.fillMaxWidth().padding(top = 4.dp)) { Text(stringResource(R.string.they_don_t_match_187531)) }
            } else {
                OutlinedButton(onClick = { vm.setVerified(false) }, modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) { Text(stringResource(R.string.mark_as_not_verified_54d86d)) }
            }

            // Block (ChatView.swift, the Block entry of the menu): what the user is told is the text of the iOS dialog.
            if (contact?.blocked == true) {
                OutlinedButton(onClick = { vm.setBlocked(false) }, modifier = Modifier.fillMaxWidth().padding(top = 32.dp)) { Text(stringResource(R.string.unblock_712da6)) }
            } else {
                OutlinedButton(onClick = { confirmBlock = true }, modifier = Modifier.fillMaxWidth().padding(top = 32.dp)) {
                    Text(stringResource(R.string.block_211d0b), color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
    if (confirmBlock) BlockDialog(onConfirm = { confirmBlock = false; vm.setBlocked(true) { onBlocked() } }, onDismiss = { confirmBlock = false })
}

@Composable
private fun BlockDialog(onConfirm: () -> Unit, onDismiss: () -> Unit) {
    SecureAlertDialog(
        title = stringResource(R.string.block_211d0b),
        text = stringResource(R.string.block_this_contact_they_won_t_be_edbeaf),
        confirm = stringResource(R.string.block_211d0b),
        onConfirm = onConfirm,
        onDismiss = onDismiss,
    )
}

/** The status banner at the top of the safety number screen: verified (green), scanned in person (orange), pasted (red). Nothing for a contact whose origin is unknown. */
@Composable
private fun VerificationBannerBox(state: Verification, who: String, verifiedAt: Long) {
    val green = PizziniStyle.verified
    val orange = PizziniStyle.warning
    val red = PizziniStyle.danger
    val (title, body, tint) = when (state) {
        Verification.VERIFIED -> {
            val whenText = if (verifiedAt > 0) java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT).format(java.util.Date(verifiedAt)) else stringResource(R.string.earlier_2a51d3)
            Triple(stringResource(R.string.verified_4f7838), stringResource(R.string.you_confirmed_this_safety_number_cc4b15, who, whenText), green)
        }
        Verification.SCANNED -> Triple(stringResource(R.string.scanned_in_person_75789b), stringResource(R.string.you_scanned_s_qr_code_on_this_89be46, who), orange)
        Verification.PASTED -> Triple(stringResource(R.string.pasted_not_yet_verified_1da517), stringResource(R.string.this_identity_was_pasted_from_b739ce, who), red)
        Verification.UNKNOWN -> return
    }
    Column(Modifier.fillMaxWidth().padding(bottom = 16.dp).background(tint, androidx.compose.foundation.shape.RoundedCornerShape(12.dp)).padding(12.dp)) {
        Text(title, color = Color.White, style = MaterialTheme.typography.titleSmall)
        Text(body, color = Color.White, style = MaterialTheme.typography.bodySmall)
    }
}
