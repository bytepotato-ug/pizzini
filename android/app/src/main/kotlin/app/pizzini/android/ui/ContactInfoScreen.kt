package app.pizzini.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.R
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.PqIdentityAuthentication
import app.pizzini.android.engine.ReceiptMode

/** One contact: its name (changeable) and the safety number to compare in person (PROTOCOL 4.4). */
@Composable
fun ContactInfoScreen(messaging: Messaging, peerHex: String, onBack: () -> Unit) {
    val vm: ChatViewModel = viewModel(key = "chat-$peerHex", factory = PizziniViewModelFactory(messaging, peerHex))
    val contact by vm.contact.collectAsState()
    var name by rememberSaveable { mutableStateOf(contact?.name.orEmpty()) }
    val number = vm.safetyNumber()
    ScreenFrame(title = stringResource(R.string.safety_number_97a2aa), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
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
                Row(Modifier.fillMaxWidth().clickable { vm.setReadReceipts(m) }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = mode == m, onClick = { vm.setReadReceipts(m) })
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
        }
    }
}
