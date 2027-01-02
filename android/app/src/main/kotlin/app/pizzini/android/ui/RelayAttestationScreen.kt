package app.pizzini.android.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.R
import app.pizzini.android.engine.Messaging

/** "Germany" and the like are localized from the catalog; any other label stays as the relay registry spells it. */
@Composable
fun relayDisplayLabel(label: String): String {
    val prefix = "Relay "
    if (!label.startsWith(prefix)) return label
    val rest = label.removePrefix(prefix)
    val space = rest.lastIndexOf(' ')
    val number = if (space > 0) rest.substring(space + 1).toIntOrNull() else null
    val country = if (number != null) rest.substring(0, space) else rest
    val localized = if (country == "Germany") stringResource(R.string.germany_80db4c) else country
    return if (number != null) stringResource(R.string.relay_lld_291381, localized, number) else "$prefix$localized"
}

/**
 * What each relay says about itself (STATUS_RESPONSE), compared with the operator signed transparency log bundled in this
 * build (PROTOCOL 15), the same check as `RelayAttestationView.swift`.
 */
@Composable
fun RelayAttestationScreen(messaging: Messaging, onBack: () -> Unit) {
    val vm: RelayStatusViewModel = viewModel(factory = PizziniViewModelFactory(messaging))
    val rows by vm.rows.collectAsState()
    ScreenFrame(
        title = stringResource(R.string.relay_attestation_395a8a),
        onBack = onBack,
    ) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
            for (row in rows) {
                Column(Modifier.fillMaxWidth().padding(16.dp)) {
                    Text(relayDisplayLabel(row.label), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
                    Text(
                        when (row.state) {
                            RelayLinkState.OFFLINE -> stringResource(R.string.relay_is_offline_e8e8ab)
                            RelayLinkState.CONNECTING -> stringResource(R.string.connecting_via_tor_f79830)
                            RelayLinkState.REQUESTING -> stringResource(R.string.requesting_attestation_3d011c)
                            RelayLinkState.VERIFIED -> stringResource(R.string.matches_a_signed_build_67b964)
                            RelayLinkState.NOT_IN_LOG -> stringResource(R.string.this_relay_runs_a_build_this_app_0e536e)
                            RelayLinkState.REVOKED -> stringResource(R.string.the_operator_withdrew_the_build_9072cb)
                            RelayLinkState.UNVERIFIABLE -> stringResource(R.string.could_not_verify_this_relay_the_83fd09)
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = when (row.state) {
                            RelayLinkState.NOT_IN_LOG, RelayLinkState.REVOKED, RelayLinkState.UNVERIFIABLE -> MaterialTheme.colorScheme.error
                            else -> MaterialTheme.colorScheme.onSurface
                        },
                        modifier = Modifier.padding(top = 4.dp),
                    )
                    // Who says so: the answer is the relay's own, not a measurement of it.
                    if (row.state == RelayLinkState.VERIFIED) {
                        Text(
                            stringResource(R.string.the_relay_itself_reports_a_build_a70ab8),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 4.dp),
                        )
                    }
                    row.report?.let { r ->
                        Field(stringResource(R.string.crate_version_db3249), r.crateVersion)
                        Field(stringResource(R.string.protocol_cf0883), "v${r.protocolVersion}")
                        Field(
                            stringResource(R.string.build_state_129182),
                            stringResource(
                                when (r.gitDirty) {
                                    0 -> R.string.clean_reproducible_build_69d63f
                                    1 -> R.string.dirty_dev_build_do_not_deploy_b1d24a
                                    else -> R.string.unknown_built_outside_a_git_3ff6d0
                                },
                            ),
                        )
                        Field(stringResource(R.string.source_commit_08bcf7), r.gitSha, mono = true)
                        Field(stringResource(R.string.sha_256_bbd07c), r.binarySha256Hex, mono = true)
                    }
                }
                HorizontalDivider()
            }
            Text(
                if (vm.entries == 0) stringResource(R.string.transparency_log_not_configured_c3057f)
                else stringResource(R.string.this_build_carries_lld_verified_2b7384, vm.entries),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(16.dp),
            )
        }
    }
}

@Composable
private fun Field(label: String, value: String, mono: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(top = 8.dp)) {
        Column {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, style = MaterialTheme.typography.bodySmall, fontFamily = if (mono) FontFamily.Monospace else null)
        }
    }
}
