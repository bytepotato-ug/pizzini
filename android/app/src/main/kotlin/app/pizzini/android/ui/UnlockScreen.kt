package app.pizzini.android.ui

import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.pizzini.android.R
import app.pizzini.android.store.Unlock
import app.pizzini.android.store.UnlockProblem
import app.pizzini.android.store.UnlockRules
import app.pizzini.android.store.UnlockRules.Entitlement

/** The gate for the screens below MainNav: `if (LocalUnlock.current.requireFullUse()) ...`. */
val LocalUnlock = staticCompositionLocalOf<Unlock> { error("LocalUnlock not provided") }

@Composable
private fun daysLeft(days: Int) = pluralStringResource(R.plurals.lld_days_left_in_your_free_trial_8f2fdf, days, days)

/** Under the first button of the welcome screen: what the trial costs afterwards and what is locked without a purchase. */
@Composable
fun TrialTerms(unlock: Unlock) {
    val s by unlock.state.collectAsState()
    val cost = s.price?.let { stringResource(R.string.then_once_if_you_want_to_keep_it_4ca0c6, it) } ?: stringResource(R.string.then_a_single_small_purchase_if_144d09)
    Text(
        cost + "\n" + stringResource(R.string.if_you_don_t_buy_sending_new_aa8945),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = Modifier.widthIn(max = 512.dp).fillMaxWidth().padding(top = PizziniStyle.small),
    )
}

/** The offer. One way to buy, and none once it is bought (the state itself closes the screen). */
@Composable
fun UnlockScreen(unlock: Unlock) {
    val s by unlock.state.collectAsState()
    val activity = LocalActivity.current
    BackHandler { unlock.dismiss() }
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        ScreenFrame(title = stringResource(R.string.full_version_32d7fd), onBack = unlock::dismiss) {
            Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(PizziniStyle.page),
                verticalArrangement = Arrangement.spacedBy(PizziniStyle.section),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                val wide = Modifier.widthIn(max = 512.dp).fillMaxWidth()
                val expired = s.entitlement == Entitlement.TrialExpired
                Text(stringResource(if (expired) R.string.your_free_trial_has_ended_4f5162 else R.string.keep_pizzini_f4af66), style = PizziniStyle.heading, textAlign = TextAlign.Center)
                (s.entitlement as? Entitlement.Trial)?.let { Text(daysLeft(it.daysRemaining)) }
                if (expired) Text(stringResource(R.string.your_messages_are_all_still_here_c98ee5), textAlign = TextAlign.Center, modifier = wide)
                Text(stringResource(R.string.pay_once_use_it_for_good_no_214953), modifier = wide)
                Text(stringResource(R.string.no_ads_no_tracking_no_selling_of_07585d), modifier = wide)
                if (s.pending) Text(stringResource(R.string.your_purchase_is_waiting_for_5f9dfa), color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = wide)
                if (s.entitlement != Entitlement.Purchased) {
                    Button(onClick = { activity?.let(unlock::buy) }, modifier = wide.heightIn(min = 52.dp)) {
                        Text(s.price?.let { stringResource(R.string.unlock_for_b99123, it) } ?: stringResource(R.string.unlock_once_f22c01), textAlign = TextAlign.Center)
                    }
                    TextButton(onClick = unlock::restore, modifier = wide.heightIn(min = PizziniStyle.target)) { Text(stringResource(R.string.restore_purchase_ab3832)) }
                }
                s.problem?.let {
                    Text(
                        stringResource(
                            when (it) {
                                UnlockProblem.STORE_UNAVAILABLE -> R.string.google_play_can_t_be_reached_1beffa
                                UnlockProblem.NOTHING_TO_RESTORE -> R.string.no_earlier_purchase_was_found_cdcecd
                                UnlockProblem.FAILED -> R.string.google_play_reported_an_error_245ea9
                            },
                        ),
                        color = MaterialTheme.colorScheme.error,
                        modifier = wide.clickable(role = Role.Button, onClick = unlock::clearProblem),
                    )
                }
            }
        }
    }
}

/** One quiet line above the chats on the last day of the trial and after it. */
@Composable
fun UnlockBanner(unlock: Unlock) {
    val s by unlock.state.collectAsState()
    if (!UnlockRules.showsBanner(unlock.sells, s.loaded, s.entitlement)) return
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = unlock::present)
            .heightIn(min = PizziniStyle.target).padding(horizontal = PizziniStyle.section),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text((s.entitlement as? Entitlement.Trial)?.let { daysLeft(it.daysRemaining) } ?: stringResource(R.string.your_free_trial_has_ended_4f5162), modifier = Modifier.weight(1f), style = PizziniStyle.status)
        Text(stringResource(R.string.full_version_32d7fd), color = MaterialTheme.colorScheme.primary, style = PizziniStyle.status)
    }
}

/** Settings: the state and, unless bought, the way to the offer. Nothing at all in the FOSS build. */
@Composable
fun UnlockSettingsRow(unlock: Unlock) {
    if (!unlock.sells) return
    val s by unlock.state.collectAsState()
    val bought = s.entitlement == Entitlement.Purchased
    Row(
        Modifier.fillMaxWidth().clickable(enabled = !bought, role = Role.Button, onClick = unlock::present)
            .heightIn(min = 56.dp).padding(horizontal = PizziniStyle.section),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(stringResource(if (bought) R.string.pizzini_is_unlocked_c2a8c2 else R.string.full_version_32d7fd), modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        when (val e = s.entitlement) {
            is Entitlement.Trial -> Text(daysLeft(e.daysRemaining), color = MaterialTheme.colorScheme.onSurfaceVariant)
            Entitlement.TrialExpired -> Text(stringResource(R.string.trial_ended_ca3e2a), color = MaterialTheme.colorScheme.onSurfaceVariant)
            else -> Unit
        }
    }
    HorizontalDivider()
}
