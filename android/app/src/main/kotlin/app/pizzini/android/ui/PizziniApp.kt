package app.pizzini.android.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.pizzini.android.AppGraph
import app.pizzini.android.Phase
import app.pizzini.android.R
import app.pizzini.android.engine.PizziniEngine
import androidx.compose.material3.MaterialTheme

/** The root: start phases, then the screens of the app. Navigation is a small saved stack of route strings. */
@Composable
fun PizziniApp(graph: AppGraph) {
    Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier) {
        val phase by graph.phase.collectAsState()
        val locked by graph.lock.controller.locked.collectAsState()
        // While the lock is up the lock screen REPLACES every screen (nothing below it is composed). It covers the start phases too.
        if (locked) {
            LockScreen(graph.lock)
            return@Surface
        }
        when (val p = phase) {
            Phase.Loading -> CenteredMessage(stringResource(R.string.loading_ba3bbb)) { CircularProgressIndicator(Modifier.padding(top = 16.dp)) }
            Phase.Onboarding -> Onboarding(graph)
            Phase.Locked -> CenteredMessage(stringResource(R.string.pizzini_can_t_unlock_its_719f6d)) {
                Spacer(Modifier.height(16.dp))
                Button(onClick = graph::ensureLoaded) { Text(stringResource(R.string.try_again_d8b839)) }
            }
            Phase.LockedNeedsCredential -> {
                // The user is being asked for the credential unlock now: from here a working key is that unlock, not a false alarm.
                LaunchedEffect(Unit) { graph.credentialUnlockAsked() }
                CenteredMessage(stringResource(R.string.this_phone_only_releases_pizzini_4f649a)) {
                    Spacer(Modifier.height(16.dp))
                    Button(onClick = graph::ensureLoaded) { Text(stringResource(R.string.try_again_d8b839)) }
                }
            }
            is Phase.Failed -> CenteredMessage(stringResource(R.string.pizzini_couldn_t_start_f4aad7), stringResource(errorText(p.reason))) {
                Spacer(Modifier.height(16.dp))
                Button(onClick = graph::ensureLoaded) { Text(stringResource(R.string.try_again_d8b839)) }
            }
            is Phase.Ready -> {
                // A transfer that was never decided comes before anything else, after every relaunch (PROTOCOL 21.3, rule 4).
                val doubt by graph.transferDoubt.collectAsState()
                val d = doubt
                if (d != null) TransferDoubtScreen(graph, p.engine, d) else MainNav(graph, p.engine)
            }
        }
    }
}

@Composable
private fun MainNav(graph: AppGraph, engine: PizziniEngine) {
    var stack by rememberSaveable { mutableStateOf(listOf("home")) }
    val route = stack.last()
    fun push(r: String) { stack = stack + r }
    fun pop() { if (stack.size > 1) stack = stack.dropLast(1) }
    BackHandler(enabled = stack.size > 1) { pop() }

    val storageNotice by graph.storageNotice.collectAsState()
    val rollbackNotice by graph.rollbackNotice.collectAsState()
    val counterWarning by graph.counterWarning.collectAsState()
    val backgroundFailed by graph.failures.failed.collectAsState()
    val lockResetNotice by graph.lockResetNotice.collectAsState()
    val keyMoveNotice by graph.keyMoveNotice.collectAsState()
    val unlock = graph.unlock
    LaunchedEffect(Unit) { unlock.beginTrial() }
    val unlockState by unlock.state.collectAsState()
    CompositionLocalProvider(LocalUnlock provides unlock) {
    when {
        route == "home" -> HomeScreen(
            engine,
            storageNotice = storageNotice,
            backgroundFailed = backgroundFailed,
            counterWarning = counterWarning,
            rollbackNotice = rollbackNotice,
            onRollbackNoticeSeen = graph::acknowledgeRollbackNotice,
            lockResetNotice = lockResetNotice,
            onLockResetNoticeSeen = graph::acknowledgeLockResetNotice,
            keyMoveNotice = keyMoveNotice,
            onKeyMoveNoticeSeen = graph::acknowledgeKeyMoveNotice,
            onOpenChat = { push(ChatRoute.of(it)) },
            onOpenHit = { scope, focus -> push(ChatRoute.of(scope, focus)) },
            onAdd = { if (unlock.requireFullUse()) push("add") },
            onMyCard = { push("card") },
            onSettings = { push("settings") },
            banner = { DeviceWarningLines(graph, Modifier.padding(horizontal = 16.dp)); UnlockBanner(unlock); BackupReminderBanner(graph, engine, onOpenSettings = { push("settings") }) },
            onNewGroup = { if (unlock.requireFullUse()) push("newgroup") },
        )
        ChatRoute.isChat(route) -> ChatRoute.parse(route).let { (scope, focus) -> ChatScreen(
            engine,
            scope,
            onBack = ::pop,
            focus = focus,
            // A group has its settings, a contact its safety number.
            onInfo = { push(if (it.length == 32) "groupinfo/$it" else "info/$it") },
        ) }
        route.startsWith("info/") -> ContactInfoScreen(engine, route.removePrefix("info/"), onBack = ::pop, onBlocked = { stack = listOf("home") })
        route.startsWith("groupinfo/") -> GroupSettingsScreen(engine, route.removePrefix("groupinfo/"), onBack = ::pop, onLeft = { stack = listOf("home") })
        route == "newgroup" -> NewGroupScreen(engine, onBack = ::pop, onCreated = { stack = listOf("home", "chat/$it") })
        route == "card" -> MyCardScreen(engine, onBack = ::pop)
        route == "add" -> AddContactScreen(engine, onBack = ::pop, onAdded = { stack = listOf("home", "chat/$it") })
        route == "settings" -> SettingsScreen(
            graph, engine, onBack = ::pop, onRelays = { push("relays") }, onFaq = { push("faq") },
            onBlocked = { push("blocked") }, onDevices = { push("devices") }, onTransfer = { push("transfer") }, onRecoveryKey = { push("backup/key") }, onBackupSetup = { push("backup/setup") },
        )
        route == "blocked" -> BlockedContactsScreen(engine, onBack = ::pop)
        route == "devices" -> LinkedDevicesScreen(engine, onBack = ::pop, onLink = { push("devices/link") })
        route == "devices/link" -> LinkNewDeviceScreen(graph, engine, onBack = ::pop)
        route == "transfer" -> TransferToNewPhoneScreen(graph, engine, onBack = ::pop)
        route == "backup/key" -> RecoveryKeyScreen(graph, engine, onBack = ::pop, onSetup = { push("backup/setup") })
        route == "backup/setup" -> RecoveryKeySetupScreen(graph, engine, onBack = ::pop, onEnabled = ::pop)
        route == "relays" -> RelayAttestationScreen(engine, onBack = ::pop)
        route == "faq" -> FaqScreen(onBack = ::pop)
        else -> stack = listOf("home")
    }
    }
    // Over the current screen, not instead of it: the message being written stays.
    if (unlockState.presented) UnlockScreen(unlock)
}

/** Open the system page of this app, where the camera permission can be granted after it was refused for good. */
fun openAppSettings(context: android.content.Context) {
    context.startActivity(
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
    )
}
