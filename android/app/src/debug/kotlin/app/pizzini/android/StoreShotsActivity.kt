package app.pizzini.android

import android.app.Activity
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import app.pizzini.android.engine.ActionResultUi
import app.pizzini.android.engine.AddResult
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.ConnectionState
import app.pizzini.android.engine.ContactInfo
import app.pizzini.android.engine.FileResultUi
import app.pizzini.android.engine.GroupAction
import app.pizzini.android.engine.GroupDetail
import app.pizzini.android.engine.GroupInfo
import app.pizzini.android.engine.GroupResultUi
import app.pizzini.android.engine.MemberInfo
import app.pizzini.android.engine.MessageState
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.PqIdentityAuthentication
import app.pizzini.android.engine.PreparedFile
import app.pizzini.android.engine.ReceiptMode
import app.pizzini.android.engine.RelayRef
import app.pizzini.android.engine.RelayReport
import app.pizzini.android.engine.SendResultUi
import app.pizzini.android.engine.Verification
import app.pizzini.android.security.KeyProtection
import app.pizzini.android.store.StorePort
import app.pizzini.android.store.Unlock
import app.pizzini.android.store.UnlockProblem
import app.pizzini.android.ui.ChatScreen
import app.pizzini.android.ui.HomeScreen
import app.pizzini.android.ui.LocalUnlock
import app.pizzini.android.ui.PizziniTheme
import app.pizzini.android.ui.UnlockScreen
import java.util.Calendar
import java.util.Locale
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Store screenshots: the real screens over made-up content (`StoreShots.swift` is the same on iOS). Debug builds only. It never touches
 * the store, the identity or the network, and it is the only activity without FLAG_SECURE, because nothing on it is real.
 *   adb shell am start -n com.bytepotato.pizzini/app.pizzini.android.StoreShotsActivity --es screen chats|chat|group|offer
 */
class StoreShotsActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val german = resources.configuration.locales[0].language == Locale.GERMAN.language
        val content = DemoMessaging(german)
        val unlock = Unlock(DemoStore(if (german) "1,99 €" else "€1.99"), getSharedPreferences("shots", MODE_PRIVATE))
        unlock.start()
        setContent {
            PizziniTheme {
                Surface(color = MaterialTheme.colorScheme.background) {
                    CompositionLocalProvider(LocalUnlock provides unlock) {
                        when (intent.getStringExtra("screen")) {
                            "chat" -> ChatScreen(content, MARA, onBack = {}, onInfo = {})
                            "group" -> ChatScreen(content, GROUP, onBack = {}, onInfo = {})
                            "offer" -> UnlockScreen(unlock)
                            else -> HomeScreen(content, onOpenChat = {}, onAdd = {}, onMyCard = {}, onSettings = {})
                        }
                    }
                }
            }
        }
    }
}

private val MARA = "05" + "01".repeat(32)
private val GROUP = "07".repeat(16)

private class DemoStore(private val price: String) : StorePort {
    override val sells = true
    override fun start(onPurchases: (Boolean, Boolean) -> Unit, onPrice: (String) -> Unit, onProblem: (UnlockProblem) -> Unit) {
        onPrice(price)
        onPurchases(false, false)
    }

    override fun refresh() = Unit
    override fun buy(activity: Activity) = Unit
}

private class DemoMessaging(private val german: Boolean) : Messaging {
    private fun t(en: String, de: String) = if (german) de else en
    private fun at(minutesAgo: Int): Long = Calendar.getInstance().apply {
        set(Calendar.HOUR_OF_DAY, 9); set(Calendar.MINUTE, 41); set(Calendar.SECOND, 0)
    }.timeInMillis - minutesAgo * 60_000L

    private var rowNumber = 0
    private fun row(from: String?, text: String, minutesAgo: Int) = ChatRow.Message(
        rowId = "${rowNumber++}", referenceHex = "", outgoing = from == null, senderIdHex = from?.let { "05$it" }, senderName = from.orEmpty(),
        text = text, timeMillis = at(minutesAgo), state = if (from == null) MessageState.DELIVERED else MessageState.RECEIVED,
    )

    private val maraRows = listOf(
        row("Mara", t("Did you get home safely?", "Bist du gut angekommen?"), 24),
        row(null, t("Yes, just now. The train was on time for once.", "Ja, gerade eben. Der Zug war sogar pünktlich."), 23),
        row("Mara", t("Good. I have the documents for Thursday.", "Gut. Ich habe die Unterlagen für Donnerstag."), 21),
        row(null, t("Send them here. Not by email.", "Schick sie hier. Nicht per E-Mail."), 20),
        row("Mara", t("That's why I'm writing here 🙂", "Genau deshalb schreibe ich hier 🙂"), 19),
        row(null, t("Same place as last time?", "Gleicher Ort wie letztes Mal?"), 17),
        row("Mara", t("Yes. 10 o'clock, the café by the station.", "Ja. 10 Uhr, das Café am Bahnhof."), 16),
        row(null, t("I'll be there.", "Ich bin da."), 15),
    )
    private val groupRows = listOf(
        row("Mara", t("The draft is ready. Who reads it first?", "Der Entwurf steht. Wer liest zuerst?"), 95),
        row(null, t("I'll take the first half.", "Ich nehme die erste Hälfte."), 93),
        row("Jonas", t("Then I'll do the rest by tomorrow.", "Dann mache ich den Rest bis morgen."), 90),
        row("Lena", t("Please keep the names out of the file.", "Bitte keine Namen in die Datei."), 84),
        row(null, t("Already removed.", "Schon entfernt."), 82),
        row("Mara", t("Perfect. We publish on Friday.", "Perfekt. Freitag veröffentlichen wir."), 80),
    )

    private fun contact(id: String, name: String, last: String, minutesAgo: Int, unread: Int = 0) =
        ContactInfo(id, name, last, at(minutesAgo), unread, sessionReady = true, verification = Verification.VERIFIED, verifiedAtMillis = at(90_000))

    override val connection = MutableStateFlow(ConnectionState(running = true, torPercent = 100, torReady = true, relaysOnline = 3, relaysTotal = 3))
    override val contacts = MutableStateFlow(
        listOf(
            contact(MARA, "Mara", t("I'll be there.", "Ich bin da."), 15),
            contact("05" + "02".repeat(32), "Jonas", t("The contract is signed. Call me tonight?", "Der Vertrag ist unterschrieben. Rufst du heute Abend an?"), 52, unread = 1),
            contact("05" + "03".repeat(32), "Dr. Weber", t("Thank you, that answers my question.", "Danke, damit ist meine Frage beantwortet."), 190),
            contact("05" + "04".repeat(32), "Lena", t("Found your keys. They were in the car.", "Schlüssel gefunden. Lagen im Auto."), 400),
        ),
    )
    override val groups = MutableStateFlow(
        listOf(GroupInfo(GROUP, t("Editorial team", "Redaktion"), t("Perfect. We publish on Friday.", "Perfekt. Freitag veröffentlichen wir."), at(80), 0, 4, invitation = false)),
    )
    override val relayReports = MutableStateFlow<List<RelayReport>>(emptyList())
    override val relays = emptyList<RelayRef>()
    override val keyProtection = KeyProtection.STRONGBOX
    override val transparencyEntries = 1
    override val incoming = MutableSharedFlow<String>()
    override val defaultReadReceipts = MutableStateFlow(false)
    override val inlineThumbnails = MutableStateFlow(false)

    override fun chat(scopeHex: String): StateFlow<List<ChatRow>> = MutableStateFlow(if (scopeHex == GROUP) groupRows else maraRows)
    override fun group(groupHex: String): StateFlow<GroupDetail?> = MutableStateFlow(
        if (groupHex != GROUP) null else GroupDetail(
            GROUP, true, groups.value[0].name, false, at(50_000),
            listOf("", "Mara", "Jonas", "Lena").map { MemberInfo("05$it", it, it == "Mara", it.isEmpty(), pendingKeys = false, inContacts = true, addedBy = "Mara", addedByMe = false) },
            iAmAdmin = false, iAmActive = true, moreThanOneAdmin = false, anyMemberPendingKeys = false, addCandidates = emptyList(), invitedBy = "Mara",
        ),
    )

    override fun ownCardText() = ""
    override suspend fun addContact(cardText: String, name: String, inPerson: Boolean): AddResult = AddResult.Added(MARA)
    override suspend fun sendText(scopeHex: String, text: String, replyToHex: String?): SendResultUi = SendResultUi.Sent
    override suspend fun edit(scopeHex: String, rowId: String, newText: String): ActionResultUi = ActionResultUi.Done
    override suspend fun deleteForEveryone(scopeHex: String, rowId: String): ActionResultUi = ActionResultUi.Done
    override suspend fun react(scopeHex: String, rowId: String, emoji: String): ActionResultUi = ActionResultUi.Done
    override suspend fun sendFile(scopeHex: String, file: PreparedFile, caption: String): FileResultUi = FileResultUi.Sent
    override fun attachmentBytes(rowId: String): ByteArray? = null
    override suspend fun createGroup(name: String, memberHexes: List<String>): GroupResultUi = GroupResultUi.Done(GROUP)
    override suspend fun groupAction(groupHex: String, action: GroupAction): GroupResultUi = GroupResultUi.Done(GROUP)
    override fun setDefaultReadReceipts(on: Boolean) = Unit
    override fun setInlineThumbnails(on: Boolean) = Unit
    override fun setReadReceipts(peerHex: String, mode: ReceiptMode) = Unit
    override fun rename(peerHex: String, name: String) = Unit
    override fun markRead(scopeHex: String) = Unit
    override fun safetyNumber(peerHex: String): String? = null
    override fun pqIdentityAuthentication(peerHex: String) = PqIdentityAuthentication.SCANNED_AND_PROVEN
    override fun requestRelayStatus() = Unit
    override fun reconnect() = Unit
}
