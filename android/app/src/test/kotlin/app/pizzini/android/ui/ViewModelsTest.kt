package app.pizzini.android.ui

import app.pizzini.android.engine.ActionResultUi
import app.pizzini.android.engine.AddResult
import app.pizzini.android.engine.FileResultUi
import app.pizzini.android.engine.FileWarning
import app.pizzini.android.engine.GroupAction
import app.pizzini.android.engine.GroupDetail
import app.pizzini.android.engine.GroupInfo
import app.pizzini.android.engine.GroupResultUi
import app.pizzini.android.engine.PreparedFile
import app.pizzini.android.engine.ReactionGroup
import app.pizzini.android.engine.ReceiptMode
import app.pizzini.android.engine.ChatRow
import app.pizzini.android.engine.ConnectionState
import app.pizzini.android.engine.ContactInfo
import app.pizzini.android.engine.MessageState
import app.pizzini.android.engine.Messaging
import app.pizzini.android.engine.RestoreReportInfo
import app.pizzini.android.engine.RelayRef
import app.pizzini.android.engine.RelayReport
import app.pizzini.android.trust.Verdict
import app.pizzini.android.engine.SendResultUi
import app.pizzini.android.security.KeyProtection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

internal class FakeMessaging : Messaging {
    override val connection = MutableStateFlow(ConnectionState(running = true, torReady = true, torPercent = 100, relaysOnline = 0, relaysTotal = 3))
    override val contacts = MutableStateFlow(listOf(ContactInfo("05aa", "Alice", null, 0, 0, true)))
    override val groups = MutableStateFlow<List<GroupInfo>>(emptyList())
    override val relayReports = MutableStateFlow<List<RelayReport>>(emptyList())
    override val relays = listOf(RelayRef("Relay Germany 1", "a.onion"), RelayRef("Relay Germany 2", "b.onion"), RelayRef("Relay Germany 3", "c.onion"))
    override val keyProtection = KeyProtection.SOFTWARE
    override val transparencyEntries = 6
    override val incoming: SharedFlow<String> = MutableSharedFlow()
    override val defaultReadReceipts = MutableStateFlow(false)
    override val inlineThumbnails = MutableStateFlow(false)
    val rows = MutableStateFlow<List<ChatRow>>(emptyList())
    val groupDetail = MutableStateFlow<GroupDetail?>(null)
    var sendResult: SendResultUi = SendResultUi.Sent
    var actionResult: ActionResultUi = ActionResultUi.Done
    var fileResult: FileResultUi = FileResultUi.Sent
    var groupResult: GroupResultUi = GroupResultUi.Done("g")
    var addResult: AddResult = AddResult.Added("05aa")
    val sent = mutableListOf<String>()
    val replies = mutableListOf<String?>()
    val edits = mutableListOf<Pair<String, String>>()
    val deletes = mutableListOf<String>()
    val reactions = mutableListOf<Pair<String, String>>()
    val files = mutableListOf<PreparedFile>()
    val groupActions = mutableListOf<GroupAction>()
    val created = mutableListOf<Pair<String, List<String>>>()
    val modes = mutableListOf<Pair<String, ReceiptMode>>()
    val added = mutableListOf<Pair<String, String>>()
    val addedInPerson = mutableListOf<Boolean>()
    val notedHow = mutableListOf<Pair<String, Boolean>>()
    override val restoreReport = MutableStateFlow<RestoreReportInfo?>(null)
    override fun dismissRestoreReport() { restoreReport.value = null }
    override fun noteAddedHow(peerHex: String, inPerson: Boolean) { notedHow += peerHex to inPerson }
    var read = 0
    override fun chat(scopeHex: String): StateFlow<List<ChatRow>> = rows
    override fun group(groupHex: String): StateFlow<GroupDetail?> = groupDetail
    override fun pqIdentityAuthentication(peerHex: String) = app.pizzini.android.engine.PqIdentityAuthentication.UNKNOWN
    override fun ownCardText() = "pizzini1://x"
    override suspend fun addContact(cardText: String, name: String, inPerson: Boolean): AddResult {
        added += cardText to name
        addedInPerson += inPerson
        return addResult
    }

    override suspend fun sendText(scopeHex: String, text: String, replyToHex: String?): SendResultUi {
        sent += text
        replies += replyToHex
        return sendResult
    }

    override suspend fun edit(scopeHex: String, rowId: String, newText: String): ActionResultUi {
        edits += rowId to newText
        return actionResult
    }

    override suspend fun deleteForEveryone(scopeHex: String, rowId: String): ActionResultUi {
        deletes += rowId
        return actionResult
    }

    override suspend fun react(scopeHex: String, rowId: String, emoji: String): ActionResultUi {
        reactions += rowId to emoji
        return actionResult
    }

    override suspend fun sendFile(scopeHex: String, file: PreparedFile, caption: String): FileResultUi {
        files += file
        return fileResult
    }

    override fun attachmentBytes(rowId: String): ByteArray? = null
    override suspend fun createGroup(name: String, memberHexes: List<String>): GroupResultUi {
        created += name to memberHexes
        return groupResult
    }

    override suspend fun groupAction(groupHex: String, action: GroupAction): GroupResultUi {
        groupActions += action
        return groupResult
    }

    override fun setInlineThumbnails(on: Boolean) {
        inlineThumbnails.value = on
    }

    override fun setDefaultReadReceipts(on: Boolean) {
        defaultReadReceipts.value = on
    }

    override fun setReadReceipts(peerHex: String, mode: ReceiptMode) {
        modes += peerHex to mode
    }

    override fun rename(peerHex: String, name: String) = Unit
    override fun markRead(scopeHex: String) {
        read++
    }

    override fun safetyNumber(peerHex: String) = "12345 67890"
    override fun requestRelayStatus() = Unit
    override fun reconnect() = Unit
}

@OptIn(ExperimentalCoroutinesApi::class)
class ViewModelsTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun before() = Dispatchers.setMain(dispatcher)

    @After
    fun after() = Dispatchers.resetMain()

    @Test
    fun sendClearsTheDraftOnlyWhenTheTextWasAccepted() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        var cleared = 0
        vm.send("hello") { cleared++ }
        advanceUntilIdle()
        assertEquals(listOf("hello"), m.sent)
        assertEquals(1, cleared)
        assertNull(vm.problem.value)

        m.sendResult = SendResultUi.Queued
        vm.send("queued") { cleared++ }
        advanceUntilIdle()
        assertEquals(2, cleared)

        m.sendResult = SendResultUi.NoSession
        vm.send("too early") { cleared++ }
        advanceUntilIdle()
        assertEquals(2, cleared)
        assertEquals(SendProblem.NO_SESSION, vm.problem.value)

        m.sendResult = SendResultUi.NoRelay
        vm.send("offline") { cleared++ }
        advanceUntilIdle()
        assertEquals(SendProblem.NO_RELAY, vm.problem.value)

        m.sendResult = SendResultUi.QueueFull
        vm.send("flood") { cleared++ }
        advanceUntilIdle()
        assertEquals(SendProblem.QUEUE_FULL, vm.problem.value)

        m.sendResult = SendResultUi.Sent
        vm.send("fine again") { cleared++ }
        advanceUntilIdle()
        assertNull("a good send clears the old problem", vm.problem.value)
        assertEquals(3, cleared)
    }

    @Test
    fun theChatViewModelFollowsTheContactAndTheRows() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        assertEquals("Alice", vm.contact.value?.name)
        m.rows.value = listOf(ChatRow.Message("01", "", true, null, "", "hi", 1L, MessageState.DELIVERED))
        assertEquals(1, vm.rows.value.size)
        vm.opened()
        assertEquals(1, m.read)
        assertEquals("12345 67890", vm.safetyNumber())
    }

    @Test
    fun theCardPathMapsEveryOutcome() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = AddContactViewModel(m)
        assertEquals(AddState.Idle, vm.state.value)

        vm.submit("pizzini1://scan", "Bob")
        assertEquals(AddState.Working, vm.state.value)
        advanceUntilIdle()
        assertEquals(AddState.Done("05aa"), vm.state.value)
        assertEquals(listOf("pizzini1://scan" to "Bob"), m.added)

        m.addResult = AddResult.NotACard
        vm.reset()
        vm.submit("hello", "")
        advanceUntilIdle()
        assertEquals(AddState.NotACard, vm.state.value)

        m.addResult = AddResult.OwnCard
        vm.reset()
        vm.submit("mine", "")
        advanceUntilIdle()
        assertEquals(AddState.OwnCard, vm.state.value)

        m.addResult = AddResult.Failed(app.pizzini.android.engine.ErrorKind.GENERAL)
        vm.reset()
        vm.submit("x", "")
        advanceUntilIdle()
        assertEquals(AddState.Failed(app.pizzini.android.engine.ErrorKind.GENERAL), vm.state.value)
    }

    @Test
    fun aPastedCardOfAKnownContactIsReportedAndNotNotedAsAddedByScan() = runTest(dispatcher) {
        val m = FakeMessaging()
        m.addResult = AddResult.AlreadyPaired("Bob", "05aa")
        val vm = AddContactViewModel(m)
        vm.submit("pizzini1://known", "Mallory")
        advanceUntilIdle()
        assertEquals(AddState.AlreadyPaired("Bob", "05aa"), vm.state.value)
        assertEquals("the screen says the card was pasted", listOf(false), m.addedInPerson)
        assertTrue("an existing contact is not re-labelled as pasted or scanned", m.notedHow.isEmpty())

        m.addResult = AddResult.Added("05aa")
        vm.reset()
        vm.submit("pizzini1://camera", "Bob", inPerson = true)
        advanceUntilIdle()
        assertEquals("the camera path tells the engine it was a scan", listOf(false, true), m.addedInPerson)
        assertEquals(listOf("05aa" to true), m.notedHow)
    }

    @Test
    fun aSecondScanWhileWorkingIsIgnored() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = AddContactViewModel(m)
        vm.submit("a", "")
        vm.submit("a", "") // the camera delivers the same code for every frame
        advanceUntilIdle()
        assertEquals(1, m.added.size)
    }

    @Test
    fun relayRowsShowEachStageOfTheCheck() = runTest(dispatcher) {
        val m = FakeMessaging()
        m.connection.value = ConnectionState(running = false, relaysTotal = 3)
        assertEquals(listOf(RelayLinkState.OFFLINE), RelayStatusViewModel.buildRows(m, m.connection.value, emptyList()).map { it.state }.distinct())

        m.connection.value = ConnectionState(running = true, torReady = true, relaysOnline = 0, relaysTotal = 3)
        assertEquals(RelayLinkState.CONNECTING, RelayStatusViewModel.buildRows(m, m.connection.value, emptyList())[0].state)

        m.connection.value = ConnectionState(running = true, torReady = true, relaysOnline = 2, relaysTotal = 3)
        val good = RelayReport("a.onion", 3, 0, "1.0.0", "abc", "aa".repeat(32), Verdict.VERIFIED)
        val bad = RelayReport("b.onion", 3, 0, "1.0.0", "abc", "bb".repeat(32), Verdict.MISMATCH)
        val rows = RelayStatusViewModel.buildRows(m, m.connection.value, listOf(good, bad))
        assertEquals(RelayLinkState.VERIFIED, rows[0].state)
        assertEquals(RelayLinkState.NOT_IN_LOG, rows[1].state)
        assertEquals(RelayLinkState.REQUESTING, rows[2].state)
        assertTrue(rows[0].report === good)

        val vm = RelayStatusViewModel(m)
        assertEquals(3, vm.rows.value.size)
        assertEquals(6, vm.entries) // the fake Messaging above reports 6
    }

    private fun msg(
        id: String,
        mine: Boolean = true,
        text: String = "t",
        ref: String = "aa".repeat(16),
        canEdit: Boolean = true,
        deleted: Boolean = false,
        reactions: List<ReactionGroup> = emptyList(),
    ) = ChatRow.Message(id, ref, mine, null, "", text, 1L, MessageState.DELIVERED, deleted = deleted, canEdit = canEdit, reactions = reactions)

    @Test
    fun aReplyBannerMakesTheNextSendAReplyAndIsClearedByIt() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        val target = msg("r1", mine = false)
        vm.startReply(target)
        assertEquals(Banner.Reply(target), vm.banner.value)
        vm.send("answer") { }
        advanceUntilIdle()
        assertEquals(listOf("aa".repeat(16)), m.replies)
        assertNull("the banner is gone after the send", vm.banner.value)
        vm.send("plain") { }
        advanceUntilIdle()
        assertEquals(listOf("aa".repeat(16), null), m.replies)
        // A deleted message and a row that cannot be named are not replied to.
        vm.startReply(msg("r2", deleted = true))
        assertNull(vm.banner.value)
        vm.startReply(msg("r3", ref = ""))
        assertNull(vm.banner.value)
    }

    @Test
    fun anEditBannerLoadsTheTextOnceAndSendsAnEditInsteadOfAMessage() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        vm.startEdit(msg("e1", text = "old"))
        assertEquals("old", vm.editText.value)
        vm.editTextShown()
        assertNull(vm.editText.value)
        var accepted = 0
        vm.send("new") { accepted++ }
        advanceUntilIdle()
        assertEquals(listOf("e1" to "new"), m.edits)
        assertTrue("an edit is not sent as a new message", m.sent.isEmpty())
        assertEquals(1, accepted)
        assertNull(vm.banner.value)
        // A refused edit (too old) keeps the text and the banner and says why.
        m.actionResult = ActionResultUi.Refused
        vm.startEdit(msg("e2"))
        vm.send("x") { accepted++ }
        advanceUntilIdle()
        assertEquals(SendProblem.EDIT_REFUSED, vm.problem.value)
        assertEquals(1, accepted)
        assertTrue(vm.banner.value is Banner.Edit)
        // A row that may not be edited (older than 48 hours, not text) opens no banner.
        vm.cancelBanner()
        vm.startEdit(msg("e3", canEdit = false))
        assertNull(vm.banner.value)
    }

    @Test
    fun aReactionToggleSendsTheEmojiOrTakesItBack() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        vm.react(msg("x"), "👍")
        advanceUntilIdle()
        val mine = msg("x", reactions = listOf(ReactionGroup("👍", 1, true)))
        vm.react(mine, "👍") // the same emoji again: remove
        vm.react(mine, "😂") // another one: replace
        advanceUntilIdle()
        assertEquals(listOf("x" to "👍", "x" to "", "x" to "😂"), m.reactions)
        vm.deleteForEveryone(msg("x"))
        advanceUntilIdle()
        assertEquals(listOf("x"), m.deletes)
    }

    @Test
    fun aFileWithMetadataOrAWarningWaitsForTheUsersYesAnyOtherGoesAtOnce() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        vm.fileReady(PreparedFile("notes.txt", "text/plain", byteArrayOf(1), false, FileWarning.NONE))
        advanceUntilIdle()
        assertEquals(1, m.files.size)
        assertNull(vm.confirm.value)

        val photo = PreparedFile("a.jpg", "image/jpeg", byteArrayOf(2), true, FileWarning.NONE)
        vm.fileReady(photo)
        advanceUntilIdle()
        assertEquals("not sent before the yes", 1, m.files.size)
        assertTrue(vm.confirm.value!!.file === photo)
        vm.dismissFile()
        advanceUntilIdle()
        assertEquals(1, m.files.size)
        assertNull(vm.confirm.value)

        vm.fileReady(PreparedFile("c.pdf", "application/pdf", byteArrayOf(3), false, FileWarning.AUTHOR_INFO))
        vm.confirmFile()
        advanceUntilIdle()
        assertEquals(2, m.files.size)

        m.fileResult = FileResultUi.Refreshing
        vm.fileReady(PreparedFile("d.txt", "text/plain", byteArrayOf(4), false, FileWarning.NONE))
        advanceUntilIdle()
        assertEquals(FileIssue.Refreshing, vm.fileIssue.value)
        m.fileResult = FileResultUi.Blocked
        vm.fileReady(PreparedFile("e.svg", "image/svg+xml", byteArrayOf(5), false, FileWarning.NONE))
        advanceUntilIdle()
        assertEquals(FileIssue.Blocked("e.svg"), vm.fileIssue.value)
        vm.clearProblem()
        assertNull(vm.fileIssue.value)
    }

    @Test
    fun aGroupChatKnowsItIsOneAndNewGroupsNeedANameMembersAndRoom() = runTest(dispatcher) {
        val m = FakeMessaging()
        m.contacts.value = (1..3).map { ContactInfo("c$it", "C$it", null, 0, 0, true) }
        assertTrue(ChatViewModel(m, "ab".repeat(16)).isGroup)
        assertFalse(ChatViewModel(m, "05aa").isGroup)

        val vm = NewGroupViewModel(m)
        assertFalse("no name, nobody chosen", vm.canCreate(""))
        vm.toggle("c1")
        assertFalse("a name is needed", vm.canCreate("  "))
        assertTrue(vm.canCreate("Team"))
        vm.toggle("c1")
        assertFalse(vm.canCreate("Team"))
        vm.toggle("c3")
        vm.toggle("c1")
        vm.create("Team")
        advanceUntilIdle()
        assertEquals(listOf("Team" to listOf("c1", "c3")), m.created)
        assertEquals(GroupFormState.Created("g"), vm.state.value)
        // The creator counts as a member: 49 chosen is the limit.
        assertEquals(50, NewGroupViewModel.MAX_MEMBERS)
    }

    @Test
    fun groupActionsShowTheirFailureAndRunTheFollowUpOnlyOnSuccess() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = GroupViewModel(m, "ab".repeat(16))
        var done = 0
        vm.run(GroupAction.Rename("New")) { done++ }
        advanceUntilIdle()
        assertEquals(1, done)
        assertNull(vm.error.value)
        m.groupResult = GroupResultUi.Refused("group action refused: not an admin")
        vm.run(GroupAction.Remove("c1")) { done++ }
        advanceUntilIdle()
        assertEquals(1, done)
        assertEquals(GroupError(GroupAction.Remove("c1")), vm.error.value)
        m.groupResult = GroupResultUi.NoRelay
        vm.run(GroupAction.Promote("c1")) { done++ }
        advanceUntilIdle()
        assertTrue(vm.error.value!!.offline)
        assertEquals(listOf(GroupAction.Rename("New"), GroupAction.Remove("c1"), GroupAction.Promote("c1")), m.groupActions)
    }

    @Test
    fun rankRefusalsOfTheCoreAreToldApartFromOtherRefusals() = runTest(dispatcher) {
        assertEquals(GroupRefusal.OUTRANKED, groupRefusalOf("group action refused: TargetOutranksYou"))
        assertEquals(GroupRefusal.CANNOT_PROMOTE_OLDER, groupRefusalOf("group action refused: CannotPromoteOlder"))
        assertEquals(GroupRefusal.OTHER, groupRefusalOf("group action refused: not an admin"))
        assertEquals(GroupRefusal.OTHER, groupRefusalOf(""))
        val m = FakeMessaging()
        val vm = GroupViewModel(m, "ab".repeat(16))
        m.groupResult = GroupResultUi.Refused("group action refused: TargetOutranksYou")
        vm.run(GroupAction.Remove("c1"))
        advanceUntilIdle()
        assertEquals(GroupError(GroupAction.Remove("c1"), refusal = GroupRefusal.OUTRANKED), vm.error.value)
        m.groupResult = GroupResultUi.Refused("group action refused: CannotPromoteOlder")
        vm.run(GroupAction.Promote("c1"))
        advanceUntilIdle()
        assertEquals(GroupError(GroupAction.Promote("c1"), refusal = GroupRefusal.CANNOT_PROMOTE_OLDER), vm.error.value)
    }

    @Test
    fun theReadReceiptChoiceIsPassedOnPerContactAndGlobally() = runTest(dispatcher) {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        vm.setReadReceipts(ReceiptMode.ON)
        assertEquals(listOf("05aa" to ReceiptMode.ON), m.modes)
        assertFalse(vm.defaultReceipts.value)
        m.setDefaultReadReceipts(true)
        assertTrue(vm.defaultReceipts.value)
        assertEquals(ReceiptMode.OFF, ReceiptMode.of("off"))
        assertEquals(ReceiptMode.DEFAULT, ReceiptMode.of("nonsense"))
    }
}
