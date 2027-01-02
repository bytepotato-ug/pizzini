package app.pizzini.core

import app.pizzini.ffi.DeviceListEntry
import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.PizziniStore
import app.pizzini.ffi.argon2idDerive
import app.pizzini.ffi.blake3Hash
import app.pizzini.ffi.deliveryTokenLen
import app.pizzini.ffi.deviceListDecodeSigned
import app.pizzini.ffi.deviceListKeyFingerprint
import app.pizzini.ffi.deviceListNextCounter
import app.pizzini.ffi.deviceListVerify
import app.pizzini.ffi.ed25519Verify
import app.pizzini.ffi.generateIdentityKeypair
import app.pizzini.ffi.hashcashCompute
import app.pizzini.ffi.hashcashVerify
import app.pizzini.ffi.maxDevices
import app.pizzini.ffi.publicKeyFromPem
import app.pizzini.ffi.safetyNumber
import app.pizzini.ffi.safetyNumberV2
import app.pizzini.ffi.slhDsaSha2128sVerify
import app.pizzini.ffi.torStart
import app.pizzini.ffi.torStatus
import app.pizzini.ffi.torStop
import app.pizzini.ffi.transparencyEvaluateLog
import app.pizzini.ffi.verifyDeliveryToken
import app.pizzini.ffi.verifyIdentitySignature
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.SecureRandom

private val rng = SecureRandom()

private fun randomId(): ByteArray = ByteArray(16).also { rng.nextBytes(it) }

private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

private fun repoFile(name: String): File = File(System.getProperty("pizzini.repo.root"), name)

/** A contact relation that works in both directions: `a` starts the session, `b` learns `a`. */
private fun introduce(a: PizziniStore, b: PizziniStore) {
    a.initiateSession(b.identityPublic(), b.publishBundle())
    b.registerPeer(a.identityPublic())
}

/** Seal `text` from `from` to `to` and open it there; returns what `to` saw. */
private fun send(from: PizziniStore, to: PizziniStore, text: String): app.pizzini.ffi.ReceivedMessage {
    val id = randomId()
    val sealed = from.sealSend(to.identityPublic(), id, text.toByteArray())
    val got = to.sealReceive(sealed)
    assertArrayEquals(from.identityPublic(), got.sender)
    assertArrayEquals(id, got.messageId)
    assertEquals(text, String(got.plaintext))
    return got
}

class PizziniFfiTest {

    // ── PQXDH and the double ratchet ─────────────────────────────────

    @Test
    fun pqxdhSessionExchangesMessagesBothWays() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                introduce(alice, bob)
                val first = send(alice, bob, "hi bob")
                assertTrue("first message of a new session is a PreKey message", first.wasPrekey)
                assertFalse(first.isDuplicate)
                val reply = send(bob, alice, "hi alice")
                assertFalse("the reply rides an established session", reply.wasPrekey)
                for (i in 1..10) {
                    send(alice, bob, "a$i")
                    send(bob, alice, "b$i")
                }
                // Out of order within one chain: the ratchet caches skipped message keys.
                val id1 = randomId()
                val id2 = randomId()
                val s1 = alice.sealSend(bob.identityPublic(), id1, "one".toByteArray())
                val s2 = alice.sealSend(bob.identityPublic(), id2, "two".toByteArray())
                assertEquals("two", String(bob.sealReceive(s2).plaintext))
                assertEquals("one", String(bob.sealReceive(s1).plaintext))
            }
        }
    }

    @Test
    fun replayedEnvelopeIsReportedAsDuplicateWithEmptyPlaintext() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                introduce(alice, bob)
                val id = randomId()
                val sealed = alice.sealSend(bob.identityPublic(), id, "once".toByteArray())
                assertEquals("once", String(bob.sealReceive(sealed).plaintext))
                val again = bob.sealReceive(sealed)
                assertTrue(again.isDuplicate)
                assertEquals(0, again.plaintext.size)
                assertArrayEquals(id, again.messageId)
            }
        }
    }

    @Test
    fun lostSessionIsReportedWithTheVerifiedSenderSoTheHostCanRefresh() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                bob.registerPeer(alice.identityPublic())
                alice.initiateSession(bob.identityPublic(), bob.publishBundle())
                assertTrue(send(alice, bob, "one").wasPrekey)
                send(bob, alice, "reply")
                val second = alice.sealSend(bob.identityPublic(), randomId(), "two".toByteArray())
                // Bob came back from a backup that has the pair key (PROTOCOL 11.10) but no session: the outer layer
                // verifies, the ratchet does not. (A backup from before the key existed needs a QR scan instead.)
                val backup = bob.snapshotExport()
                PizziniStore.fromSnapshot(backup).use { bob2 ->
                    bob2.forgetPeer(alice.identityPublic())
                    bob2.registerPeer(alice.identityPublic())
                    val e = assertThrows(PizziniException.Ratchet::class.java) { bob2.sealReceive(second) }
                    assertArrayEquals(alice.identityPublic(), e.sender)
                    // Session refresh: Bob starts a new session from Alice's bundle and the pair talks again.
                    bob2.initiateSession(alice.identityPublic(), alice.publishBundleFor(bob.identityPublic()))
                    assertTrue(send(bob2, alice, "refresh").wasPrekey)
                    send(alice, bob2, "repaired")
                }
            }
        }
    }

    @Test
    fun aSessionReplacementNobodyAskedForIsHeldUntilTheUserAccepts() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                bob.registerPeer(alice.identityPublic())
                alice.registerPeer(bob.identityPublic())
                alice.initiateSession(bob.identityPublic(), bob.publishBundleFor(alice.identityPublic()))
                assertTrue(send(alice, bob, "one").wasPrekey)
                send(bob, alice, "reply")
                // Someone with Alice's identity key starts a session from a bundle Bob never served to her.
                PizziniStore.fromIdentity(alice.identityKeypair()).use { evil ->
                    evil.registerPeer(bob.identityPublic())
                    evil.initiateSession(bob.identityPublic(), bob.publishBundle())
                    val frame = evil.sealSend(bob.identityPublic(), randomId(), "new session".toByteArray())
                    val e = assertThrows(PizziniException.SessionReplacement::class.java) { bob.sealReceive(frame) }
                    assertArrayEquals(alice.identityPublic(), e.sender)
                    // Held again on a second delivery: nothing was consumed. (No "still me" message here: from the first
                    // envelope on, Alice's records carry her key confirmation, after which Bob would require the pair key,
                    // and the user's accept would no longer be enough, see the next test.)
                    assertThrows(PizziniException.SessionReplacement::class.java) { bob.sealReceive(frame) }
                    bob.acceptSessionReplacement(alice.identityPublic())
                    assertEquals("new session", String(bob.sealReceive(frame).plaintext))
                }
            }
        }
    }

    @Test
    fun aContactThatProvedThePairKeyCannotBeReplacedEvenWithABundleWeServed() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                bob.registerPeer(alice.identityPublic())
                alice.registerPeer(bob.identityPublic())
                alice.initiateSession(bob.identityPublic(), bob.publishBundleFor(alice.identityPublic()))
                assertTrue(send(alice, bob, "one").wasPrekey)
                // A few envelopes each way: contributions cross, then the key confirmations (PROTOCOL 11.10).
                for (i in 0 until 4) {
                    send(bob, alice, "r$i")
                    send(alice, bob, "m$i")
                }
                assertEquals(2, bob.pairStatus(alice.identityPublic()).toInt())
                assertEquals(2, alice.pairStatus(bob.identityPublic()).toInt())
                // Variant b: the attacker holds Alice's identity key and takes over her route, so Bob serves it a bundle.
                val served = bob.publishBundleFor(alice.identityPublic())
                PizziniStore.fromIdentity(alice.identityKeypair()).use { evil ->
                    evil.registerPeer(bob.identityPublic())
                    evil.initiateSession(bob.identityPublic(), served)
                    val frame = evil.sealSend(bob.identityPublic(), randomId(), "take over".toByteArray())
                    assertThrows(PizziniException.SessionReplacement::class.java) { bob.sealReceive(frame) }
                    // The user's accept does not help: no tag. The old session still works.
                    bob.acceptSessionReplacement(alice.identityPublic())
                    assertThrows(PizziniException.SessionReplacement::class.java) { bob.sealReceive(frame) }
                    send(alice, bob, "still me")
                    // Scanned again in person: the key is forgotten and the frame goes through.
                    bob.pairReset(alice.identityPublic())
                    bob.acceptSessionReplacement(alice.identityPublic())
                    assertEquals("take over", String(bob.sealReceive(frame).plaintext))
                }
            }
        }
    }

    @Test
    fun aBundleWithoutThePairTagFromAConfirmedContactIsRefused() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                bob.registerPeer(alice.identityPublic())
                alice.registerPeer(bob.identityPublic())
                alice.initiateSession(bob.identityPublic(), bob.publishBundleFor(alice.identityPublic()))
                assertTrue(send(alice, bob, "one").wasPrekey)
                for (i in 0 until 4) {
                    send(bob, alice, "r$i")
                    send(alice, bob, "m$i")
                }
                assertEquals(2, alice.pairStatus(bob.identityPublic()).toInt())
                assertThrows(PizziniException.PairAuth::class.java) { alice.initiateSession(bob.identityPublic(), bob.publishBundle()) }
                alice.initiateSession(bob.identityPublic(), bob.publishBundleFor(alice.identityPublic()))
            }
        }
    }

    @Test
    fun aPinnedPostQuantumIdentityRefusesABundleWithoutTheProofAndSafetyNumberV2NeedsBothFingerprints() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                bob.registerPeer(alice.identityPublic())
                alice.registerPeer(bob.identityPublic())
                // The cards carried `?q=`: each side pinned the other's fingerprint before anything was asked.
                assertTrue(alice.pinPqFingerprint(bob.identityPublic(), bob.ownPqFingerprint()!!))
                assertTrue(bob.pinPqFingerprint(alice.identityPublic(), alice.ownPqFingerprint()!!))
                assertEquals(0, alice.safetyNumberFingerprints(bob.identityPublic()).size)
                // Someone with Bob's identity key and a post-quantum identity of its own cannot serve a bundle in Bob's name.
                PizziniStore.fromIdentity(bob.identityKeypair()).use { evil ->
                    evil.registerPeer(alice.identityPublic())
                    evil.pinPqFingerprint(alice.identityPublic(), alice.ownPqFingerprint()!!)
                    assertThrows(PizziniException.PqAuth::class.java) {
                        alice.initiateSession(bob.identityPublic(), evil.publishBundleFor(alice.identityPublic()))
                    }
                }
                assertEquals(2, alice.pqStatus(bob.identityPublic()).status.toInt())
                alice.initiateSession(bob.identityPublic(), bob.publishBundleFor(alice.identityPublic()))
                assertEquals(3, alice.pqStatus(bob.identityPublic()).status.toInt())
                val fps = alice.safetyNumberFingerprints(bob.identityPublic())
                assertEquals(64, fps.size)
                val v2 = safetyNumberV2(alice.identityPublic(), fps.copyOfRange(0, 32), bob.identityPublic(), fps.copyOfRange(32, 64))
                assertEquals(60, v2.length)
                assertNotEquals(safetyNumber(alice.identityPublic(), bob.identityPublic()), v2)
                // Bob has not seen Alice's certificate yet, so his number is still version 1.
                assertEquals(0, bob.safetyNumberFingerprints(alice.identityPublic()).size)
            }
        }
    }

    @Test
    fun bundleOfAnotherIdentityIsRefused() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                PizziniStore.create().use { mallory ->
                    // Bob's bundle presented as Mallory's: identity does not match.
                    assertThrows(PizziniException::class.java) {
                        alice.initiateSession(mallory.identityPublic(), bob.publishBundle())
                    }
                }
            }
        }
    }

    // ── Sealed sender ────────────────────────────────────────────────

    @Test
    fun sealedSenderRoundTripAndGate() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                PizziniStore.create().use { eve ->
                    introduce(alice, bob)
                    val id = randomId()
                    val sealed = alice.sealSend(bob.identityPublic(), id, "sealed".toByteArray())
                    // The envelope names the sender without touching any state.
                    assertArrayEquals(alice.identityPublic(), bob.peekSealedSender(sealed))
                    assertNull(bob.peekSealedSender(ByteArray(40)))

                    // A bit flipped anywhere in the envelope never yields a plaintext.
                    val flipped = sealed.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() }
                    assertThrows(PizziniException::class.java) { bob.sealReceive(flipped) }

                    // The honest envelope still opens afterwards (no state was consumed).
                    val got = bob.sealReceive(sealed)
                    assertEquals("sealed", String(got.plaintext))
                    assertArrayEquals(alice.identityPublic(), got.sender)

                    // A sender Bob never registered is rejected at the contact gate.
                    eve.initiateSession(bob.identityPublic(), bob.publishBundle())
                    val fromEve = eve.sealSend(bob.identityPublic(), randomId(), "let me in".toByteArray())
                    assertThrows(PizziniException.BadSignature::class.java) { bob.sealReceive(fromEve) }
                }
            }
        }
    }

    @Test
    fun deliveryTokensVerifyUnderTheIssuersKeyOnly() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                val token = alice.mintDeliveryToken()
                assertEquals(deliveryTokenLen().toInt(), token.size)
                verifyDeliveryToken(alice.deliveryTokenVerifyKey(), token)
                assertThrows(PizziniException.BadSignature::class.java) {
                    verifyDeliveryToken(bob.deliveryTokenVerifyKey(), token)
                }
                val bent = token.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
                assertThrows(PizziniException.BadSignature::class.java) {
                    verifyDeliveryToken(alice.deliveryTokenVerifyKey(), bent)
                }
                assertThrows(PizziniException.InvalidArgument::class.java) {
                    verifyDeliveryToken(alice.deliveryTokenVerifyKey(), token.copyOf(83))
                }
            }
        }
    }

    @Test
    fun identitySignaturesAreDomainSeparated() {
        PizziniStore.create().use { alice ->
            val tag = "pizzini.test.v1".toByteArray()
            val msg = "payload".toByteArray()
            val sig = alice.identitySign(tag, msg)
            verifyIdentitySignature(alice.identityPublic(), tag, msg, sig)
            assertThrows(PizziniException.BadSignature::class.java) {
                verifyIdentitySignature(alice.identityPublic(), "pizzini.other.v1".toByteArray(), msg, sig)
            }
            assertThrows(PizziniException.InvalidArgument::class.java) { alice.identitySign(ByteArray(0), msg) }
        }
    }

    // ── Groups (sender keys) ─────────────────────────────────────────

    @Test
    fun threeMemberGroupOverSealedSender() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                PizziniStore.create().use { carol ->
                    // Everyone knows everyone: pairwise sessions carry the distribution messages.
                    introduce(alice, bob)
                    introduce(alice, carol)
                    introduce(bob, carol)
                    val members = listOf(alice, bob, carol)

                    val dist = HashMap<PizziniStore, ByteArray>()
                    for (m in members) {
                        val d = randomId()
                        dist[m] = d
                        val skdm = m.senderKeyDistributionCreate(d)
                        for (other in members.filter { it !== m }) {
                            val sealed = m.sealSend(other.identityPublic(), randomId(), skdm)
                            val got = other.sealReceive(sealed)
                            val seen = other.senderKeyDistributionProcess(got.sender, got.plaintext)
                            assertArrayEquals(d, seen)
                        }
                    }

                    for (sender in members) {
                        val text = "group message from ${sender.identityPublic().toHex().take(8)}"
                        val ct = sender.groupEncrypt(dist.getValue(sender), text.toByteArray())
                        for (receiver in members.filter { it !== sender }) {
                            // One sealed envelope per member, carrying the same group ciphertext.
                            val sealed = sender.sealSend(receiver.identityPublic(), randomId(), ct)
                            val got = receiver.sealReceive(sealed)
                            assertEquals(text, String(receiver.groupDecrypt(got.sender, got.plaintext)))
                        }
                    }

                    // A member who never got the distribution message cannot read the group.
                    PizziniStore.create().use { outsider ->
                        val ct = alice.groupEncrypt(dist.getValue(alice), "secret".toByteArray())
                        assertThrows(PizziniException::class.java) { outsider.groupDecrypt(alice.identityPublic(), ct) }
                    }
                    assertThrows(PizziniException.InvalidArgument::class.java) {
                        alice.groupEncrypt(ByteArray(15), "x".toByteArray())
                    }
                }
            }
        }
    }

    // ── Snapshots ────────────────────────────────────────────────────

    @Test
    fun snapshotExportImportKeepsTheConversationGoing() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                introduce(alice, bob)
                send(alice, bob, "before")
                send(bob, alice, "before reply")
                val skdm = bob.senderKeyDistributionCreate(randomId())
                assertNotNull(skdm)

                val blob = bob.snapshot()
                PizziniStore.fromSnapshot(blob).use { bob2 ->
                    assertArrayEquals(bob.identityPublic(), bob2.identityPublic())
                    assertArrayEquals("own device key survives a local snapshot", bob.devicePublic(), bob2.devicePublic())
                    send(alice, bob2, "after restore")
                    send(bob2, alice, "after restore reply")
                }
            }
        }
    }

    @Test
    fun exportedSnapshotDropsTheDeviceKeyAndRejectsGarbage() {
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                introduce(alice, bob)
                send(alice, bob, "x")
                val exported = bob.snapshotExport()
                PizziniStore.fromSnapshot(exported).use { restored ->
                    assertArrayEquals(bob.identityPublic(), restored.identityPublic())
                    assertFalse(
                        "a backup or transfer must not carry the device key",
                        bob.devicePublic().contentEquals(restored.devicePublic()),
                    )
                    assertTrue("the list key stays in", restored.holdsListKey())
                    send(alice, restored, "to the restored device")
                }
                assertThrows(PizziniException::class.java) { PizziniStore.fromSnapshot(ByteArray(0)) }
                assertThrows(PizziniException::class.java) { PizziniStore.fromSnapshot(exported.copyOf(exported.size / 2)) }
                assertThrows(PizziniException::class.java) { PizziniStore.fromSnapshot(ByteArray(64) { 0x7f }) }
            }
        }
    }

    @Test
    fun identityRoundTripThroughKeypairBytes() {
        PizziniStore.create().use { a ->
            PizziniStore.fromIdentity(a.identityKeypair()).use { b ->
                assertArrayEquals(a.identityPublic(), b.identityPublic())
                assertFalse("from_identity makes no list key by itself", b.holdsListKey())
            }
        }
        assertTrue(generateIdentityKeypair().size > 60)
        assertThrows(PizziniException::class.java) { PizziniStore.fromIdentity(ByteArray(5)) }
    }

    // ── Hashcash, BLAKE3, Argon2id ───────────────────────────────────

    @Test
    fun hashcashProverMeetsItsTargetAndHonoursTheCeiling() {
        val challenge = blake3Hash("peer-id||hour-bucket".toByteArray())
        val bits = 14u
        val nonce = hashcashCompute(challenge, bits)
        assertTrue(hashcashVerify(challenge, nonce, bits))
        // Independent check with the BLAKE3 export: leading zero bits of H(challenge || nonce_be).
        val be = ByteArray(8) { i -> (nonce shr (56 - 8 * i)).toByte() }
        val h = blake3Hash(challenge + be)
        var zeros = 0
        for (b in h) {
            if (b.toInt() == 0) { zeros += 8; continue }
            zeros += Integer.numberOfLeadingZeros(b.toInt() and 0xff) - 24
            break
        }
        assertTrue("nonce gives $zeros leading zero bits", zeros >= 14)
        assertFalse(hashcashVerify(challenge, nonce, 40u))
        assertThrows(PizziniException.InvalidArgument::class.java) { hashcashCompute(challenge, 27u) }
    }

    @Test
    fun blake3KnownVectors() {
        assertEquals(
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            blake3Hash(ByteArray(0)).toHex(),
        )
        assertEquals(
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            blake3Hash(ByteArray(1) { 0 }).toHex(),
        )
    }

    @Test
    fun argon2idMatchesAnIndependentImplementation() {
        // Derived with OpenSSL 4.1 (`openssl kdf ... ARGON2ID`), whose output for the RFC 9106
        // test vector (with secret and associated data) was checked first.
        // password, salt "somesaltsomesalt1", m = 64 KiB, t = 3, p = 1, 32 bytes.
        val out = argon2idDerive(
            "somesaltsomesalt1".toByteArray(), "password".toByteArray(), 64u, 3u, 1u, 32u,
        )
        assertEquals("baed18cec200c6dd3567d590fe95b7403352c20a178b0e8b83155f47e889766f", out.toHex())
        val other = argon2idDerive("somesaltsomesalt1".toByteArray(), "Password".toByteArray(), 64u, 3u, 1u, 32u)
        assertNotEquals(out.toHex(), other.toHex())
    }

    @Test
    fun argon2idRefusesWeakOrAbusiveParameters() {
        val salt = ByteArray(16)
        val pw = "pw".toByteArray()
        assertThrows(PizziniException.InvalidArgument::class.java) { argon2idDerive(ByteArray(8), pw, 64u, 3u, 1u, 32u) }
        assertThrows(PizziniException.InvalidArgument::class.java) { argon2idDerive(salt, pw, 64u, 3u, 1u, 8u) }
        assertThrows(PizziniException.InvalidArgument::class.java) { argon2idDerive(salt, pw, 512u * 1024u, 3u, 1u, 32u) }
        assertThrows(PizziniException.InvalidArgument::class.java) { argon2idDerive(salt, pw, 64u, 0u, 1u, 32u) }
        assertThrows(PizziniException.InvalidArgument::class.java) { argon2idDerive(salt, pw, 64u, 3u, 17u, 32u) }
    }

    // ── Signatures: Ed25519, SLH-DSA, transparency log ───────────────

    @Test
    fun ed25519Rfc8032Vector() {
        val pk = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val sig = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        ed25519Verify(pk, ByteArray(0), sig)
        assertThrows(PizziniException.BadSignature::class.java) { ed25519Verify(pk, byteArrayOf(0), sig) }
        assertThrows(PizziniException.InvalidArgument::class.java) { ed25519Verify(pk, ByteArray(0), sig.copyOf(63)) }
    }

    @Test
    fun operatorKeysParseFromPem() {
        val ed = publicKeyFromPem(repoFile("operator-key.pub.pem").readText())
        val slh = publicKeyFromPem(repoFile("operator-key-slh-dsa.pub.pem").readText())
        assertEquals(32, ed.size)
        assertEquals(32, slh.size)
        assertThrows(PizziniException.InvalidArgument::class.java) { publicKeyFromPem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----") }
        assertThrows(PizziniException.InvalidArgument::class.java) { slhDsaSha2128sVerify(ByteArray(31), "ctx".toByteArray(), ByteArray(0), ByteArray(7856)) }
    }

    private fun logLines(): List<String> =
        repoFile("transparency-log.ndjson").readLines().filter { it.isNotBlank() }

    private fun operatorKeys(): Pair<ByteArray, ByteArray> =
        publicKeyFromPem(repoFile("operator-key.pub.pem").readText()) to
            publicKeyFromPem(repoFile("operator-key-slh-dsa.pub.pem").readText())

    /** The log judged with the repository's primary keys; no recovery pair exists, so 32 zero bytes stand in for it. */
    private fun evaluate(lines: List<String>, ed: ByteArray, slh: ByteArray) =
        transparencyEvaluateLog(lines.joinToString("") { "$it\n" }.toByteArray(), ed, slh, ByteArray(32), ByteArray(32))

    private fun assertRefused(code: String, lines: List<String>, ed: ByteArray, slh: ByteArray) {
        val e = assertThrows(PizziniException.TransparencyLog::class.java) { evaluate(lines, ed, slh) }
        assertEquals(code, e.code)
    }

    @Test
    fun everyRealTransparencyLogEntryVerifiesWithBothKeys() {
        val (ed, slh) = operatorKeys()
        val lines = logLines()
        // Grows with every relay release; entries 1 to 6 existed when this test was written.
        assertTrue("the log lost entries: ${lines.size}", lines.size >= 6)
        val state = evaluate(lines, ed, slh)
        assertEquals(lines.size.toUInt(), state.headSeq)
        for (b in state.builds) {
            assertEquals(64, b.binarySha256.length)
            assertTrue(b.binarySize > 0uL)
            assertEquals(40, b.gitSha.length)
        }
        assertTrue(state.builds.isNotEmpty())
    }

    @Test
    fun tamperedTransparencyEntriesAreRejected() {
        val (ed, slh) = operatorKeys()
        val lines = logLines()
        val line = lines.first()
        evaluate(listOf(line), ed, slh)

        // One hex digit of the binary hash changed.
        val sha = Regex("\"binary_sha256\":\"([0-9a-f])").find(line)!!
        val c = sha.groupValues[1]
        val tampered = line.replaceFirst("\"binary_sha256\":\"$c", "\"binary_sha256\":\"${if (c == "0") "1" else "0"}")
        assertNotEquals(line, tampered)
        assertRefused("bad_signature", listOf(tampered), ed, slh)

        // signed_at changed.
        val later = line.replaceFirst("\"signed_at\":\"2026", "\"signed_at\":\"2027")
        assertNotEquals(line, later)
        assertRefused("bad_signature", listOf(later), ed, slh)

        // The hash-based signature missing: the rule is "both or nothing".
        val noSlh = line.replace(Regex(",\"sig_slh_dsa_b64\":\"[^\"]*\""), "")
        assertNotEquals(line, noSlh)
        assertRefused("bad_shape", listOf(noSlh), ed, slh)

        // Keys swapped, wrong key, a wrong key length and garbage input.
        assertRefused("bad_signature", listOf(line), slh, ed)
        assertRefused("bad_signature", listOf(line), ByteArray(32) { 1 }, slh)
        assertThrows(PizziniException.InvalidArgument::class.java) { evaluate(listOf(line), ByteArray(31), slh) }
        assertRefused("bad_shape", listOf("not json"), ed, slh)
    }

    // ── Device lists ─────────────────────────────────────────────────

    private fun primaryList(store: PizziniStore, counter: UInt, now: ULong): ByteArray =
        store.signDeviceList(counter, listOf(DeviceListEntry(1u, now, store.devicePublic())))

    @Test
    fun deviceListSignVerifyAndTamper() {
        val now = 1_800_000_000uL
        PizziniStore.create().use { alice ->
            val owner = alice.identityPublic()
            assertTrue(alice.holdsListKey())
            val counter = alice.nextListCounter(now)
            assertEquals(deviceListNextCounter(null, now), counter)
            val signed = primaryList(alice, counter, now)

            val verified = deviceListVerify(owner, signed, maxDevices())
            assertEquals(counter, verified.body.counter)
            assertEquals(1, verified.body.entries.size)
            assertArrayEquals(alice.devicePublic(), verified.body.entries[0].devicePublic)
            assertArrayEquals(alice.listPublic(), verified.body.listPublic)
            assertEquals(16, deviceListKeyFingerprint(verified.body.listPublic).size)
            val decoded = deviceListDecodeSigned(signed, maxDevices())
            assertEquals(verified.body.counter, decoded.body.counter)
            assertArrayEquals(verified.body.listPublic, decoded.body.listPublic)
            assertArrayEquals(verified.identitySignature, decoded.identitySignature)
            assertArrayEquals(verified.listSignature, decoded.listSignature)
            assertArrayEquals(
                "the signed bytes are the encoded body",
                app.pizzini.ffi.deviceListEncodeBody(verified.body),
                verified.bodyBytes,
            )

            // Any flipped byte: in the body, in either signature, or a wrong owner.
            for (pos in listOf(10, signed.size - 100, signed.size - 20)) {
                val bad = signed.copyOf().also { it[pos] = (it[pos].toInt() xor 0x40).toByte() }
                assertThrows("byte $pos", PizziniException::class.java) { deviceListVerify(owner, bad, maxDevices()) }
            }
            PizziniStore.create().use { other ->
                assertThrows(PizziniException.BadSignature::class.java) { deviceListVerify(other.identityPublic(), signed, maxDevices()) }
            }
            assertThrows(PizziniException.InvalidArgument::class.java) { deviceListVerify(owner, signed.copyOf(signed.size - 1), maxDevices()) }
        }
    }

    @Test
    fun contactAcceptsListsOnlyUnderTheRules() {
        val now = 1_800_000_000uL
        PizziniStore.create().use { alice ->
            PizziniStore.create().use { bob ->
                introduce(alice, bob)
                val owner = alice.identityPublic()
                val l1 = primaryList(alice, 1_800_000_000u, now)
                val body = bob.applyDeviceList(owner, l1, now)
                assertEquals(1_800_000_000u, body.counter)
                assertEquals(1_800_000_000u, bob.peerListCounter(owner))
                assertArrayEquals(l1, bob.peerListWire(owner))
                assertArrayEquals(byteArrayOf(1), bob.peerDevices(owner))

                // Replay and older counter: stale.
                assertThrows(PizziniException.ListStale::class.java) { bob.applyDeviceList(owner, l1, now) }
                // Counter more than two days ahead: refused.
                val far = primaryList(alice, 1_800_000_000u + 3u * 86_400u, now)
                assertThrows(PizziniException.ListFuture::class.java) { bob.applyDeviceList(owner, far, now) }
                // A newer list under the pinned key goes through.
                bob.applyDeviceList(owner, primaryList(alice, 1_800_000_100u, now), now)

                // Same identity, other list key: pinned key mismatch.
                PizziniStore.fromIdentity(alice.identityKeypair()).use { restored ->
                    assertTrue(restored.generateListKey())
                    val forged = primaryList(restored, 1_800_000_200u, now)
                    assertThrows(PizziniException.ListKeyMismatch::class.java) { bob.applyDeviceList(owner, forged, now) }
                }
                // A stranger's list for an identity Bob does not know.
                PizziniStore.create().use { stranger ->
                    val sl = primaryList(stranger, 1_800_000_000u, now)
                    assertThrows(PizziniException.InvalidArgument::class.java) { bob.applyDeviceList(stranger.identityPublic(), sl, now) }
                }
            }
        }
    }

    @Test
    fun deviceIdsAreNeverReused() {
        PizziniStore.create().use { a ->
            assertEquals(1u.toUByte(), a.localDevice())
            val first = a.nextFreeDeviceId(byteArrayOf(1))
            assertNotNull(first)
            a.markDeviceAssigned(first!!)
            assertTrue(a.deviceIdEverAssigned(first))
            assertNotEquals(first, a.nextFreeDeviceId(byteArrayOf(1)))
        }
    }

    // ── Safety number ────────────────────────────────────────────────

    @Test
    fun safetyNumberIsSymmetricAndSixtyDigits() {
        PizziniStore.create().use { a ->
            PizziniStore.create().use { b ->
                val ab = safetyNumber(a.identityPublic(), b.identityPublic())
                val ba = safetyNumber(b.identityPublic(), a.identityPublic())
                assertEquals(ab, ba)
                assertEquals(60, ab.length)
                assertTrue(ab.all { it in '0'..'9' })
                assertThrows(PizziniException.InvalidArgument::class.java) { safetyNumber(ByteArray(32), b.identityPublic()) }
            }
        }
    }

    // ── Tor ──────────────────────────────────────────────────────────

    @Test
    fun torIsUnsupportedWithoutTheArtiFeature() {
        if (System.getProperty("pizzini.arti") == "true") return
        assertThrows(PizziniException.Unsupported::class.java) { torStatus() }
    }

    /** Only with `-PrustArti=true`: Arti starts, binds its SOCKS5 socket and reports progress. */
    @Test
    fun artiStartsAndBindsItsSocksSocketWhenCompiledIn() {
        if (System.getProperty("pizzini.arti") != "true") return
        val dir = java.nio.file.Files.createTempDirectory("pz-tor")
        try {
            val socket = File(dir.toFile(), "s.sock")
            torStart(File(dir.toFile(), "state").absolutePath, File(dir.toFile(), "cache").absolutePath, socket.absolutePath)
            var seen = torStatus()
            val deadline = System.nanoTime() + 20_000_000_000L
            while (!seen.ready && System.nanoTime() < deadline) {
                Thread.sleep(500)
                seen = torStatus()
            }
            assertTrue("label ${seen.label}", seen.label in setOf("starting", "conn", "loading_status", "done", "blocked", "failed"))
            assertTrue("the SOCKS5 socket exists", socket.exists())
            println("arti after up to 20 s: ${seen.percent}% ${seen.label} ready=${seen.ready}")
        } finally {
            torStop()
            dir.toFile().deleteRecursively()
        }
    }
}
