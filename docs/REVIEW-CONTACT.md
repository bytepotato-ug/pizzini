# The review contact

Status: 2026-12-09. Code: `tools/review-contact/` (crate `pizzini-review-contact`) and one opt-in switch in
`client-core` (`MessengerConfig::accept_unknown`). Specification of the protocol: `docs/PROTOCOL.md`; threat model:
`docs/SECURITY-MODEL.md`. If this page and PROTOCOL disagree, PROTOCOL wins.

## 1. Why it exists

Pizzini has no accounts and no server-side contact discovery. Two people become contacts only when each has added the
other's card (PROTOCOL 4.3). A store reviewer with one phone therefore has nobody to talk to, and an app that cannot be
used on one device is an app the reviewer cannot test (Apple 2.1, Google "app access"). The review contact is a normal
Pizzini client that runs all the time, is reachable through the real relays over Tor, and talks back. It is not a back door:
the app is unchanged and the reviewer uses exactly the ordinary add-contact flow.

What it does:

* accepts a first contact from anyone who pastes its card and asks for a bundle;
* answers a text with an echo plus a notice that this is an automatic review contact;
* answers a file, photo or voice note with a confirmation (name and size; the file is not saved);
* accepts a group invitation, says hello once, and answers every text and file in the group;
* keeps keys and sessions, nothing else (section 6).

## 2. What the reviewer does

1. Open Add contact, paste the card text (a line starting with `pizzini1://`), confirm.
2. Wait up to a minute (Tor): the contact turns ready. If it does not, remove it and add it again.
3. Write anything: the echo comes back. Send a photo or file: a confirmation comes back.
4. Make a group, invite the review contact: it joins, says hello, and confirms every group message without repeating its text.

The card is `pizzini1://<identity>@:7777?l=<list key fingerprint>&q=<post-quantum fingerprint>`: the ordinary card of an
app with a post-quantum identity (PROTOCOL 4.1). Pasting it makes the reviewer's app pin `l` and `q`, so the review contact
is authenticated by the reviewer's app the same way any card-scanned contact is.

## 3. The protocol steps

Everything below is the unchanged protocol; the only new decision is in step 3.

| Step | Who | What | PROTOCOL |
|---|---|---|---|
| 1 | Reviewer app | Adds the card: registers the identity, pins `l` and `q`, computes the hashcash, sends BUNDLE_REQUEST on every ready relay. | 4.3, 5.3, 8.1 |
| 2 | Relays | Check the hashcash and forward the request to the route of the review contact. | 7.6, 8.3 |
| 3 | Review contact | The requester is not a contact. **An app answers with a decoy (5.4); the review contact, and only it, makes the requester a contact** if the policy of section 4 allows it. Then it continues exactly like an app that already had the card. | 5.3 step 2 |
| 4 | Review contact | Publishes a bundle for the requester (post-quantum proof included), registers a fresh delivery token chain with the relays and delivers the chain seed in a sealed envelope. | 5.1, 8.2, 7.8 |
| 5 | Review contact | Having no session toward the requester, sends its own BUNDLE_REQUEST (closes the asymmetric pairing). | 5.3 step 6 |
| 6 | Reviewer app | Checks the bundle against the pinned `q` (a bundle without a valid proof is refused), builds the session, sends its PreKey message; the review contact builds the session from it. | 5.2, 11.11 |
| 7 | Both | Exchange certificates, device lists and pair key contributions inside the session. | 11.9 to 11.11 |
| 8 | Reviewer app | Sends a text, a file (chunks) or a group message. | 11.2, 12, 13 |
| 9 | Review contact | Acknowledges every envelope, then sends a reply as an ordinary message under its own chain. A group invitation is accepted with `accept_group_invitation` (sender keys go to the members). | 11.3, 13.7 |

There is no step in which the review contact needs to scan anything: the reviewer's card is learned from the BUNDLE_REQUEST
(the relay hands over the requester's identity, which HELLO proved to the relay, 7.4), and the reviewer's side already holds
the review contact's card. The "other half" of the pairing that PROTOCOL 4.3 requires (both sides must have added each other)
is implemented in the review contact by step 3, not by loosening anything in the app.

## 4. Why accepting anyone does not break an assumption

The default of every app stays what it was: `accept_unknown` is `None`, an unknown requester gets the decoy. Only the review
contact's binary sets it. What the decoy protected, and why that does not apply here:

1. **Contact list privacy against a relay (5.4, F-402).** The decoy hides from a relay *whether* an identity is a contact.
   The review contact is a public service whose card is printed in the store notes: that its identity has contacts is not a
   secret, and the relay sees every HELLO of it anyway.
2. **Authentication of the other side.** The review contact authenticates nobody beyond what the protocol gives any contact
   that was added without a card: the requester's identity key (proved by the session, X3DH/PQXDH) and trust on first use for
   its post-quantum identity and device list (SECURITY-MODEL 2, "First contact without a card (trust on first use)" and 11.10
   open limit 1). That is the protection level of every first contact, the review contact is not worse than a person who typed
   a card by hand. **The reviewer's side is not weakened at all**: it pins `l` and `q` from the card and refuses a bundle that
   does not carry them.
3. **What an impersonator gains.** Someone who claims a reviewer's identity cannot complete a session without that identity's
   private key. Someone who holds it gets echoes of text they sent themselves. The review contact holds no secret of any other
   conversation and never forwards a message from one conversation to another.
4. **Session replacement (11.8) and pair key (11.10).** A reviewer who reinstalled the app and kept the identity starts a new
   session; an app holds it back and asks the user to compare safety numbers. A public echo contact has no one to ask, so
   the review contact calls `accept_session_replacement`. This does not touch the pair key rule: a contact that already
   proved the pair key and then sends a PreKey message without the tag is still refused (the replacement is not offered,
   11.10 "Re-pairing in person"), and the review contact has no way to re-pair in person. Such a reviewer adds a new
   identity (reinstall without a backup is the normal case) and is a new contact.
5. **Resource abuse.** Each new contact costs the requester a hashcash at the relays (8.1) and a session round trip; on top:
   at most 300 contacts, at most 30 new contacts per hour (beyond that the requester gets the decoy, nothing changes), at
   most 50 groups (more invitations are declined), a retention of one hour for a contact whose session never came up, one day
   for one that never wrote and 14 days for one that did, 10 replies per conversation and 120 replies in total per minute,
   8 replies in flight. When the table is full, the oldest contact that never wrote and is older than ten minutes makes room.
   A flood can still get in the way of a reviewer for a while; that is accepted and watched (section 7).
6. **Reflection and loops.** It replies only inside a conversation the other side started, only with text it built itself (a
   clipped echo of at most 200 characters, control, format and direction characters removed), never to a text that carries its own notice
   ("Automatic reply from the Pizzini review contact"), never to acknowledgements, reactions, edits or deletes, and a
   redelivered message id is answered once. Two copies of it cannot talk to each other.
7. **Nothing weakened in the shared code.** `accept_unknown` changes one branch of `handle_bundle_request`. The sealed-sender
   rule (a sealed frame from an unknown peer is dropped, 4.3) stays: the identity becomes known only through the accepted
   bundle request. `discard_rows` only removes rows from memory.

## 5. Behaviour in detail

* **Text (1:1)**: `Echo: <text>` then the notice. A reply (quote) is answered like a text.
* **Files, photos, voice notes (1:1 and group)**: when the transfer is complete, `Received your file "<name>" (<n> bytes).`
  then the notice and "The file was not saved." The bytes are dropped as soon as the name and size are read.
* **Group**: invitation accepted (when under the limit, and only from a contact with a session); three seconds later one greeting; then every text and every file of
  another member is confirmed in the group ("Your message arrived."), a text is not repeated there. There is no mention syntax in the protocol, so "mentioned" means "every message".
  It never creates, renames or invites; it leaves a group that nobody has written to for 14 days.
* **Everything else** (reactions, edits, deletes, read receipts) is acknowledged and ignored.
* Replies are English. The group send keeps the protocol's jitter of the apps (25 s) down to 1 s so a reviewer is not left
  waiting; a public contact has no group size to hide from a relay.

## 6. What is stored, what is logged

On disk, in `/var/lib/pizzini-review-contact` (a single service user, mode 0700):

* `db.key`: 32 random bytes, mode 0600, the key of the database;
* `state.db`: the SQLCipher database of the apps: the libsignal snapshot (identity, pre-keys, sessions, sender keys), the
  contact table with the delivery token chains, the outbox (sealed bytes only), group state, and one meta row with
  per-conversation last-seen times (`activity`: a scope id and three numbers);
* `card.txt`: the public card.

**Message text is never written.** The messenger keeps a row per message; the review contact hands every commit to the
store through a sink that strips the rows (`NoContent`, tested: a restart finds no rows) and drops the rows from memory once
it has answered. Nothing logs message content: the service prints start-up, a count of forgotten conversations and, with
`PIZZINI_RC_DIAG=1` only, the messenger's diagnostic lines (they carry no content and no key material). The journal keeps
14 days like the rest of the fleet. The key and the data are one machine's: a copy of the directory is the identity.

Retention: a contact is removed (`delete_contact`) one hour after it was accepted if its session never came up, one day after
the last message if it never wrote, 14 days after the last message otherwise; a group after 14 days without a message.

## 7. Operation

* Host `affiliate-3`, systemd unit `pizzini-review-contact.service` (own user `pizzini-rc`, `StateDirectory`, `RuntimeDirectory`,
  the same sandbox as the relays, no inbound port). It dials the relays' own onion addresses through the host's tor
  (`127.0.0.1:9050`), like any phone, not over loopback, so the test is the real path.
* Unit file, deploy script and watch: `scripts/deploy/` (`pizzini-review-contact.service`, `deploy-review-contact.sh`,
  `pizzini-review-contact-watch.sh` + timer). The watch checks the unit, a status file written every 20 seconds (links up,
  contacts, groups) and the contact count, and pushes to Kuma (group "Pizzini").
* Build: `scripts/build-relay-release.sh` with `BUILD_BIN=pizzini-review-contact` (the pinned image of the relays, so two
  builders get the same SHA-256); workflow `relay-build` with the input `binary`. The deploy script refuses a binary whose
  hash is not the one two runs of the workflow printed. The review contact is not a relay: it holds no one's route or
  queue, so it has no transparency log entry.
* The card: `pizzini-review-contact card` on the host, or `/var/lib/pizzini-review-contact/card.txt`. **The identity is the
  state directory: do not delete it** (the card in the store notes would stop working and every review in flight with it).
  Back it up with the rest of the host's service state if one ever exists; losing it means a new card and new notes.
* Update: build, copy, restart. State and card survive.

## 8. Tests

* `cargo test -p pizzini-review-contact` (13 tests, among them five end to end tests against two real relay processes): a
  reviewer with one device pairs, gets the text echo, the file confirmation, joins a group and gets the group confirmation; the state
  survives a restart and holds no rows; the contact limit gives the decoy; the loop guard and the rate limit hold; idle
  conversations are forgotten.
* `pizzini-review-probe <card> --socks 127.0.0.1:9050` (or built with `--features arti`, embedded Tor, no daemon) is the same
  reviewer against the real fleet. Exit 0 only if pairing, text, file and group were each answered. Run it after every deploy.

## 9. State

Live on `affiliate-3` since 2026-12-09, binary SHA-256 `dbe62bc74d7775483ea53cf8229da649ddbe32a5050c8711b3aea0434d49a04e`
(commit eda64ae, two `relay-build` runs identical). `pizzini-review-probe` from a Mac over embedded Tor against the real fleet:
paired in 2.0 s, text echoed in 0.8 s, file confirmed in 0.5 s, group joined and echoed in 5.2 s. The card is in the Notes for
Review (`Marketing/appstore/pruefnotizen*.txt`, stored in App Store Connect) and in the Play app access instructions
(`docs/PLAY-FORMULARE.md`). Kuma monitor 204 "Pizzini Pruefkontakt (affiliate-3)" in group 200.
