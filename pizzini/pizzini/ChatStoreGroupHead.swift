import Foundation

extension ChatStore {
    /// Take the chain head off a decrypted group text or action and compare it with our chain. Returns the plaintext
    /// behind the head, or nil when the message must not be shown: a plaintext without a head is dropped, like every
    /// message that cannot be read (PROTOCOL 13.6). The comparison may add one warning line to the group.
    func acceptGroupHead(_ plaintext: Data, groupAt gIdx: Int, sender: Data, label: String) -> Data? {
        guard let (head, rest) = GroupChatHead.split(plaintext) else {
            diagLog("group", "\(label) ← \(short(sender)): DROPPED, no chain head in the plaintext (sent by a version without it)")
            return nil
        }
        guard state.groups[gIdx].noteHead(head, from: sender) else { return rest }
        diagLog("group", "\(label) ← \(short(sender)): chain head differs from ours twice, warning shown")
        let name = memberDisplayName(sender, in: state.groups[gIdx])
        appendGroupSystem(
            groupAt: gIdx,
            String(localized: "Group integrity warning: \(name) sees a different version of this group than this device. An admin can resynchronise the group.", comment: "System line shown inside a group conversation as a security warning when a member's messages show that they hold a different list of members than this device. The placeholder is the member's name"),
        )
        Storage.upsertGroup(state.groups[gIdx])
        return rest
    }
}
