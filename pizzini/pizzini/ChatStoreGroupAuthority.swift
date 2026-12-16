import Foundation

extension ChatStore {
    /// The hierarchy check of the local admin actions, run before an op is signed so a refused action leaves no trace on
    /// the chain. Returns true if the action may go on. The role and membership checks of the callers come first, so a
    /// refusal here always means the target is an admin who has been in the group longer than we (remove, demote) or a
    /// member who joined before us (promote). Leaving the group is a local action and does not pass through here.
    func guardGroupHierarchy(groupAt gIdx: Int, operatorIdentity: Data, kind: GroupOpKind) -> Bool {
        guard !authorisedIn(rows: state.groups[gIdx].members, operatorIdentity: operatorIdentity, kind: kind) else { return true }
        let text: String
        if case .promoteAdmin = kind {
            text = String(localized: "Only a newer member can be made admin by you.", comment: "System line shown inside a group conversation when an admin tries to make a member an admin who has been in the group longer than the admin")
        } else {
            text = String(localized: "Only an admin who has been in the group longer can do this.", comment: "System line shown inside a group conversation when an admin tries to remove or demote another admin who has been in the group longer")
        }
        appendGroupSystem(groupAt: gIdx, text)
        Storage.upsertGroup(state.groups[gIdx])
        return false
    }
}
