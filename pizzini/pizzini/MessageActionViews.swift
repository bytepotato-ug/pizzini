import SwiftUI

// Shared UI for replies, edits, delete for everyone and reactions. Used by
// both `ChatRow` (1:1) and `GroupChatBubble`.

// MARK: - Reply quote

/// What a reply shows above its text. `text == nil` means the target is
/// not available (never received, or deleted).
struct ReplyQuote: Equatable {
    let author: String
    let text: String?
    /// The quoted message was edited AFTER the reply was sent, so the text
    /// shown is not what the replier saw.
    var edited: Bool = false
}

enum ReplyQuoteResolver {
    static let maxQuoteCharacters = 160

    /// Resolve the row `replyTo` names. `authorName` maps the target row
    /// to the name shown for it ("You" for my rows).
    static func resolve(
        _ replyTo: Data,
        in log: [PersistedMessage],
        repliedAt: Date,
        authorName: (PersistedMessage) -> String,
    ) -> ReplyQuote {
        guard let idx = MessageActionRules.locate(target: replyTo, in: log, where: { _ in true }),
              log[idx].deletedAt == nil
        else {
            return ReplyQuote(
                author: "",
                text: nil,
            )
        }
        let row = log[idx]
        let edited = row.editedAt.map { $0 > repliedAt } ?? false
        return ReplyQuote(author: authorName(row), text: snippet(of: row), edited: edited)
    }

    static func snippet(of row: PersistedMessage) -> String {
        if row.kind == .attachment, let info = row.attachment {
            let base = VoiceNote.isVoiceNote(info)
                ? String(localized: "Voice message", comment: "Short description of a voice message, used in the quote above a reply and in the reply banner above the composer")
                : info.filename
            return base
        }
        let t = row.text.replacingOccurrences(of: "\n", with: " ")
        return t.count > maxQuoteCharacters ? String(t.prefix(maxQuoteCharacters)) + "…" : t
    }
}

struct ReplyQuoteView: View {
    let quote: ReplyQuote

    var body: some View {
        HStack(alignment: .top, spacing: 6) {
            RoundedRectangle(cornerRadius: 1.5)
                .fill(Color.accentColor)
                .frame(width: 3)
            VStack(alignment: .leading, spacing: 1) {
                if let text = quote.text {
                    HStack(spacing: 4) {
                        Text(quote.author)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color.accentColor)
                        if quote.edited {
                            Text("edited")
                                .font(.caption2)
                                .italic()
                                .foregroundStyle(.secondary)
                        }
                    }
                    Text(text)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                } else {
                    Text("Original message not available")
                        .font(.caption)
                        .italic()
                        .foregroundStyle(.secondary)
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityText)
    }

    private var accessibilityText: String {
        if let text = quote.text, quote.edited {
            return String(localized: "Reply to \(quote.author): \(text). The original was edited after this reply.", comment: "VoiceOver label of the quoted message above a reply when the original message was edited after the reply was sent. Placeholders: author name, quoted text")
        }
        if let text = quote.text {
            return String(localized: "Reply to \(quote.author): \(text)", comment: "VoiceOver label of the quoted message above a reply. Placeholders: author name, quoted text")
        }
        return String(localized: "Original message not available", comment: "Shown in place of the quoted message above a reply when the original message is missing or was deleted")
    }
}

// MARK: - Tombstone

struct DeletedMessageContent: View {
    /// I deleted it (as opposed to the sender of a received message).
    var mine: Bool = false
    /// My delete has not been acknowledged yet.
    var unconfirmed: Bool = false

    var text: String {
        if mine {
            return unconfirmed
                ? String(localized: "Deleting…", comment: "Shown in place of a message the user deleted for everyone, until the other phone has confirmed the deletion")
                : String(localized: "You deleted this message", comment: "Shown in place of a message the user deleted for everyone, after the deletion was confirmed")
        }
        return String(localized: "This message was deleted", comment: "Shown in place of a message that its sender deleted for everyone")
    }

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "nosign")
                .font(.footnote)
            Text(verbatim: text)
                .font(.body)
                .italic()
        }
        .foregroundStyle(.secondary)
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Reactions

struct ReactionsRow: View {
    let reactions: [MessageReaction]
    /// Called with the emoji to set, or nil to remove my reaction.
    let onToggle: (String?) -> Void

    private struct Group: Identifiable {
        let emoji: String
        let count: Int
        let mine: Bool
        var id: String { emoji }
    }

    private var groups: [Group] {
        var order: [String] = []
        var counts: [String: Int] = [:]
        var mine: Set<String> = []
        for r in reactions {
            if counts[r.emoji] == nil { order.append(r.emoji) }
            counts[r.emoji, default: 0] += 1
            if r.isMine { mine.insert(r.emoji) }
        }
        return order.map { Group(emoji: $0, count: counts[$0] ?? 0, mine: mine.contains($0)) }
    }

    var body: some View {
        if !reactions.isEmpty {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 60), spacing: 4)], alignment: .leading, spacing: 4) {
                ForEach(groups) { g in
                    Button {
                        onToggle(g.mine ? nil : g.emoji)
                    } label: {
                        HStack(spacing: 3) {
                            Text(g.emoji)
                            if g.count > 1 {
                                Text("\(g.count)")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .font(.footnote)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(
                            Capsule().fill(g.mine ? Color.accentColor.opacity(0.18) : Color(.tertiarySystemFill))
                        )
                        .overlay(
                            Capsule().strokeBorder(g.mine ? Color.accentColor : Color.clear, lineWidth: 1)
                        )
                        .frame(minWidth: PizziniStyle.target, minHeight: PizziniStyle.target)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(
                        g.mine
                            ? String(localized: "\(g.emoji), \(g.count), including you. Double tap to remove your reaction.", comment: "VoiceOver label of a reaction under a message that includes the user's own reaction. Placeholders: emoji, number of people")
                            : String(localized: "\(g.emoji), \(g.count). Double tap to react the same way.", comment: "VoiceOver label of a reaction under a message. Placeholders: emoji, number of people")
                    )
                }
            }
        }
    }
}

// MARK: - Context menu

/// Everything a row needs to offer message actions. Nil closures hide
/// the matching menu item.
struct MessageRowActions {
    /// A delete for everyone that I sent is still waiting for its acknowledgement.
    var deleteUnconfirmed = false
    var onReply: (() -> Void)?
    var onReact: ((String?) -> Void)?
    var onEdit: (() -> Void)?
    var onDeleteForEveryone: (() -> Void)?
    var onDeleteForMe: (() -> Void)?
}

enum QuickReactions {
    static let emoji = ["👍", "❤️", "😂", "😮", "😢", "🙏"]
    static let more = [
        "🔥", "🎉", "👏", "🙌", "💯", "✅", "👀", "🤔",
        "😍", "😅", "🥹", "😡", "👎", "💔", "🤝", "🫡",
        "😊", "😎", "🤣", "😭", "🥳", "😴", "🤷", "🙈",
        "💪", "🌟", "☕️", "🍕", "🎶", "🌈", "⚡️", "🫶",
    ]
}

struct MessageContextMenu: ViewModifier {
    let row: PersistedMessage
    let actions: MessageRowActions?

    @State private var showMoreEmoji = false
    @State private var confirmDeleteForEveryone = false

    private var myReaction: String? { row.reactions.visible.first(where: \.isMine)?.emoji }
    private var isDeleted: Bool { row.deletedAt != nil }
    private var canEdit: Bool {
        MessageActionRules.canEditOrDeleteOwn(row, now: Date())
            && (row.kind == .whisper || row.kind == .preKey) && row.attachment == nil
    }
    private var canDeleteForEveryone: Bool {
        MessageActionRules.canEditOrDeleteOwn(row, now: Date())
    }

    @ViewBuilder
    func body(content: Content) -> some View {
        if let actions, row.kind != .system {
            content
                .contextMenu {
                    if !isDeleted {
                        if let onReply = actions.onReply {
                            Button(action: onReply) {
                                Label("Reply", systemImage: "arrowshape.turn.up.left")
                            }
                        }
                        if let onReact = actions.onReact {
                            Menu {
                                ForEach(QuickReactions.emoji, id: \.self) { e in
                                    Button(e) { onReact(myReaction == e ? nil : e) }
                                }
                                Button("More emoji") { showMoreEmoji = true }
                            } label: {
                                Label("React", systemImage: "face.smiling")
                            }
                        }
                        if canEdit, let onEdit = actions.onEdit {
                            Button(action: onEdit) {
                                Label("Edit", systemImage: "pencil")
                            }
                        }
                    }
                    if !isDeleted, canDeleteForEveryone, actions.onDeleteForEveryone != nil {
                        Button(role: .destructive) {
                            confirmDeleteForEveryone = true
                        } label: {
                            Label("Delete for everyone", systemImage: "trash")
                        }
                    }
                    if let onDeleteForMe = actions.onDeleteForMe {
                        Button(role: .destructive, action: onDeleteForMe) {
                            Label("Delete for me", systemImage: "trash.slash")
                        }
                    }
                }
                .sheet(isPresented: $showMoreEmoji) {
                    EmojiGridSheet(selected: myReaction) { emoji in
                        showMoreEmoji = false
                        actions.onReact?(emoji)
                    }
                    .presentationDetents([.medium])
                }
                .confirmationDialog(
                    "Delete this message for everyone?",
                    isPresented: $confirmDeleteForEveryone,
                    titleVisibility: .visible,
                ) {
                    Button("Delete for everyone", role: .destructive) {
                        actions.onDeleteForEveryone?()
                    }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text(verbatim: String(localized: "It is replaced by a note that it was deleted. The other person may already have read or copied it, and a contact with an older version of Pizzini may keep seeing it.", comment: "Explanation in the confirmation dialog for deleting a message for everyone"))
                }
                .modifier(MessageAccessibilityActions(row: row, actions: actions, canEdit: canEdit, canDeleteForEveryone: canDeleteForEveryone, confirm: $confirmDeleteForEveryone))
        } else {
            content
        }
    }
}

/// VoiceOver reaches the same actions through the actions rotor.
private struct MessageAccessibilityActions: ViewModifier {
    let row: PersistedMessage
    let actions: MessageRowActions
    let canEdit: Bool
    let canDeleteForEveryone: Bool
    @Binding var confirm: Bool

    func body(content: Content) -> some View {
        content
            .accessibilityAction(named: Text("Reply")) { actions.onReply?() }
            .accessibilityAction(named: Text("React with thumbs up")) { actions.onReact?("👍") }
            .accessibilityAction(named: Text("React with heart")) { actions.onReact?("❤️") }
            .accessibilityAction(named: Text("Edit")) { if canEdit { actions.onEdit?() } }
            .accessibilityAction(named: Text("Delete for everyone")) { if canDeleteForEveryone { confirm = true } }
            .accessibilityAction(named: Text("Delete for me")) { actions.onDeleteForMe?() }
    }
}

extension View {
    func messageContextMenu(row: PersistedMessage, actions: MessageRowActions?) -> some View {
        modifier(MessageContextMenu(row: row, actions: actions))
    }
}

struct EmojiGridSheet: View {
    @ScaledMetric(relativeTo: .largeTitle) private var cellSize: CGFloat = 48
    let selected: String?
    let onPick: (String?) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                let side = max(PizziniStyle.target, cellSize)
                LazyVGrid(columns: [GridItem(.adaptive(minimum: side), spacing: PizziniStyle.small)], spacing: PizziniStyle.small) {
                    ForEach(QuickReactions.more, id: \.self) { e in
                        Button {
                            onPick(selected == e ? nil : e)
                        } label: {
                            Text(e)
                                .font(.largeTitle)
                                .frame(maxWidth: .infinity, minHeight: side)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(selected == e ? Color.accentColor.opacity(0.2) : Color(.tertiarySystemFill))
                                )
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(e)
                    }
                }
                .padding()
            }
            .navigationTitle("React")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }
}

// MARK: - Composer banner (reply / edit)

struct ComposerBanner: Equatable {
    enum Kind: Equatable { case reply, edit }
    let kind: Kind
    let title: String
    let preview: String
}

struct ComposerBannerView: View {
    let banner: ComposerBanner
    let onCancel: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: banner.kind == .reply ? "arrowshape.turn.up.left" : "pencil")
                .foregroundStyle(Color.accentColor)
            VStack(alignment: .leading, spacing: 1) {
                Text(banner.title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
                Text(banner.preview)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            Button(action: onCancel) {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.secondary)
                    .frame(width: PizziniStyle.target, height: PizziniStyle.target)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(
                banner.kind == .reply
                    ? String(localized: "Cancel reply", comment: "VoiceOver label of the button that closes the reply banner above the message field")
                    : String(localized: "Cancel editing", comment: "VoiceOver label of the button that closes the edit banner above the message field")
            )
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .background(Color(.secondarySystemBackground))
        .accessibilityElement(children: .contain)
    }
}
