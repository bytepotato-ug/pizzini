import Foundation

extension AttachmentSandbox {
    /// Stores the sender's own copy of an outgoing attachment, sealed like a
    /// received file, so the row can offer Preview and Save to Files after the
    /// send. Returns the path relative to the sandbox root that the chat row
    /// keeps, or nil when the copy could not be made. That is not fatal for
    /// the send: the row just has no bytes on this side. There is no
    /// plaintext fallback.
    nonisolated static func storeOutboundCopy(attachmentId: Data, safeName: String, bytes: Data) -> String? {
        guard let dir = try? outboundDirectory(forAttachmentId: attachmentId),
              let root = try? root()
        else { return nil }
        let url = dir.appending(path: safeName, directoryHint: .notDirectory)
        do {
            try SealedFile.write(bytes, to: url)
        } catch {
            pzLog("[pizzini] outbound sandbox write failed: \(error)")
            return nil
        }
        let rootPath = root.path.hasSuffix("/") ? root.path : root.path + "/"
        return url.path.hasPrefix(rootPath)
            ? String(url.path.dropFirst(rootPath.count))
            : nil
    }
}
