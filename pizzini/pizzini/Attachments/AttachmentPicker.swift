import SwiftUI
#if os(iOS)
import PhotosUI
#endif
import UniformTypeIdentifiers
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// The content types the "File" attach action offers. One list for the iOS
/// document picker and the Mac open panel, so the two cannot drift.
enum AttachmentPickerTypes {
    /// Curated allowlist — we present the picker with these top-level
    /// UTTypes and rely on the system's content-type matching to fan
    /// out (e.g. `.image` matches HEIC + JPEG + PNG).
    ///
    /// Excluded by design:
    ///   - `.mobileconfig` (UTType("com.apple.mobileconfig")) — installs
    ///     iOS configuration profiles when tapped.
    ///   - `.shortcut` (UTType("com.apple.shortcut")) — runs in
    ///     Shortcuts.
    ///   - `.svg` (UTType.svg) — Quick Look opens via WebKit which can
    ///     execute inline scripts.
    ///
    /// **`.data` is deliberately NOT in this list.** `UTType.data` is
    /// the root of the data hierarchy — `.svg`, `.mobileconfig`, and
    /// `.shortcut` all conform to it. Including `.data` would surface
    /// those types in the picker (the runtime
    /// `isBlockedAtSend` check would catch them at send, but the
    /// picker should refuse to show them in the first place so the
    /// user isn't lured into tapping a file they then can't send).
    /// Users who need to attach an exotic file type missing from this
    /// allowlist can convert to one of the supported types — Pizzini
    /// doesn't want to be a transport for arbitrary opaque blobs.
    static let documents: [UTType] = {
        var types: [UTType] = [
            .image, .movie, .audio,
            .pdf,
            .plainText, .text, .sourceCode, .json, .xml, .commaSeparatedText,
            .archive, .zip, .gzip,
            // Office. UTType has no built-in for Office types, but we
            // accept them via dynamic identifiers. Fall back to
            // `.content` (not `.data`) if the dynamic UTType lookup
            // fails — `.content` is narrower than `.data` and doesn't
            // pull in `.svg` / `.mobileconfig` / `.shortcut`.
            UTType("com.microsoft.word.doc") ?? .content,
            UTType("org.openxmlformats.wordprocessingml.document") ?? .content,
            UTType("com.microsoft.excel.xls") ?? .content,
            UTType("org.openxmlformats.spreadsheetml.sheet") ?? .content,
            UTType("com.microsoft.powerpoint.ppt") ?? .content,
            UTType("org.openxmlformats.presentationml.presentation") ?? .content,
        ]
        // De-dup.
        var seen = Set<String>()
        types = types.filter { seen.insert($0.identifier).inserted }
        return types
    }()

    /// "Photo or video" on a Mac: there is no PHPicker, the open panel's
    /// Media section serves the Photos library.
    static let photoOrVideo: [UTType] = [.image, .movie]
}

#if os(iOS)
/// SwiftUI sheet wrapping `PHPickerViewController` for the
/// "Photo or video" branch of the attach action sheet.
///
/// Why PHPicker rather than reaching into PHPhotoLibrary directly:
///   1. No `NSPhotoLibraryUsageDescription` entitlement required —
///      PHPicker is system-mediated, the app never sees the library
///      index, only the bytes for what the user picks.
///   2. The user can't accidentally grant Pizzini "all photos" access
///      via OS prompt drift; PHPicker's per-pick mediation means we
///      get exactly what was selected, no ambient capability.
///   3. Lockdown Mode safe — PHPicker continues working.
struct PhotoVideoPicker: UIViewControllerRepresentable {
    let onPick: (URL, String) -> Void
    let onCancel: () -> Void

    func makeUIViewController(context: Context) -> PHPickerViewController {
        var config = PHPickerConfiguration(photoLibrary: .shared())
        config.selectionLimit = 1
        config.filter = .any(of: [.images, .videos])
        // Originals only — `.compatible` would force a transcode that
        // could re-introduce metadata via the resave path.
        config.preferredAssetRepresentationMode = .current
        let vc = PHPickerViewController(configuration: config)
        vc.delegate = context.coordinator
        return vc
    }

    func updateUIViewController(_ uiViewController: PHPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    final class Coordinator: NSObject, PHPickerViewControllerDelegate {
        let parent: PhotoVideoPicker
        init(_ parent: PhotoVideoPicker) { self.parent = parent }

        func picker(_ picker: PHPickerViewController, didFinishPicking results: [PHPickerResult]) {
            guard let first = results.first else {
                parent.onCancel()
                return
            }
            let provider = first.itemProvider
            let suggestedName = first.itemProvider.suggestedName

            // PHPicker advertises multiple type identifiers per asset.
            // For Live Photos / iOS' .pvt-bundled assets the FIRST
            // identifier is `com.apple.live-photo-bundle`, which is a
            // *directory* on disk — `loadFileRepresentation` returns a
            // URL pointing at a directory, and `FileManager.copyItem`
            // fails with NSPOSIXErrorDomain 21 "Is a directory".
            //
            // Fix: rank concrete image/movie types ahead of bundle
            // types, then ask for the *data* representation rather
            // than the file representation — `loadDataRepresentation`
            // gives us a Data blob even when the underlying asset is
            // a bundle, and we write it to our own tmp under the
            // sanitized filename.
            let typeIds = provider.registeredTypeIdentifiers
            let preferredOrder: [String] = [
                "public.heic", "public.heif",
                "public.jpeg", "public.png", "public.tiff", "public.webp",
                "com.apple.quicktime-movie", "public.mpeg-4",
                "public.movie", "public.image",
            ]
            let utype = preferredOrder.first(where: { typeIds.contains($0) })
                ?? typeIds.filter { !$0.contains("bundle") }.first
                ?? typeIds.first
            guard let utype else {
                parent.onCancel()
                return
            }
            provider.loadDataRepresentation(forTypeIdentifier: utype) { [weak self] data, error in
                guard let self else { return }
                if let error {
                    pzLog("[pizzini] PHPicker loadDataRepresentation error: \(error)")
                    DispatchQueue.main.async { self.parent.onCancel() }
                    return
                }
                guard let data else {
                    DispatchQueue.main.async { self.parent.onCancel() }
                    return
                }
                // Build a sensible filename. PHPicker's `suggestedName`
                // is the asset's PHAsset filename minus the extension,
                // e.g. "IMG_4955" for `IMG_4955.HEIC`. We tack on the
                // preferred extension for the resolved UTType.
                let ext = UTType(utype)?.preferredFilenameExtension ?? "bin"
                let stem = (suggestedName?.isEmpty == false) ? suggestedName! : "photo"
                let safeName = FilenameSanitizer.sanitize("\(stem).\(ext)")
                let tmp: URL
                do {
                    tmp = try AttachmentStaging.makeURL(prefix: "pick", filename: safeName)
                } catch {
                    pzLog("[pizzini] PHPicker staging failed: \(error)")
                    DispatchQueue.main.async { self.parent.onCancel() }
                    return
                }
                do {
                    try data.write(to: tmp, options: [.atomic, .completeFileProtection])
                } catch {
                    pzLog("[pizzini] PHPicker tmp write failed: \(error)")
                    AttachmentStaging.remove(tmp)
                    DispatchQueue.main.async { self.parent.onCancel() }
                    return
                }
                DispatchQueue.main.async {
                    self.parent.onPick(tmp, safeName)
                }
            }
        }
    }
}

/// SwiftUI sheet wrapping `UIDocumentPickerViewController` for the
/// "File" branch.
///
/// `UTType` allowlist excludes Tier-5 iOS-execute types
/// (`.mobileconfig`, `.shortcut`, `.svg`) at the picker level — a
/// runtime check would let a determined user race past the confirmation
/// dialog. Blocking at the picker means those types never appear in
/// the file browser.
struct DocumentPicker: UIViewControllerRepresentable {
    let onPick: (URL, String) -> Void
    let onCancel: () -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let vc = UIDocumentPickerViewController(forOpeningContentTypes: AttachmentPickerTypes.documents)
        vc.allowsMultipleSelection = false
        vc.delegate = context.coordinator
        // Default mode opens content; bytes copy to a system temp on
        // selection. We then re-copy to our own temp in the coordinator
        // so the security-scoped URL doesn't expire while the user
        // composes the caption.
        return vc
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(self) }


    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let parent: DocumentPicker
        init(_ parent: DocumentPicker) { self.parent = parent }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            parent.onCancel()
        }

        func documentPicker(
            _ controller: UIDocumentPickerViewController,
            didPickDocumentsAt urls: [URL]
        ) {
            guard let url = urls.first else {
                parent.onCancel()
                return
            }
            // Security-scoped resource — must `startAccessing`
            // before we can read it, must `stopAccessing` after.
            let needsScope = url.startAccessingSecurityScopedResource()
            defer { if needsScope { url.stopAccessingSecurityScopedResource() } }

            let safeName = FilenameSanitizer.sanitize(url.lastPathComponent)
            let tmp: URL
            do {
                tmp = try AttachmentStaging.makeURL(prefix: "doc", filename: safeName)
                try FileManager.default.copyItem(at: url, to: tmp)
                AttachmentStaging.protect(tmp)
            } catch {
                pzLog("[pizzini] DocumentPicker copy failed: \(error)")
                parent.onCancel()
                return
            }
            parent.onPick(tmp, safeName)
        }
    }
}
#endif

/// Presents the attach pickers: the PHPicker and document picker sheets on
/// iOS, one open panel (`fileImporter`) on macOS. The call sites only flip
/// the two flags and receive the finished draft.
extension View {
    func attachmentPickers(
        showPhoto: Binding<Bool>,
        showDocument: Binding<Bool>,
        onDraft: @escaping (AttachmentDraft) -> Void
    ) -> some View {
        #if os(iOS)
        self
            .sheet(isPresented: showPhoto) {
                PhotoVideoPicker(
                    onPick: { url, name in
                        showPhoto.wrappedValue = false
                        if let d = AttachmentDraft(url: url, filename: name) { onDraft(d) }
                    },
                    onCancel: { showPhoto.wrappedValue = false },
                )
            }
            .sheet(isPresented: showDocument) {
                DocumentPicker(
                    onPick: { url, name in
                        showDocument.wrappedValue = false
                        if let d = AttachmentDraft(url: url, filename: name) { onDraft(d) }
                    },
                    onCancel: { showDocument.wrappedValue = false },
                )
            }
        #else
        self.modifier(MacAttachmentPickers(showPhoto: showPhoto, showDocument: showDocument, onDraft: onDraft))
        #endif
    }
}

#if os(macOS)
/// One `fileImporter` serving both attach actions. (Two importers on one
/// view do not both work in SwiftUI; the flags pick the type list.) The
/// chosen file is copied into the app's own temporary folder under the
/// sanitised name before the security scope ends, exactly as the iOS
/// document picker does, so the draft stays readable while the user types
/// a caption.
private struct MacAttachmentPickers: ViewModifier {
    @Binding var showPhoto: Bool
    @Binding var showDocument: Bool
    let onDraft: (AttachmentDraft) -> Void
    @State private var presented = false

    func body(content: Content) -> some View {
        content
            .onChange(of: showPhoto) { _, on in if on { presented = true } }
            .onChange(of: showDocument) { _, on in if on { presented = true } }
            // Drag and drop: a file dropped on the chat becomes the draft,
            // through the same copy, name sanitising and type checks as a
            // file chosen in the panel.
            .dropDestination(for: URL.self) { urls, _ in
                guard let url = urls.first, url.isFileURL else { return false }
                return adopt(url)
            }
            .fileImporter(
                isPresented: $presented,
                allowedContentTypes: showPhoto ? AttachmentPickerTypes.photoOrVideo : AttachmentPickerTypes.documents,
                allowsMultipleSelection: false
            ) { result in
                showPhoto = false
                showDocument = false
                guard case .success(let urls) = result, let url = urls.first else { return }
                _ = adopt(url)
            }
    }

    /// Copies a file the user picked or dropped into the app's temporary
    /// folder under its sanitised name and hands the draft on.
    private func adopt(_ url: URL) -> Bool {
        let needsScope = url.startAccessingSecurityScopedResource()
        defer { if needsScope { url.stopAccessingSecurityScopedResource() } }
        let safeName = FilenameSanitizer.sanitize(url.lastPathComponent)
        let tmp: URL
        do {
            tmp = try AttachmentStaging.makeURL(prefix: "doc", filename: safeName)
            try FileManager.default.copyItem(at: url, to: tmp)
            AttachmentStaging.protect(tmp)
        } catch {
            pzLog("[pizzini] attachment copy failed: \(error)")
            return false
        }
        guard let d = AttachmentDraft(url: tmp, filename: safeName) else { return false }
        onDraft(d)
        return true
    }
}
#endif

/// Pre-send composer state. Pizzini deliberately does NOT show an
/// image preview — Pegasus 2021 was a zero-click iMessage exploit via
/// image parsing. A filename + tier badge gives the user enough to
/// confirm "yes, this is the file I wanted to attach" without inviting
/// the parser surface.
struct AttachmentDraft: Equatable, Identifiable {
    let id = UUID()
    let url: URL
    let filename: String
    let byteSize: UInt64
    let tier: AttachmentTier

    init?(url: URL, filename: String) {
        self.url = url
        self.filename = filename
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        self.byteSize = attrs.flatMap { $0[.size] as? UInt64 } ?? 0
        self.tier = AttachmentTierClassifier.tier(forFilename: filename)
    }

    var displaySize: String {
        let bcf = ByteCountFormatter()
        bcf.allowedUnits = [.useKB, .useMB, .useGB]
        bcf.countStyle = .file
        return bcf.string(fromByteCount: Int64(byteSize))
    }
}
