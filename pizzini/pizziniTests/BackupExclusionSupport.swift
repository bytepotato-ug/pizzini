import Foundation

/// Whether a file is excluded from backups, read without the system's backup service.
///
/// Setting `isExcludedFromBackup` writes an extended attribute. Reading the property back on macOS can wait without
/// end: on the macOS 26 CI runner (2026-12-26) three tests stood in that read at once, and with them the whole run.
/// So on the Mac only the attribute counts; elsewhere the property or the attribute.
enum BackupExclusion {
    static let attribute = "com.apple.metadata:com_apple_backup_excludeItem"

    static func isSet(_ url: URL) -> Bool {
        if getxattr(url.path, attribute, nil, 0, 0, 0) > 0 { return true }
        #if os(macOS)
        return false
        #else
        var fresh = URL(fileURLWithPath: url.path)
        fresh.removeAllCachedResourceValues()
        return (try? fresh.resourceValues(forKeys: [.isExcludedFromBackupKey]))?.isExcludedFromBackup == true
        #endif
    }
}
