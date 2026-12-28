import VaultKit

extension VaultItem {
    /// A login that may be filled in: readable, in use, and with secrets this person may see.
    var canAutoFill: Bool {
        kind == .login && content != nil && !isDeleted && !isArchived && canSeeSecrets
    }

    func belongs(to site: String) -> Bool {
        canAutoFill && content?.uris.contains { SiteMatch.matches($0, site: site) } == true
    }
}
