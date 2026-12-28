import CryptoKit
import Foundation

/// The copy of the vault for use without a connection: the server's answer as it came, where every item is already
/// encrypted, sealed again as a whole because it also names folders, organisations and dates.
public struct VaultCache: Sendable {
    public struct Content: Codable, Equatable, Sendable {
        public var sync: Data
        public var revision: Int64
        public var date: Date

        public init(sync: Data, revision: Int64, date: Date = .now) {
            self.sync = sync
            self.revision = revision
            self.date = date
        }
    }

    private static let label = Data("krotri-vault/cache/v1".utf8)
    private let file: URL

    public init(directory: URL) { file = directory.appending(path: "vault.sealed") }

    public func save(_ content: Content, userKey: VaultKey) throws {
        do {
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            let box = try AES.GCM.seal(try encoder.encode(content), using: Self.key(userKey), authenticating: Self.label)
            var options: Data.WritingOptions = .atomic
            #if os(iOS)
            options.insert(.completeFileProtection)
            #endif
            try box.combined!.write(to: file, options: options)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var file = file
            try file.setResourceValues(values)
        } catch { throw VaultError.storage }
    }

    /// Nil when there is none, or it belongs to another key.
    public func load(userKey: VaultKey) -> Content? {
        guard let data = try? Data(contentsOf: file), let box = try? AES.GCM.SealedBox(combined: data),
              let plain = try? AES.GCM.open(box, using: Self.key(userKey), authenticating: Self.label)
        else { return nil }
        return try? PropertyListDecoder().decode(Content.self, from: plain)
    }

    public func erase() { try? FileManager.default.removeItem(at: file) }

    private static func key(_ userKey: VaultKey) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: userKey.encoded), salt: Data(), info: label, outputByteCount: 32
        )
    }
}
