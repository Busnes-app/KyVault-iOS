import CryptoKit
import Foundation

/// The copy of the vault for use without a connection: the server's answer as it came, where every item is already
/// encrypted, sealed again as a whole because it also names folders, organisations and dates.
/// In front stands the name of the key that opens it.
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

        /// Takes over the server's answer to a change. The revision stays, so the next sync still asks for everything.
        public mutating func replace(with answer: Data) throws {
            var all = try JSON(parsing: sync)
            let cipher = try JSON(parsing: answer)
            guard let id = cipher["id"]?.string, var ciphers = all["ciphers"]?.array else { throw CryptoError.malformed }
            ciphers.removeAll { $0["id"]?.string == id }
            all["ciphers"] = .array(ciphers + [cipher])
            sync = all.data
        }
    }

    private static let label = Data("krotri-vault/cache/v1".utf8)
    private static let idLength = 16
    private let file: URL

    public init(directory: URL) { file = directory.appending(path: "vault.sealed") }

    /// The new copy takes the place of the old one in one step, as the last one that can fail.
    public func save(_ content: Content, key: StoredKey) throws {
        do {
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            let id = Self.bytes(key.id)
            let box = try AES.GCM.seal(try encoder.encode(content), using: Self.key(key.key), authenticating: Self.label + id)
            var options: Data.WritingOptions = []
            #if os(iOS)
            options.insert(.completeFileProtection)
            #endif
            var next = file.appendingPathExtension("next")
            try (id + box.combined!).write(to: next, options: options)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try next.setResourceValues(values)
            guard rename(next.path(percentEncoded: false), file.path(percentEncoded: false)) == 0
            else { throw VaultError.storage }
        } catch { throw VaultError.storage }
    }

    /// Which key opens the copy. Nil when there is none; throws when the phone can't say.
    public func keyID() throws -> UUID? {
        do {
            let data = try Data(contentsOf: file, options: .mappedIfSafe).prefix(Self.idLength)
            guard data.count == Self.idLength else { return nil }
            return data.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
        } catch CocoaError.fileReadNoSuchFile { return nil } catch { throw VaultError.storage }
    }

    /// Nil when there is none, or it belongs to another key.
    public func load(key: StoredKey) -> Content? {
        guard let data = try? Data(contentsOf: file), data.prefix(Self.idLength) == Self.bytes(key.id),
              let box = try? AES.GCM.SealedBox(combined: data.dropFirst(Self.idLength)),
              let plain = try? AES.GCM.open(box, using: Self.key(key.key), authenticating: Self.label + Self.bytes(key.id))
        else { return nil }
        return try? PropertyListDecoder().decode(Content.self, from: plain)
    }

    public func erase() {
        try? FileManager.default.removeItem(at: file)
        try? FileManager.default.removeItem(at: file.appendingPathExtension("next"))
    }

    private static func bytes(_ id: UUID) -> Data { withUnsafeBytes(of: id.uuid) { Data($0) } }

    private static func key(_ userKey: VaultKey) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: userKey.encoded), salt: Data(), info: label, outputByteCount: 32
        )
    }
}
