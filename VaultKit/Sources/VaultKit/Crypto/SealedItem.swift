import CryptoKit
import Foundation

/// The newer item format: everything but the bookkeeping in one CBOR document, sealed with a key of its own.
///
///     {"format_version":1, "wrapped_cek":"2.…" (under the item key), "envelope":"…" (COSE, AES-256-GCM)}
enum SealedItem {
    private static let contentType = "application/x.bitwarden.cbor-padded"
    private static let aesGCM: Int64 = 3
    private static let block = 256

    struct Wire: Codable {
        var formatVersion: Int
        var wrappedKey: String
        var envelope: String
        enum CodingKeys: String, CodingKey {
            case formatVersion = "format_version", wrappedKey = "wrapped_cek", envelope
        }
    }

    static func open(_ data: String, itemKey: VaultKey) throws -> CBOR {
        guard let wire = try? JSONDecoder().decode(Wire.self, from: Data(data.utf8)) else { throw CryptoError.malformed }
        guard wire.formatVersion == 1 else { throw CryptoError.unsupported }
        let cose = try CBOR(decoding: try contentKeyBytes(wire, itemKey).unpadded())
        guard let envelope = Data(base64Encoded: wire.envelope) else { throw CryptoError.malformed }
        let message = try Cose(envelope)
        guard message.header[.int(1)]?.int == aesGCM, message.header[.int(3)]?.text == contentType,
              cose[.int(3)]?.int == aesGCM, let key = cose[.int(-1)]?.bytes, key.count == 32,
              message.header[.int(4)]?.bytes == cose[.int(2)]?.bytes,
              message.nonce.count == 12, message.sealed.count > 16
        else { throw CryptoError.unsupported }
        let box = try AES.GCM.SealedBox(combined: message.nonce + message.sealed)
        guard let plain = try? AES.GCM.open(
            box, using: SymmetricKey(data: key), authenticating: Cose.aad(message.headerBytes)
        ) else { throw CryptoError.wrongKey }
        return try CBOR(decoding: try plain.unpadded())
    }

    /// Seals an item with a content key made for this version of it.
    static func seal(_ item: CBOR, itemKey: VaultKey) throws -> String {
        let id = try Data.random(16), key = try Data.random(32), nonce = try Data.random(12)
        let cose = CBOR.map([
            (.int(1), .int(4)), (.int(2), .bytes(id)), (.int(3), .int(aesGCM)), (.int(4), .array([.int(4)])),
            (.int(-1), .bytes(key)),
        ]).encoded
        let header = CBOR.map([
            (.int(1), .int(aesGCM)), (.int(3), .text(contentType)), (.int(4), .bytes(id)),
            (.int(-80002), .int(2)), (.int(-80001), .int(1)),
        ]).encoded
        let box = try AES.GCM.seal(
            item.encoded.padded(to: block), using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce),
            authenticating: Cose.aad(header)
        )
        let wire = Wire(
            formatVersion: 1,
            // The padding has to make it longer than 64 bytes, or it would read as an older kind of key.
            wrappedKey: try EncString.encrypt(cose + Data(repeating: UInt8(65 - cose.count), count: 65 - cose.count),
                                              content: .coseKey, key: itemKey),
            envelope: Cose.message(header: header, nonce: nonce, sealed: box.ciphertext + box.tag).base64EncodedString()
        )
        return String(decoding: try JSONEncoder().encode(wire), as: UTF8.self)
    }

    /// The newer format of a server's item; nil for the older one. Anything else is a format this app does not know:
    /// it throws, so that the item is shown as unreadable and never written over.
    static func text(in cipher: JSON, kind: ItemKind) throws -> String? {
        var data = cipher["data"] ?? .null
        if case .string(let text) = data {
            guard let parsed = try? JSON(parsing: Data(text.utf8)), parsed.isObject, parsed["format_version"] == nil
            else { return text }
            data = parsed
        }
        // Some servers repeat the older format's fields here.
        guard data == .null || data.isObject, data["format_version"] == nil,
              cipher["name"]?.string != nil || cipher[kind.field]?.isObject == true
        else { throw CryptoError.unsupported }
        return nil
    }

    static func contentKeyBytes(_ wire: Wire, _ itemKey: VaultKey) throws -> Data {
        try EncString.decrypt(wire.wrappedKey, key: itemKey)
    }
}
