import CommonCrypto
import CryptoKit
import Foundation

/// The ciphers of the newer format. Both take a 32-byte key and a 24-byte nonce and add a 16-byte tag.
public enum CoseAlgorithm: Int64, Sendable {
    case xChaCha20Poly1305 = -70000
    case xAES256GCM = -70010

    static let nonceBytes = 24

    func seal(_ plain: Data, key: Data, nonce: Data, aad: Data) throws -> Data {
        switch self {
        case .xChaCha20Poly1305: try XChaCha20Poly1305.seal(plain, key: key, nonce: nonce, aad: aad)
        case .xAES256GCM: try XAES256GCM.seal(plain, key: key, nonce: nonce, aad: aad)
        }
    }

    func open(_ sealed: Data, key: Data, nonce: Data, aad: Data) throws -> Data {
        switch self {
        case .xChaCha20Poly1305: try XChaCha20Poly1305.open(sealed, key: key, nonce: nonce, aad: aad)
        case .xAES256GCM: try XAES256GCM.open(sealed, key: key, nonce: nonce, aad: aad)
        }
    }
}

/// A symmetric vault key in one of the two formats accounts use.
public enum VaultKey: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// 32 bytes AES-256-CBC and 32 bytes HMAC-SHA256.
    case aesHmac(encryption: Data, mac: Data)
    /// A 32-byte COSE key, the format of newer accounts.
    case cose(CoseAlgorithm, id: Data, key: Data)

    public var description: String { "VaultKey(redacted)" }
    public var debugDescription: String { description }

    /// Reads the 64 plain bytes, or a padded COSE key. The padding is what tells them apart: it is never 64 bytes long.
    public init(encoded: Data) throws {
        if encoded.count == 64 {
            self = .aesHmac(encryption: Data(encoded.prefix(32)), mac: Data(encoded.suffix(32)))
            return
        }
        guard encoded.count > 64 else { throw CryptoError.unsupported }
        let cose = try CBOR(decoding: try encoded.unpadded())
        guard cose[.int(1)]?.int == 4, let algorithm = cose[.int(3)]?.int.flatMap(CoseAlgorithm.init),
              let id = cose[.int(2)]?.bytes, id.count == 16,
              let key = cose[.int(-1)]?.bytes, key.count == 32
        else { throw CryptoError.unsupported }
        self = .cose(algorithm, id: id, key: key)
    }

    public var encoded: Data {
        switch self {
        case .aesHmac(let encryption, let mac): return encryption + mac
        case .cose(let algorithm, let id, let key):
            let cose = CBOR.map([
                (.int(1), .int(4)), (.int(2), .bytes(id)), (.int(3), .int(algorithm.rawValue)),
                (.int(4), .array([.int(3), .int(4), .int(5), .int(6)])), (.int(-1), .bytes(key)),
            ]).encoded
            return cose.count < 64 ? cose + Data(repeating: UInt8(65 - cose.count), count: 65 - cose.count)
                : cose + Data([1])
        }
    }

    /// 32 lowercase hex characters, for the formats that name their key.
    public var id: String? {
        if case .cose(_, let id, _) = self { id.hex } else { nil }
    }

    /// A new key for one item.
    static func newItemKey() throws -> VaultKey {
        .aesHmac(encryption: try .random(32), mac: try .random(32))
    }
}

/// AES-256-CBC with PKCS#7 padding. Only `EncString` uses it, after or before the HMAC.
enum AESCBC {
    static func encrypt(_ plain: Data, key: Data, iv: Data) throws -> Data {
        try run(CCOperation(kCCEncrypt), plain, key, iv)
    }

    static func decrypt(_ sealed: Data, key: Data, iv: Data) throws -> Data {
        try run(CCOperation(kCCDecrypt), sealed, key, iv)
    }

    private static func run(_ operation: CCOperation, _ input: Data, _ key: Data, _ iv: Data) throws -> Data {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else { throw CryptoError.malformed }
        var output = Data(count: input.count + kCCBlockSizeAES128)
        let capacity = output.count
        var written = 0
        let status = output.withUnsafeMutableBytes { out in
            input.withUnsafeBytes { source in
                key.withUnsafeBytes { key in
                    iv.withUnsafeBytes { iv in
                        CCCrypt(
                            operation, CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                            key.baseAddress, key.count, iv.baseAddress, source.baseAddress, source.count,
                            out.baseAddress, capacity, &written
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.wrongKey }
        return output.prefix(written)
    }
}
