import CryptoKit
import Foundation

/// What a decrypted value is, which the newer format writes into the authenticated header.
enum SealedContent: String {
    case text = "application/x.bitwarden.utf8-padded"
    case bytes = "application/octet-stream"
    case legacyKey = "application/x.bitwarden.legacy-key"
    case pkcs8Key = "application/pkcs8-key"
    case coseKey = "application/cose-key"
}

/// One encrypted value: `2.iv|data|mac` (AES-256-CBC with HMAC-SHA256) or `7.cose` (a COSE message).
/// The unauthenticated types 0 and 1 are refused.
enum EncString {
    private static let coseTextBlock = 32

    static func decrypt(_ text: String, key: VaultKey) throws -> Data {
        let parts = text.split(separator: ".", maxSplits: 1)
        guard parts.count == 2 else { throw CryptoError.malformed }
        switch (parts[0], key) {
        case ("2", .aesHmac(let encryption, let mac)):
            let fields = parts[1].split(separator: "|", omittingEmptySubsequences: false)
                .map { Data(base64Encoded: String($0)) }
            guard fields.count == 3, let iv = fields[0], iv.count == 16, let body = fields[1], let tag = fields[2]
            else { throw CryptoError.malformed }
            guard HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: iv + body, using: SymmetricKey(data: mac))
            else { throw CryptoError.wrongKey }
            return try AESCBC.decrypt(body, key: encryption, iv: iv)
        case ("7", .cose(let algorithm, let id, let secret)):
            guard let data = Data(base64Encoded: String(parts[1])) else { throw CryptoError.malformed }
            return try openCose(data, algorithm: algorithm, id: id, key: secret)
        case ("2", _), ("7", _): throw CryptoError.wrongKey
        default: throw CryptoError.unsupported
        }
    }

    static func decryptText(_ text: String, key: VaultKey) throws -> String {
        guard let value = String(validating: try decrypt(text, key: key), as: UTF8.self) else { throw CryptoError.malformed }
        return value
    }

    static func encrypt(_ text: String, key: VaultKey) throws -> String {
        try encrypt(Data(text.utf8), content: .text, key: key)
    }

    static func encrypt(_ plain: Data, content: SealedContent, key: VaultKey) throws -> String {
        switch key {
        case .aesHmac(let encryption, let mac):
            let iv = try Data.random(16)
            let body = try AESCBC.encrypt(plain, key: encryption, iv: iv)
            let tag = Data(HMAC<SHA256>.authenticationCode(for: iv + body, using: SymmetricKey(data: mac)))
            return "2." + [iv, body, tag].map { $0.base64EncodedString() }.joined(separator: "|")
        case .cose(let algorithm, let id, let secret):
            let header = CBOR.map([
                (.int(1), .int(algorithm.rawValue)), (.int(3), .text(content.rawValue)), (.int(4), .bytes(id)),
            ]).encoded
            let nonce = try Data.random(CoseAlgorithm.nonceBytes)
            let body = content == .text ? plain.padded(to: coseTextBlock) : plain
            let sealed = try algorithm.seal(body, key: secret, nonce: nonce, aad: Cose.aad(header))
            return "7." + Cose.message(header: header, nonce: nonce, sealed: sealed).base64EncodedString()
        }
    }

    private static func openCose(_ data: Data, algorithm: CoseAlgorithm, id: Data, key: Data) throws -> Data {
        let message = try Cose(data)
        if let named = message.header[.int(4)]?.bytes, named != id { throw CryptoError.wrongKey }
        guard message.header[.int(1)]?.int == algorithm.rawValue else { throw CryptoError.unsupported }
        guard message.nonce.count == CoseAlgorithm.nonceBytes else { throw CryptoError.malformed }
        let plain = try algorithm.open(
            message.sealed, key: key, nonce: message.nonce, aad: Cose.aad(message.headerBytes)
        )
        return message.header[.int(3)]?.text == SealedContent.text.rawValue ? try plain.unpadded() : plain
    }
}

/// A COSE_Encrypt0 message (RFC 9052).
struct Cose {
    let headerBytes: Data
    let header: CBOR
    let nonce: Data
    let sealed: Data

    init(_ data: Data) throws {
        var value = try CBOR(decoding: data)
        if case .tagged(16, let inner) = value { value = inner }
        guard let parts = value.array, parts.count == 3, let header = parts[0].bytes,
              let nonce = parts[1][.int(5)]?.bytes, let sealed = parts[2].bytes
        else { throw CryptoError.malformed }
        headerBytes = header
        self.header = try CBOR(decoding: header)
        self.nonce = nonce
        self.sealed = sealed
    }

    static func message(header: Data, nonce: Data, sealed: Data) -> Data {
        CBOR.array([.bytes(header), .map([(.int(5), .bytes(nonce))]), .bytes(sealed)]).encoded
    }

    static func aad(_ header: Data) -> Data {
        CBOR.array([.text("Encrypt0"), .bytes(header), .bytes(Data())]).encoded
    }
}
