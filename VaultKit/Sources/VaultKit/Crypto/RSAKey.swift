import Foundation
import Security

/// The account's private key. It opens the keys of organisations that share items with the person.
struct RSAKey {
    private let key: SecKey

    /// PKCS#8 DER, as the vault stores it.
    init(pkcs8: Data) throws {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        guard let key = SecKeyCreateWithData(try Self.pkcs1(from: pkcs8) as CFData, attributes as CFDictionary, nil)
        else { throw CryptoError.malformed }
        self.key = key
    }

    /// `4.data`, or the older `6.data|mac`: RSA-OAEP with SHA-1, what every compatible server uses.
    func open(_ sealed: String) throws -> Data {
        let parts = sealed.split(separator: ".", maxSplits: 1)
        guard parts.count == 2, parts[0] == "4" || parts[0] == "6",
              let first = parts[1].split(separator: "|").first, let body = Data(base64Encoded: String(first))
        else { throw CryptoError.unsupported }
        guard let plain = SecKeyCreateDecryptedData(key, .rsaEncryptionOAEPSHA1, body as CFData, nil)
        else { throw CryptoError.wrongKey }
        return plain as Data
    }

    /// The RSAPrivateKey inside PrivateKeyInfo: SEQUENCE { INTEGER, SEQUENCE, OCTET STRING }.
    private static func pkcs1(from pkcs8: Data) throws -> Data {
        var rest = [UInt8](pkcs8)[...]
        func element(_ tag: UInt8, in bytes: inout ArraySlice<UInt8>) throws -> ArraySlice<UInt8> {
            guard bytes.popFirst() == tag, let first = bytes.popFirst() else { throw CryptoError.malformed }
            var length = Int(first)
            if first & 0x80 != 0 {
                let count = Int(first & 0x7f)
                guard (1...4).contains(count), bytes.count >= count else { throw CryptoError.malformed }
                length = bytes.prefix(count).reduce(0) { $0 << 8 | Int($1) }
                bytes = bytes.dropFirst(count)
            }
            guard bytes.count >= length else { throw CryptoError.malformed }
            defer { bytes = bytes.dropFirst(length) }
            return bytes.prefix(length)
        }
        var info = try element(0x30, in: &rest)
        _ = try element(0x02, in: &info)
        _ = try element(0x30, in: &info)
        return Data(try element(0x04, in: &info))
    }
}
