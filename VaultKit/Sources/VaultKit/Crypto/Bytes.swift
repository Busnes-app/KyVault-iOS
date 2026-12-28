import CryptoKit
import Foundation
import Security

public enum CryptoError: Error, Equatable {
    case malformed
    case unsupported
    case wrongKey
    case randomUnavailable
}

extension Data {
    static func random(_ count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw CryptoError.randomUnavailable }
        return data
    }

    init?(base64URL text: String) {
        let standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        self.init(base64Encoded: standard + String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4))
    }

    var base64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    var hex: String { map { String(format: "%02x", $0) }.joined() }

    init(_ key: SymmetricKey) { self = key.withUnsafeBytes { Data($0) } }

    /// PKCS#7-style padding to a multiple of `block`. The V2 formats use it to hide the length of short values.
    func padded(to block: Int) -> Data {
        let count = block - self.count % block
        return self + Data(repeating: UInt8(count), count: count)
    }

    func unpadded() throws -> Data {
        guard let last, last > 0, Int(last) <= count, suffix(Int(last)).allSatisfy({ $0 == last })
        else { throw CryptoError.malformed }
        return Data(dropLast(Int(last)))
    }
}
