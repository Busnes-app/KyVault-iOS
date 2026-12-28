import CryptoKit
import Foundation

/// The six digits a website asks for beside the password (RFC 6238). Reads a bare key, an `otpauth://` link and
/// Steam's `steam://` keys, whose codes are five letters.
public struct OneTimeCode: Equatable, Sendable {
    enum Hash { case sha1, sha256, sha512 }

    let secret: Data
    let hash: Hash
    public let digits: Int
    public let period: Int
    let isSteam: Bool

    public init?(_ text: String) {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        var key = text, hash = Hash.sha1, digits = 6, period = 30, isSteam = false
        if text.lowercased().hasPrefix("steam://") {
            key = String(text.dropFirst("steam://".count))
            (digits, isSteam) = (5, true)
        } else if text.lowercased().hasPrefix("otpauth://") {
            guard let parts = URLComponents(string: text), parts.host?.lowercased() == "totp" else { return nil }
            func value(_ name: String) -> String? {
                parts.queryItems?.first { $0.name.lowercased() == name }?.value
            }
            guard let secret = value("secret") else { return nil }
            key = secret
            switch value("algorithm")?.uppercased() ?? "SHA1" {
            case "SHA1": hash = .sha1
            case "SHA256": hash = .sha256
            case "SHA512": hash = .sha512
            default: return nil
            }
            if let text = value("digits") {
                guard let number = Int(text), (5...10).contains(number) else { return nil }
                digits = number
            }
            if let text = value("period") {
                guard let number = Int(text), (1...3600).contains(number) else { return nil }
                period = number
            }
        }
        guard let secret = Data(base32: key), !secret.isEmpty else { return nil }
        (self.secret, self.hash, self.digits, self.period, self.isSteam) = (secret, hash, digits, period, isSteam)
    }

    public func code(at date: Date = .now) -> String {
        let counter = UInt64(max(0, date.timeIntervalSince1970)) / UInt64(period)
        let message = withUnsafeBytes(of: counter.bigEndian) { Data($0) }, key = SymmetricKey(data: secret)
        let mac: [UInt8] = switch hash {
        case .sha1: Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        case .sha256: Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case .sha512: Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        }
        let offset = Int(mac[mac.count - 1] & 0x0f)
        var value = mac[offset..<offset + 4].reduce(UInt64(0)) { $0 << 8 | UInt64($1) } & 0x7fff_ffff
        if isSteam {
            let letters = Array("23456789BCDFGHJKMNPQRTVWXY")
            return String((0..<digits).map { _ in
                defer { value /= UInt64(letters.count) }
                return letters[Int(value % UInt64(letters.count))]
            })
        }
        let modulus = (0..<digits).reduce(UInt64(1)) { product, _ in product * 10 }
        let text = String(value % modulus)
        return String(repeating: "0", count: max(0, digits - text.count)) + text
    }

    public func secondsLeft(at date: Date = .now) -> Int {
        period - Int(max(0, date.timeIntervalSince1970)) % period
    }

    /// `123456` as `123 456`.
    public static func grouped(_ code: String) -> String {
        guard code.count >= 6, code.allSatisfy(\.isNumber) else { return code }
        let middle = code.index(code.startIndex, offsetBy: (code.count + 1) / 2)
        return code[..<middle] + " " + code[middle...]
    }
}

extension Data {
    /// RFC 4648 base32 in either case; spaces, dashes and padding are ignored, as people type them.
    init?(base32 text: String) {
        var bytes: [UInt8] = [], buffer: UInt32 = 0, bits = 0
        for byte in text.uppercased().utf8 {
            let value: UInt32
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"): value = UInt32(byte - UInt8(ascii: "A"))
            case UInt8(ascii: "2")...UInt8(ascii: "7"): value = UInt32(byte - UInt8(ascii: "2")) + 26
            case UInt8(ascii: " "), UInt8(ascii: "-"), UInt8(ascii: "="): continue
            default: return nil
            }
            buffer = buffer << 5 | value
            bits += 5
            if bits >= 8 {
                bits -= 8
                bytes.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
                buffer &= (1 << UInt32(bits)) - 1
            }
        }
        self.init(bytes)
    }
}
