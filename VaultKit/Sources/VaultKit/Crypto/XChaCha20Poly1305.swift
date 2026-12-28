import CryptoKit
import Foundation

/// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha): HChaCha20 turns the key and the first 16 nonce bytes into a key of
/// its own for CryptoKit's ChaCha20-Poly1305.
enum XChaCha20Poly1305 {
    static let nonceBytes = 24
    private static let tagBytes = 16

    /// Ciphertext followed by the tag.
    static func seal(_ plain: Data, key: Data, nonce: Data, aad: Data) throws -> Data {
        let box = try ChaChaPoly.seal(plain, using: subkey(key, nonce), nonce: inner(nonce), authenticating: aad)
        return box.ciphertext + box.tag
    }

    static func open(_ sealed: Data, key: Data, nonce: Data, aad: Data) throws -> Data {
        guard sealed.count >= tagBytes else { throw CryptoError.malformed }
        let box = try ChaChaPoly.SealedBox(
            nonce: inner(nonce), ciphertext: sealed.dropLast(tagBytes), tag: sealed.suffix(tagBytes)
        )
        do {
            return try ChaChaPoly.open(box, using: subkey(key, nonce), authenticating: aad)
        } catch {
            throw CryptoError.wrongKey
        }
    }

    private static func inner(_ nonce: Data) throws -> ChaChaPoly.Nonce {
        try ChaChaPoly.Nonce(data: Data(count: 4) + nonce.suffix(8))
    }

    private static func subkey(_ key: Data, _ nonce: Data) throws -> SymmetricKey {
        guard key.count == 32, nonce.count == nonceBytes else { throw CryptoError.malformed }
        return SymmetricKey(data: hChaCha20(key: key, nonce: nonce.prefix(16)))
    }

    static func hChaCha20(key: Data, nonce: Data) -> Data {
        func words(_ data: Data) -> [UInt32] {
            let bytes = [UInt8](data)
            return stride(from: 0, to: bytes.count, by: 4).map {
                UInt32(bytes[$0]) | UInt32(bytes[$0 + 1]) << 8 | UInt32(bytes[$0 + 2]) << 16 | UInt32(bytes[$0 + 3]) << 24
            }
        }
        var s: [UInt32] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574] + words(key) + words(nonce)
        func rotate(_ value: UInt32, _ by: UInt32) -> UInt32 { value << by | value >> (32 - by) }
        func quarter(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            s[a] &+= s[b]; s[d] = rotate(s[d] ^ s[a], 16)
            s[c] &+= s[d]; s[b] = rotate(s[b] ^ s[c], 12)
            s[a] &+= s[b]; s[d] = rotate(s[d] ^ s[a], 8)
            s[c] &+= s[d]; s[b] = rotate(s[b] ^ s[c], 7)
        }
        for _ in 0..<10 {
            quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15)
            quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14)
        }
        return (s[0..<4] + s[12..<16]).reduce(into: Data()) { out, word in
            out.append(contentsOf: withUnsafeBytes(of: word.littleEndian, Array.init))
        }
    }
}
