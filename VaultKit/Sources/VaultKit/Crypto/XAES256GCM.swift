import CommonCrypto
import CryptoKit
import Foundation

/// XAES-256-GCM (C2SP): AES-256-GCM with a key derived from the first half of a 24-byte nonce.
enum XAES256GCM {
    static let nonceBytes = 24
    private static let tagBytes = 16

    /// Ciphertext followed by the tag.
    static func seal(_ plain: Data, key: Data, nonce: Data, aad: Data) throws -> Data {
        let box = try AES.GCM.seal(
            plain, using: derived(key, nonce), nonce: AES.GCM.Nonce(data: nonce.suffix(12)), authenticating: aad
        )
        return box.ciphertext + box.tag
    }

    static func open(_ sealed: Data, key: Data, nonce: Data, aad: Data) throws -> Data {
        guard sealed.count >= tagBytes else { throw CryptoError.malformed }
        let box = try AES.GCM.SealedBox(
            nonce: AES.GCM.Nonce(data: nonce.suffix(12)),
            ciphertext: sealed.dropLast(tagBytes), tag: sealed.suffix(tagBytes)
        )
        do {
            return try AES.GCM.open(box, using: derived(key, nonce), authenticating: aad)
        } catch {
            throw CryptoError.wrongKey
        }
    }

    static func derived(_ key: Data, _ nonce: Data) throws -> SymmetricKey {
        guard key.count == 32, nonce.count == nonceBytes else { throw CryptoError.malformed }
        // One CMAC block per half of the key, so K1 is the only subkey needed.
        let l = [UInt8](try block(Data(count: 16), key))
        var k1 = zip(l, l.dropFirst() + [0]).map { $0 << 1 | $1 >> 7 }
        if l[0] & 0x80 != 0 { k1[15] ^= 0x87 }
        let halves = try [UInt8(1), 2].map { counter in
            let message = [0, counter, 0x58, 0] + [UInt8](nonce.prefix(12))
            return try block(Data(zip(message, k1).map { $0 ^ $1 }), key)
        }
        return SymmetricKey(data: halves[0] + halves[1])
    }

    /// One raw AES block.
    private static func block(_ input: Data, _ key: Data) throws -> Data {
        var output = Data(count: 16)
        var written = 0
        let status = output.withUnsafeMutableBytes { out in
            input.withUnsafeBytes { source in
                key.withUnsafeBytes { key in
                    CCCrypt(
                        CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                        key.baseAddress, key.count, nil, source.baseAddress, 16, out.baseAddress, 16, &written
                    )
                }
            }
        }
        guard status == kCCSuccess, written == 16 else { throw CryptoError.malformed }
        return output
    }
}
