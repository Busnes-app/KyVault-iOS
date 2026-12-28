import CryptoKit
import Foundation

/// Opens what the Krotri sign-in page seals for this phone: X-Wing (ML-KEM-768 with X25519) HPKE, suite `xwing:1`.
///
///     0x01 || encapsulated key (1120) || AES-256-GCM ciphertext and tag
enum XWing {
    private static let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
    private static let encapsulatedBytes = 1120

    static func newSeed() throws -> Data { try XWingMLKEM768X25519.PrivateKey.generate().seedRepresentation }

    static func publicKey(seed: Data) throws -> Data { try key(seed).publicKey.rawRepresentation }

    static func open(_ sealed: Data, seed: Data, info: Data, aad: Data) throws -> Data {
        guard sealed.first == 1, sealed.count >= 1 + encapsulatedBytes + 16 else { throw CryptoError.malformed }
        let body = Data(sealed.dropFirst())
        do {
            var recipient = try HPKE.Recipient(
                privateKey: key(seed), ciphersuite: suite, info: info, encapsulatedKey: Data(body.prefix(encapsulatedBytes))
            )
            return try recipient.open(Data(body.dropFirst(encapsulatedBytes)), authenticating: aad)
        } catch { throw CryptoError.wrongKey }
    }

    private static func key(_ seed: Data) throws -> XWingMLKEM768X25519.PrivateKey {
        try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
    }
}
