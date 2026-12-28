import CArgon2
import CommonCrypto
import CryptoKit
import Foundation

/// How a server account stretches its master password.
public enum KDF: Equatable, Sendable, Codable {
    case pbkdf2(iterations: Int)
    case argon2id(iterations: Int, memoryMiB: Int, parallelism: Int)

    /// A server that names weaker settings than any real account has could be collecting password hashes to guess.
    /// The upper limits keep it from exhausting the phone.
    public var isAcceptable: Bool {
        switch self {
        case .pbkdf2(let iterations): (100_000...10_000_000).contains(iterations)
        case .argon2id(let iterations, let memory, let parallelism):
            (2...20).contains(iterations) && (15...1024).contains(memory) && (1...16).contains(parallelism)
        }
    }

    /// Whether passwords are at least as hard to guess as with `old`.
    func isAsStrong(as old: KDF) -> Bool {
        switch (old, self) {
        case (.pbkdf2(let before), .pbkdf2(let now)): now >= before
        case (.argon2id(let passes, let memory, _), .argon2id(let newPasses, let newMemory, _)):
            newMemory >= memory && newPasses >= passes || newMemory * newPasses >= memory * passes && newMemory >= 32
        // Both usual settings, 3 × 64 MiB and 6 × 32 MiB, cost a guesser more than PBKDF2 does.
        case (.pbkdf2, .argon2id(let passes, let memory, _)): passes * memory >= 192 && memory >= 32
        case (.argon2id, .pbkdf2): false
        }
    }

    func derive(_ password: Data, salt: Data) throws -> Data {
        guard isAcceptable else { throw CryptoError.unsupported }
        switch self {
        case .pbkdf2(let iterations): return try Self.pbkdf2(password, salt: salt, iterations: iterations)
        case .argon2id(let iterations, let memory, let parallelism):
            let salt = Data(SHA256.hash(data: salt))
            var output = Data(count: 32)
            let status = output.withUnsafeMutableBytes { out in
                password.withUnsafeBytes { password in
                    salt.withUnsafeBytes { salt in
                        argon2id_hash_raw(
                            UInt32(iterations), UInt32(memory * 1024), UInt32(parallelism),
                            password.baseAddress, password.count, salt.baseAddress, salt.count, out.baseAddress, 32
                        )
                    }
                }
            }
            guard status == ARGON2_OK.rawValue else { throw CryptoError.unsupported }
            return output
        }
    }

    static func pbkdf2(_ password: Data, salt: Data, iterations: Int) throws -> Data {
        var output = Data(count: 32)
        let status = output.withUnsafeMutableBytes { out in
            password.withUnsafeBytes { password in
                salt.withUnsafeBytes { salt in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2), password.bindMemory(to: CChar.self).baseAddress, password.count,
                        salt.bindMemory(to: UInt8.self).baseAddress, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                        out.bindMemory(to: UInt8.self).baseAddress, 32
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.unsupported }
        return output
    }
}

/// The key that comes from a master password. It never leaves the phone; the server gets `loginHash`.
struct MasterKey {
    private let key: Data
    private let password: Data

    init(password: String, email: String, kdf: KDF) throws {
        self.password = Data(password.utf8)
        let salt = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        key = try kdf.derive(self.password, salt: Data(salt.utf8))
    }

    func loginHash() throws -> String {
        try KDF.pbkdf2(key, salt: password, iterations: 1).base64EncodedString()
    }

    /// Opens the account's user key.
    func openUserKey(_ sealed: String) throws -> VaultKey {
        func stretch(_ info: String) -> Data {
            Data(HKDF<SHA256>.expand(pseudoRandomKey: key, info: Data(info.utf8), outputByteCount: 32))
        }
        return try VaultKey(
            encoded: try EncString.decrypt(sealed, key: .aesHmac(encryption: stretch("enc"), mac: stretch("mac")))
        )
    }
}
