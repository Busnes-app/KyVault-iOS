import CryptoKit
import Foundation

/// The hosted vault a build signs in to. Compiled in: no server answer changes it.
public struct HostedVault: Equatable, Sendable {
    public let host: String
    public let issuer: String

    public static let production = HostedVault(host: "vault.krotri.app", issuer: "https://id.krotri.app")
    public static let staging = HostedVault(host: "vault.staging.krotri.app", issuer: "https://id.staging.krotri.app")

    public static let callbackPath = "/auth/ios/callback"
    /// The vault's name at Krotri's sign-in, the same on every hosted server. It is also part of what a sealed key is bound to.
    static let clientID = "kyvault"

    var origin: String { "https://\(host)" }
    var redirectURI: String { origin + Self.callbackPath }

    /// False for the hosted server of the other build. Every other server is the person's own choice.
    public func allows(_ server: ServerAddress) -> Bool {
        let host = URLComponents(string: server.origin)?.host?.lowercased().trimmingCharacters(in: ["."])
        return ![Self.production, .staging].contains { $0 != self && $0.host == host }
    }
}

/// One sign-in attempt's own secrets, in memory only.
struct KeyringAttempt {
    let vault: HostedVault
    let seed: Data
    let publicKey: String
    let state: String
    /// For the code that Krotri gives the vault server, and for the code the vault server gives this phone.
    let verifier: String
    let vaultVerifier: String

    init(vault: HostedVault) throws {
        try self.init(
            vault: vault, seed: XWing.newSeed(), state: Data.random(32).base64URL, verifier: Data.random(32).base64URL,
            vaultVerifier: Data.random(32).base64URL
        )
    }

    init(vault: HostedVault, seed: Data, state: String, verifier: String, vaultVerifier: String) throws {
        self.vault = vault
        self.seed = seed
        self.state = state
        self.verifier = verifier
        self.vaultVerifier = vaultVerifier
        publicKey = try XWing.publicKey(seed: seed).base64URL
    }

    static func challenge(_ verifier: String) -> String { Data(SHA256.hash(data: Data(verifier.utf8))).base64URL }
}

/// The vault server's record of who signed in. Holds the spent code and nonce: never log it.
struct KeyringBinding: Decodable, Equatable {
    let handoffExpected: Bool
    let issuer: String
    let orgID: String
    let userID: String
    let clientID: String
    let redirectURI: String
    let code: String
    let nonce: String
    let keyringPK: String
    let delivered: Bool

    enum CodingKeys: String, CodingKey {
        case handoffExpected = "handoff_expected", issuer, orgID = "org_id", userID = "user_id", clientID = "client_id"
        case redirectURI = "redirect_uri", code, nonce, keyringPK = "keyring_pk", delivered
    }
}

/// The checks on what the sign-in page and the vault server send, and the keys inside. Contract: KyIdentity-server
/// docs/KEYRING.md. Pure functions; nothing here talks to the network, stores or logs.
enum KeyringHandoff {
    /// The sealed key in the callback's fragment, checked for shape but not opened.
    struct SealedKey: Equatable {
        let packet: Data
        let keyVersion: UInt32
        let ringVersion: String
    }

    enum Callback: Equatable {
        /// `key` is nil when the page signed the person in without one.
        case code(String, key: SealedKey?)
        case ended
    }

    private static let packetBytes = 1169
    private static let maxKeyVersion: UInt32 = 2_147_483_647

    /// The address to open and its nonce, or nil if it differs in any way from what this attempt asked for.
    static func checkAuthorizeURL(_ raw: String, attempt: KeyringAttempt) -> (url: URL, nonce: String)? {
        // The whole front, so no user info, port, other host or other path fits.
        let front = attempt.vault.issuer + "/oauth/authorize?"
        guard raw.hasPrefix(front), !raw.contains("#"), let query = parameters(raw.dropFirst(front.count)),
              query["state"] == attempt.state, query["client_id"] == HostedVault.clientID,
              query["redirect_uri"] == attempt.vault.redirectURI, query["keyring_pk"] == attempt.publicKey,
              query["code_challenge"] == KeyringAttempt.challenge(attempt.verifier),
              query["code_challenge_method"] == "S256", let nonce = query["nonce"], !nonce.isEmpty,
              !(query["prompt"] ?? "").contains("none"), let url = URL(string: raw, encodingInvalidCharacters: false)
        else { return nil }
        return (url, nonce)
    }

    /// Nil unless this is exactly the attempt's own callback. A damaged key also gives nil, never "no key".
    static func parseCallback(_ url: URL, attempt: KeyringAttempt) -> Callback? {
        let raw = url.absoluteString, front = attempt.vault.redirectURI + "?"
        guard raw.hasPrefix(front) else { return nil }
        let parts = raw.dropFirst(front.count).split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        guard let query = parameters(parts[0]), query["state"] == attempt.state else { return nil }
        if let error = query["error"] {
            return query["code"] == nil && parts.count == 1 && !error.isEmpty ? .ended : nil
        }
        guard let code = query["code"], !code.isEmpty else { return nil }
        guard parts.count == 2 else { return .code(code, key: nil) }
        guard let key = sealedKey(parts[1]) else { return nil }
        return .code(code, key: key)
    }

    private static func sealedKey(_ fragment: Substring) -> SealedKey? {
        guard let fields = parameters(fragment), Set(fields.keys) == ["kh", "kh_pk", "kh_kv", "kh_rv"],
              fields["kh_pk"] == "xwing:1", let text = fields["kh"], let packet = Data(base64URL: text),
              packet.base64URL == text, packet.count == packetBytes, packet.first == 1,
              let version = fields["kh_kv"].flatMap({ UInt32($0) }), (1...maxKeyVersion).contains(version),
              fields["kh_kv"] == String(version),
              let ring = fields["kh_rv"], UUID(uuidString: ring)?.uuidString.lowercased() == ring
        else { return nil }
        return SealedKey(packet: packet, keyVersion: version, ringVersion: ring)
    }

    /// True only for a binding of this very attempt, which names a person and their organisation.
    static func isOwn(_ binding: KeyringBinding, attempt: KeyringAttempt, code: String, nonce: String) -> Bool {
        binding.issuer == attempt.vault.issuer && binding.clientID == HostedVault.clientID
            && binding.redirectURI == attempt.vault.redirectURI && binding.keyringPK == attempt.publicKey
            && !code.isEmpty && binding.code == code && !nonce.isEmpty && binding.nonce == nonce
            && [binding.orgID, binding.userID].allSatisfy { (1...512).contains($0.utf8.count) && !$0.utf8.contains(0) }
    }

    /// The person's 32-byte vault subkey. Call `isOwn` first: only checked values may enter the transcript.
    static func open(_ key: SealedKey, binding: KeyringBinding, seed: Data) throws -> Data {
        let transcript = transcript([
            .text("ky-keyring/1"), .text("handoff-xwing/2"), .text(binding.issuer), .text(binding.orgID),
            .text(binding.userID), .text(key.ringVersion), .text(binding.clientID), .number(key.keyVersion),
            .text(binding.code), .text(binding.redirectURI), .text(binding.keyringPK), .text(binding.nonce),
        ])
        let info = Data("kyidentity/keyring-handoff/2\0".utf8) + transcript
        let subkey = try XWing.open(key.packet, seed: seed, info: info, aad: transcript)
        guard subkey.count == 32 else { throw CryptoError.malformed }
        return subkey
    }

    /// Opens the user key as the vault server keeps it:
    /// `0x01 | key version (4, big endian) | nonce (12) | AES-256-GCM ciphertext and tag`.
    static func openUserKey(_ wrapped: String, subkey: Data, binding: KeyringBinding, keyVersion: UInt32) throws -> VaultKey {
        guard let envelope = Data(base64Encoded: wrapped), envelope.count > 1 + 4 + 12 + 16, envelope[0] == 1,
              envelope[1..<5].reduce(UInt32(0), { $0 << 8 | UInt32($1) }) == keyVersion, keyVersion > 0
        else { throw CryptoError.malformed }
        let info = wrapInfo(binding, keyVersion)
        let box = try AES.GCM.SealedBox(combined: envelope.dropFirst(5))
        guard let plain = try? AES.GCM.open(box, using: wrapKey(subkey, info), authenticating: info)
        else { throw CryptoError.wrongKey }
        return try VaultKey(encoded: plain)
    }

    static func wrapInfo(_ binding: KeyringBinding, _ keyVersion: UInt32) -> Data {
        Data(["vault/keyring-wrap/v1", binding.orgID, binding.userID, "user-key", String(keyVersion)]
            .joined(separator: "\0").utf8)
    }

    static func wrapKey(_ subkey: Data, _ info: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: subkey), salt: Data(count: 32), info: info, outputByteCount: 32
        )
    }

    enum Field {
        case text(String)
        case number(UInt32)
    }

    /// The bytes ECMAScript's `JSON.stringify` gives for the array. By hand, because Foundation's encoders escape `/`.
    static func transcript(_ fields: [Field]) -> Data {
        let body = fields.map { field in
            switch field {
            case .number(let value): return String(value)
            case .text(let value):
                var out = "\""
                for scalar in value.unicodeScalars {
                    switch scalar {
                    case "\"": out += "\\\""
                    case "\\": out += "\\\\"
                    case "\u{8}": out += "\\b"
                    case "\u{c}": out += "\\f"
                    case "\n": out += "\\n"
                    case "\r": out += "\\r"
                    case "\t": out += "\\t"
                    case _ where scalar.value < 0x20: out += String(format: "\\u%04x", scalar.value)
                    default: out.unicodeScalars.append(scalar)
                    }
                }
                return out + "\""
            }
        }
        return Data("[\(body.joined(separator: ","))]".utf8)
    }

    /// Form parameters. Nil when a name appears twice or is itself encoded, or anything is badly encoded.
    private static func parameters(_ query: Substring) -> [String: String]? {
        var found: [String: String] = [:]
        for pair in query.split(separator: "&", omittingEmptySubsequences: false) {
            let halves = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard halves.count == 2, !halves[0].isEmpty,
                  halves[0].utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 95 }),
                  let value = halves[1].replacingOccurrences(of: "+", with: " ").removingPercentEncoding,
                  found.updateValue(value, forKey: String(halves[0])) == nil
            else { return nil }
        }
        return found
    }
}
