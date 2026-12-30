import CryptoKit
import Foundation
import Testing
@testable import VaultKit

@Suite struct KrotriTests {
    private let vectors: JSON

    init() throws {
        let url = Bundle.module.url(forResource: "keyring-handoff", withExtension: "json", subdirectory: "Vectors")!
        vectors = try JSON(parsing: Data(contentsOf: url))
    }

    private func bytes(_ hex: String) -> Data {
        Data(stride(from: 0, to: hex.count, by: 2).map { offset in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        })
    }

    @Test func transcripts() throws {
        for entry in try #require(vectors["canonical_transcripts"]?.array) {
            let fields = try #require(entry["parts"]?.array).map { part in
                part.string.map(KeyringHandoff.Field.text) ?? .number(UInt32(part.int!))
            }
            #expect(KeyringHandoff.transcript(fields) == bytes(entry["expected_utf8_hex"]!.string!), "\(entry["name"]!.string!)")
        }
    }

    @Test func sealedKeys() throws {
        for entry in try #require(vectors["handoff_xwing"]?.array) {
            var named = entry["binding"]!
            named["delivered"] = .bool(true)
            let binding = try JSONDecoder().decode(KeyringBinding.self, from: named.data)
            func open(_ name: String) throws -> Data {
                try KeyringHandoff.open(.init(
                    packet: Data(base64URL: entry[name]!.string!)!, keyVersion: UInt32(entry["key_version"]!.int!),
                    ringVersion: entry["keyring_version"]!.string!
                ), binding: binding, seed: Data(base64URL: entry["seed"]!.string!)!)
            }
            #expect(try open("sealed").base64URL == entry["subkey"]!.string!)
            #expect(throws: CryptoError.self) { try open("tampered_sealed") }
        }
    }

    // MARK: The address of the sign-in page

    /// As the staging server wrote it on 29 December 2026, with this attempt's own values.
    private static func authorizeURL(
        _ issuer: String, client: String = "kyvault", state: String, challenge: String, nonce: String, key: String,
        prompt: String = "login"
    ) -> String {
        "\(issuer)/oauth/authorize?response_type=code&client_id=\(client)&state=\(state)"
            + "&redirect_uri=https%3A%2F%2Fvault.staging.krotri.app%2Fauth%2Fios%2Fcallback&scope=openid+email+profile"
            + "&code_challenge=\(challenge)&code_challenge_method=S256&nonce=\(nonce)&keyring_pk=\(key)"
            + "&prompt=\(prompt)&max_age=0"
    }

    @Test func acceptsOnlyTheVaultsOwnSignIn() throws {
        let attempt = try KeyringAttempt(
            vault: .staging, seed: Data(repeating: 7, count: 32), state: Data(repeating: 1, count: 32).base64URL,
            verifier: Data(repeating: 2, count: 32).base64URL, vaultVerifier: Data(repeating: 3, count: 32).base64URL
        )
        func nonce(client: String, prompt: String = "login") -> String? {
            KeyringHandoff.checkAuthorizeURL(Self.authorizeURL(
                "https://id.staging.krotri.app", client: client, state: attempt.state,
                challenge: "bB1ju9q0N8VDaMu9iIaohqea2XcpfiZe6_H19fAVM7k", nonce: "0J-Du2-YzX5TXMJeCHF0Wg", key: attempt.publicKey,
                prompt: prompt
            ), attempt: attempt)?.nonce
        }
        #expect(nonce(client: "kyvault") == "0J-Du2-YzX5TXMJeCHF0Wg")
        #expect(nonce(client: "kyvault", prompt: "none") == nil)
        for other in ["", "kydrive", "kyvault-client", "KyVault"] { #expect(nonce(client: other) == nil) }
    }

    @Test func staysAwayFromTheOtherBuildsServer() throws {
        func allows(_ vault: HostedVault, _ typed: String) throws -> Bool { vault.allows(try #require(ServerAddress(typed: typed))) }
        for (own, other) in [(HostedVault.staging, HostedVault.production), (.production, .staging)] {
            #expect(try allows(own, own.host) && allows(own, "vault.example.org") && allows(own, "\(other.host).example.org"))
            // An address that can't be read at all is refused before.
            for typed in [other.host, other.host.uppercased(), other.host + ".", "https://\(other.host):443/", other.host + "/vault",
                          other.host.replacing(".", with: "\u{3002}"), other.host.replacing("v", with: "%76")] {
                #expect(ServerAddress(typed: typed).map(own.allows) != true, "\(typed)")
            }
        }
    }

    // MARK: The whole sign-in, against a server and a sign-in page made here

    private enum Trick: CaseIterable {
        case none, otherState, otherNonce, otherPerson, otherVersion, otherAuthorizeHost, duplicateParameter, noKey, noKeyButDelivered
        case otherClient, sealedForOtherClient, shortLivedToken, noVault, keyringRefused
    }

    private final class Box: @unchecked Sendable { var start: JSON = .null; var pk = ""; var hasVault = true }

    private final class Last: @unchecked Sendable { weak var signIn: KrotriSignIn? }
    private let last = Last()

    private func signIn(_ trick: Trick) async throws -> (Session, VaultKey, VaultKey) {
        let vault = HostedVault.staging, userKey = try VaultKey(encoded: Data.random(64)), subkey = try Data.random(32), box = Box()
        box.hasVault = trick != .noVault
        let ring = "26142ca4-a93c-4dc3-b314-dad35b7fb82f"
        @Sendable func binding(_ user: String, _ nonce: String, client: String = "kyvault") -> JSON {
            .object([
                "handoff_expected": .bool(true), "issuer": .string(vault.issuer), "org_id": .string("org-1"),
                "user_id": .string(user), "client_id": .string(client), "redirect_uri": .string(vault.redirectURI),
                "code": .string("krotri-code"), "nonce": .string(nonce), "keyring_pk": .string(box.pk),
                "delivered": .bool(trick != .noKey),
            ])
        }
        let server = FakeServer { request, _ in
            let body = request.httpBody.flatMap { try? JSON(parsing: $0) } ?? .null
            switch request.url!.path() {
            case "/identity/connect/native/start":
                box.start = body
                box.pk = body["keyring_pk"]!.string!
                let issuer = trick == .otherAuthorizeHost ? "https://id.example.test" : vault.issuer
                let address = Self.authorizeURL(
                    issuer, state: body["state"]!.string!, challenge: body["code_challenge"]!.string!, nonce: "n1", key: box.pk
                )
                return reply(200, .object(["authorize_url": .string(address), "redirect_uri": .string(vault.redirectURI)]))
            case "/identity/connect/native/exchange":
                #expect(KeyringAttempt.challenge(body["code_verifier"]!.string!) == box.start["code_challenge"]?.string)
                return reply(200, .object(["code": .string("vault-code"), "state": body["state"]!]))
            case "/identity/connect/token":
                let isFirst = String(decoding: request.httpBody ?? Data(), as: UTF8.self).contains("authorization_code")
                return reply(200, .object([
                    "access_token": .string("t"), "expires_in": .int(isFirst && trick == .shortLivedToken ? 1 : 7200),
                    "refresh_token": .string(isFirst ? "r" : "r2"),
                ]))
            case "/api/tenancy/keyring/binding":
                return reply(200, binding(
                    "alice", trick == .otherNonce ? "n2" : "n1", client: trick == .otherClient ? "kydrive" : "kyvault"
                ))
            case "/api/tenancy/keyring":
                if trick == .keyringRefused { return reply(403, .object(["message": .string("Not allowed here.")])) }
                if !box.hasVault { return reply(404, .object(["message": .string("No wrap")])) }
                let own = try JSONDecoder().decode(KeyringBinding.self, from: binding("alice", "n1").data)
                let info = KeyringHandoff.wrapInfo(own, 3)
                let sealed = try AES.GCM.seal(userKey.encoded, using: KeyringHandoff.wrapKey(subkey, info), authenticating: info)
                return reply(200, .object([
                    "keyVersion": .int(3), "hasMasterPassword": .bool(false),
                    "keyringUserKey": .string((Data([1, 0, 0, 0, 3]) + sealed.combined!).base64EncodedString()),
                ]))
            default: return reply(404)
            }
        }
        let signIn = KrotriSignIn(vault: vault, phone: PhoneInfo(id: "d", name: "iPhone"), transport: server.transport)
        let openPage: @Sendable (URL) async throws -> URL = { page in
            #expect(page.host() == "id.staging.krotri.app")
            let state = trick == .otherState ? "other" : box.start["state"]!.string!
            var back = "\(vault.redirectURI)?code=krotri-code&state=\(state)"
            if trick == .duplicateParameter { back += "&code=other" }
            if trick == .noKey || trick == .noKeyButDelivered { return URL(string: back)! }
            let version: UInt32 = trick == .otherVersion ? 2 : 3
            // For another nonce or client the seal fits the server's answer, so only the comparison with this attempt refuses it.
            let named = try JSONDecoder().decode(
                KeyringBinding.self, from: binding(
                    trick == .otherPerson ? "mallory" : "alice", trick == .otherNonce ? "n2" : "n1",
                    client: [.otherClient, .sealedForOtherClient].contains(trick) ? "kydrive" : "kyvault"
                ).data
            )
            let transcript = KeyringHandoff.transcript([
                .text("ky-keyring/1"), .text("handoff-xwing/2"), .text(named.issuer), .text(named.orgID), .text(named.userID),
                .text(ring), .text(named.clientID), .number(version), .text(named.code), .text(named.redirectURI),
                .text(named.keyringPK), .text(named.nonce),
            ])
            var sender = try HPKE.Sender(
                recipientKey: XWingMLKEM768X25519.PublicKey(rawRepresentation: Data(base64URL: box.pk)!),
                ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: Data("kyidentity/keyring-handoff/2\0".utf8) + transcript
            )
            let packet = Data([1]) + sender.encapsulatedKey + (try sender.seal(subkey, authenticating: transcript))
            return URL(string: back + "#kh=\(packet.base64URL)&kh_pk=xwing:1&kh_kv=\(version)&kh_rv=\(ring)")!
        }
        last.signIn = signIn
        guard trick == .noVault else {
            let (session, key) = try await signIn.signIn(openPage: openPage)
            return (session, key, userKey)
        }
        await #expect(throws: VaultError.noVault) { _ = try await signIn.signIn(openPage: openPage) }
        #expect(await signIn.step == "keyring 404")
        await #expect(throws: VaultError.noVault) { _ = try await signIn.openVault() }
        box.hasVault = true
        let (session, key) = try await signIn.openVault()
        #expect(server.count("/identity/connect/native/start") == 1 && server.count("/identity/connect/token") == 1)
        return (session, key, userKey)
    }

    @Test func signsIn() async throws {
        let (session, key, expected) = try await signIn(.none)
        #expect(key.encoded == expected.encoded)
        #expect(session.isKrotri && session.refreshToken == "r" && session.server.origin == "https://vault.staging.krotri.app")
    }

    /// A new account: once its vault is set up in a browser, the same sign-in goes on.
    @Test func waitsForTheVault() async throws {
        let (session, key, expected) = try await signIn(.noVault)
        #expect(key.encoded == expected.encoded && session.isKrotri)
    }

    /// The key and the tokens leave the memory with the sign-in, finished or not.
    @Test(arguments: [Trick.none, .noVault, .keyringRefused])
    private func leavesNothingInMemory(_ trick: Trick) async {
        _ = try? await signIn(trick)
        #expect(last.signIn == nil)
    }

    @Test func saysWhatIsMissing() async {
        await #expect(throws: VaultError.noKeyring) { _ = try await signIn(.noKey) }
        await #expect(throws: VaultError.refused("Not allowed here.")) { _ = try await signIn(.keyringRefused) }
        await #expect(throws: VaultError.unfinished) {
            _ = try await KrotriSignIn(vault: .staging, phone: PhoneInfo(id: "d", name: "iPhone")) { _ in reply(404) }.openVault()
        }
    }

    /// Tokens renewed on the way are the ones that count.
    @Test func keepsTheNewestTokens() async throws {
        #expect(try await signIn(.shortLivedToken).0.refreshToken == "r2")
    }

    @Test(arguments: Trick.allCases.filter { ![.none, .shortLivedToken, .noVault].contains($0) })
    private func refusesWhatIsNotItsOwn(_ trick: Trick) async {
        await #expect(throws: (any Error).self) { _ = try await signIn(trick) }
    }
}
