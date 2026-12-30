import Foundation

/// Signing in to the hosted vault with a Krotri account. The page in the browser gives this phone the person's vault
/// subkey, sealed to a key made for this one attempt; the vault server never sees it.
public actor KrotriSignIn {
    private let vault: HostedVault
    private let phone: PhoneInfo
    private let transport: Transport
    /// Everything but the vault itself, once the page has given this phone its key.
    private var arrived: Arrived?
    private var status: Int?
    /// How far the sign-in came: the name of the last step and the server's answer to it, never what was sent.
    public private(set) var step = "start"

    private struct Arrived {
        let api: VaultAPI
        let subkey: Data
        let binding: KeyringBinding
        let keyVersion: UInt32
    }

    public init(vault: HostedVault, phone: PhoneInfo, transport: @escaping Transport) {
        self.vault = vault
        self.phone = phone
        self.transport = transport
    }

    /// `openPage` shows the sign-in page and returns the address it ended at. After `noVault`, `openVault` goes on from here.
    public func signIn(openPage: @Sendable (URL) async throws -> URL) async throws -> (Session, VaultKey) {
        guard let server = ServerAddress(typed: vault.origin) else { throw VaultError.unfinished }
        let attempt = try KeyringAttempt(vault: vault)

        let start = try await post("/identity/connect/native/start", .object([
            "platform": .string("ios"), "keyring_pk": .string(attempt.publicKey), "state": .string(attempt.state),
            "code_challenge": .string(KeyringAttempt.challenge(attempt.verifier)),
            "vault_code_challenge": .string(KeyringAttempt.challenge(attempt.vaultVerifier)),
        ]))
        guard start["redirect_uri"]?.string == vault.redirectURI, let raw = start["authorize_url"]?.string,
              let page = KeyringHandoff.checkAuthorizeURL(raw, attempt: attempt)
        else { throw VaultError.unfinished }

        note("page", nil)
        guard case .code(let code, let sealed) = KeyringHandoff.parseCallback(try await openPage(page.url), attempt: attempt)
        else { throw VaultError.unfinished }

        let exchanged = try await post("/identity/connect/native/exchange", .object([
            "platform": .string("ios"), "code": .string(code), "state": .string(attempt.state),
            "code_verifier": .string(attempt.verifier), "keyring_pk": .string(attempt.publicKey),
        ]))
        guard exchanged["state"]?.string == attempt.state, let vaultCode = exchanged["code"]?.string
        else { throw VaultError.unfinished }

        let reply = try await noting(VaultAPI.form(server.url("/identity/connect/token"), [
            ("grant_type", "authorization_code"), ("client_id", "mobile"), ("scope", "api offline_access"),
            ("code", vaultCode), ("code_verifier", attempt.vaultVerifier), ("redirect_uri", vault.redirectURI),
            ("device_identifier", phone.id), ("device_name", phone.name), ("device_type", String(VaultAPI.deviceType)),
        ]))
        guard reply.isSuccess else { throw PasswordSignIn.refusal(reply) }
        var session = Session(
            server: server, email: "", userID: nil, deviceID: phone.id, accessToken: "", expires: .now,
            refreshToken: nil, isKrotri: true
        )
        try session.takeTokens(from: reply.json)

        // Weak: this object keeps `api`, and both would stay in memory with the key and the tokens.
        let api = VaultAPI(session: session, transport: { [weak self] request in
            guard let self else { throw VaultError.unfinished }
            return try await self.noting(request)
        }, save: { _ in })
        let claimed = try await api.call("POST", "/api/tenancy/keyring/binding", Data("{}".utf8))
        guard let binding = try? JSONDecoder().decode(KeyringBinding.self, from: claimed.body),
              KeyringHandoff.isOwn(binding, attempt: attempt, code: code, nonce: page.nonce),
              sealed == nil ? !binding.delivered : binding.handoffExpected
        else { throw VaultError.unfinished }
        guard let sealed else { throw VaultError.noKeyring }
        let subkey = try KeyringHandoff.open(sealed, binding: binding, seed: attempt.seed)
        arrived = Arrived(api: api, subkey: subkey, binding: binding, keyVersion: sealed.keyVersion)
        return try await openVault()
    }

    /// The last step on its own, so that somebody who had to set up the vault first need not sign in twice.
    public func openVault() async throws -> (Session, VaultKey) {
        guard let arrived else { throw VaultError.unfinished }
        let stored: JSON
        do {
            stored = try await arrived.api.call("GET", "/api/tenancy/keyring").json
        } catch VaultError.refused where status == 404 { throw VaultError.noVault }
        guard stored["keyVersion"]?.int == Int(arrived.keyVersion), let wrapped = stored["keyringUserKey"]?.string
        else { throw VaultError.oldKeyring }
        let key = try KeyringHandoff.openUserKey(
            wrapped, subkey: arrived.subkey, binding: arrived.binding, keyVersion: arrived.keyVersion
        )
        // Not the session of the sign-in: the calls above may have renewed the tokens.
        return (await arrived.api.session, key)
    }

    private func note(_ name: String, _ status: Int?) {
        self.status = status
        step = status.map { "\(name) \($0)" } ?? name
    }

    /// Sends a request and keeps its name and the answer's status as the last step.
    public func noting(_ request: URLRequest) async throws -> HTTPReply {
        let name = request.url?.lastPathComponent ?? ""
        note(name, nil)
        let reply = try await transport(request)
        note(name, reply.status)
        return reply
    }

    private func post(_ path: String, _ body: JSON) async throws -> JSON {
        guard let url = URL(string: vault.origin + path) else { throw VaultError.unfinished }
        var request = VaultAPI.request("POST", url)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body.data
        let reply = try await noting(request)
        guard reply.isSuccess else { throw PasswordSignIn.refusal(reply) }
        return reply.json
    }
}
