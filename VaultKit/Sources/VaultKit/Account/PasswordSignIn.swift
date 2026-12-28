import Foundation

/// Signing in with a master password. Keeps the stretched password between the first try and the second step, so it
/// is typed and stretched once. The password itself is never sent.
public actor PasswordSignIn {
    private let server: ServerAddress
    private let email: String
    private let phone: PhoneInfo
    private let transport: Transport
    private let known: Stretching?
    private var master: (key: MasterKey, stretching: Stretching)?

    /// `earlier`: the sign-in this one renews.
    public init(
        server: ServerAddress, email: String, phone: PhoneInfo, earlier: Session? = nil, transport: @escaping Transport
    ) {
        let email = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.server = server
        self.email = email
        known = earlier.flatMap { $0.server == server && $0.email.lowercased() == email ? $0.stretching : nil }
        self.phone = phone
        self.transport = transport
    }

    /// The first try. Throws `secondFactor` when the account wants a code: then call `finish`.
    public func start(password: String) async throws -> (Session, VaultKey) {
        let (kdf, salt) = try await prelogin()
        guard kdf.isAcceptable else { throw VaultError.weakKDF }
        let stretching = Stretching(kdf: kdf, salt: salt ?? email)
        // Checked before anything made from the password leaves the phone: weaker settings would make it easy to guess.
        if let known, stretching.salt != known.salt || !kdf.isAsStrong(as: known.kdf) { throw VaultError.weakerKDF }
        master = (try MasterKey(password: password, email: stretching.salt, kdf: kdf), stretching)
        return try await finish(nil)
    }

    public func finish(_ factor: (way: SecondFactor, code: String)?) async throws -> (Session, VaultKey) {
        guard let master else { throw VaultError.unfinished }
        var fields = [
            ("grant_type", "password"), ("username", email), ("password", try master.key.loginHash()),
            ("scope", "api offline_access"), ("client_id", "mobile"), ("device_identifier", phone.id),
            ("device_name", phone.name), ("device_type", String(VaultAPI.deviceType)),
        ]
        if let factor {
            let code = factor.code.filter { !$0.isWhitespace }
            fields += [("two_factor_provider", String(factor.way.rawValue)), ("two_factor_token", code), ("two_factor_remember", "0")]
        }
        let reply = try await transport(VaultAPI.form(server.url("/identity/connect/token"), fields)), answer = reply.json
        guard reply.isSuccess else {
            if factor == nil, let ways = answer["twoFactorProviders2"], case .object(let named) = ways {
                throw VaultError.secondFactor(SecondFactor.allCases.filter { named[String($0.rawValue)] != nil })
            }
            throw Self.refusal(reply)
        }
        let unlock = answer["userDecryptionOptions"]?["masterPasswordUnlock"]
        guard let sealed = answer["key"]?.string ?? unlock?["masterKeyEncryptedUserKey"]?.string
        else { throw VaultError.notAVault }
        var session = Session(
            server: server, email: email, userID: nil, deviceID: phone.id, accessToken: "", expires: .now,
            refreshToken: nil, isKrotri: false
        )
        try session.takeTokens(from: answer)
        let key = try master.key.openUserKey(sealed)
        session.stretching = master.stretching
        return (session, key)
    }

    /// Has the server send a code by email.
    public func sendEmailCode() async throws {
        guard let master else { throw VaultError.unfinished }
        var request = VaultAPI.request("POST", try server.url("/api/two-factor/send-email-login"))
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = JSON.object([
            "email": .string(email), "masterPasswordHash": .string(try master.key.loginHash()),
            "deviceIdentifier": .string(phone.id),
        ]).data
        let reply = try await transport(request)
        guard reply.isSuccess else { throw Self.refusal(reply) }
    }

    private func prelogin() async throws -> (KDF, salt: String?) {
        var request = VaultAPI.request("POST", try server.url("/identity/accounts/prelogin"))
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = JSON.object(["email": .string(email)]).data
        let reply = try await transport(request), answer = reply.json
        if reply.status == 429 || reply.status >= 500 { throw VaultError.busy }
        guard reply.isSuccess, let kind = answer["kdf"]?.int, let iterations = answer["kdfIterations"]?.int
        else { throw VaultError.notAVault }
        let salt = answer["salt"]?.string.flatMap { $0.isEmpty ? nil : $0 }
        switch kind {
        case 0: return (.pbkdf2(iterations: iterations), salt)
        case 1:
            guard let memory = answer["kdfMemory"]?.int, let parallelism = answer["kdfParallelism"]?.int
            else { throw VaultError.notAVault }
            return (.argon2id(iterations: iterations, memoryMiB: memory, parallelism: parallelism), salt)
        default: throw VaultError.weakKDF
        }
    }

    static func refusal(_ reply: HTTPReply) -> VaultError {
        switch reply.status {
        case 429, 500...: .busy
        case 404, 300..<400: .notAVault
        default: .refused(reply.message ?? "The server refused the sign-in.")
        }
    }
}
