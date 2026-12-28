import Foundation

/// The calls to one vault server for one sign-in. An actor, so that two requests never refresh the tokens at once.
public actor VaultAPI {
    public private(set) var session: Session
    private let transport: Transport
    /// Saves changed tokens before they are used: the server may already have forgotten the old ones.
    private let save: @Sendable (Session) throws -> Void
    private var refreshing: Task<Session, any Error>?

    public init(session: Session, transport: @escaping Transport, save: @escaping @Sendable (Session) throws -> Void) {
        self.session = session
        self.transport = transport
        self.save = save
    }

    /// Notes whose vault the first sync brought. Later ones must be the same person's.
    public func claim(userID: String, email: String) throws {
        if let known = session.userID {
            guard known == userID else { throw VaultError.otherAccount }
            return
        }
        var named = session
        named.userID = userID
        if named.email.isEmpty { named.email = email }
        try save(named)
        session = named
    }

    // MARK: The vault

    /// Changes whenever anything in the account does.
    public func revision() async throws -> Int64 {
        let text = String(decoding: try await call("GET", "/api/accounts/revision-date").body, as: UTF8.self)
        guard let revision = Int64(text) else { throw VaultError.notAVault }
        return revision
    }

    public func sync() async throws -> Data { try await call("GET", "/api/sync?excludeDomains=true").body }

    /// Saves a new item (`id` nil) or a change. The answer is the item as the server keeps it.
    public func saveItem(_ body: Data, id: String?) async throws -> Data {
        guard let id else { return try await call("POST", "/api/ciphers", body).body }
        let path = "/api/ciphers/\(try Self.checked(id))"
        // Servers let a save from a version up to a second older pass. This one asks for the very same version.
        let current = try JSON(parsing: try await call("GET", path).body)["revisionDate"]?.string
        guard let current, try JSON(parsing: body)["lastKnownRevisionDate"]?.string == current
        else { throw VaultError.changedElsewhere }
        return try await call("PUT", path, body).body
    }

    /// The folder and the star are the person's own, so they change without the right to edit.
    public func placeItem(_ id: String, folderID: String?, favorite: Bool) async throws -> Data {
        let body = JSON.object(["folderId": .optional(folderID), "favorite": .bool(favorite)]).data
        return try await call("PUT", "/api/ciphers/\(try Self.checked(id))/partial", body).body
    }

    public func trashItem(_ id: String) async throws {
        _ = try await call("PUT", "/api/ciphers/\(try Self.checked(id))/delete")
    }

    public func restoreItem(_ id: String) async throws {
        _ = try await call("PUT", "/api/ciphers/\(try Self.checked(id))/restore")
    }

    public func deleteItemForever(_ id: String) async throws {
        _ = try await call("DELETE", "/api/ciphers/\(try Self.checked(id))")
    }

    public func saveFolder(_ body: Data, id: String?) async throws {
        guard let id else { return _ = try await call("POST", "/api/folders", body) }
        _ = try await call("PUT", "/api/folders/\(try Self.checked(id))", body)
    }

    public func deleteFolder(_ id: String) async throws {
        _ = try await call("DELETE", "/api/folders/\(try Self.checked(id))")
    }

    /// An ID comes from the server and becomes part of an address.
    private static func checked(_ id: String) throws -> String {
        guard UUID(uuidString: id) != nil else { throw VaultError.notAVault }
        return id
    }

    // MARK: Requests

    func call(_ method: String, _ path: String, _ body: Data? = nil) async throws -> HTTPReply {
        if session.expires < .now.addingTimeInterval(60) { try await refresh(replacing: session.accessToken) }
        let token = session.accessToken
        var reply = try await transport(request(method, path, body, token: token))
        if reply.status == 401 {
            try await refresh(replacing: token)
            reply = try await transport(request(method, path, body, token: session.accessToken))
        }
        if reply.isSuccess { return reply }
        switch reply.status {
        case 401: throw VaultError.signInAgain
        case 429, 500...: throw VaultError.busy
        default: throw VaultError.refused(reply.message ?? "The server refused this.")
        }
    }

    private func request(_ method: String, _ path: String, _ body: Data?, token: String) throws -> URLRequest {
        var request = Self.request(method, try session.server.url(path))
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return request
    }

    static func request(_ method: String, _ url: URL) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        // Servers use these to tell what a client can read. The version is the format's, not this app's.
        request.setValue("mobile", forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue("2026.10.1", forHTTPHeaderField: "Bitwarden-Client-Version")
        request.setValue(String(deviceType), forHTTPHeaderField: "Device-Type")
        return request
    }

    /// iOS.
    static let deviceType = 1

    // MARK: Tokens

    /// Waits for a refresh already on its way instead of starting another.
    private func refresh(replacing token: String) async throws {
        guard session.accessToken == token else { return }
        let task = refreshing ?? Task { try await self.freshSession() }
        refreshing = task
        defer { if refreshing == task { refreshing = nil } }
        _ = try await task.value
    }

    private func freshSession() async throws -> Session {
        guard let old = session.refreshToken else { throw VaultError.signInAgain }
        var request = try Self.form(
            session.server.url("/identity/connect/token"),
            [("grant_type", "refresh_token"), ("client_id", "mobile"), ("refresh_token", old)]
        )
        request.timeoutInterval = 10
        let reply: HTTPReply
        do { reply = try await transport(request) } catch VaultError.unreachable {
            // The answer may have been lost after the server changed the token. It gives the same answer again for half
            // a minute, so ask once more now. Later the old token may be refused, which ends the sign-in and erases nothing.
            reply = try await transport(request)
        }
        if reply.isSuccess {
            var fresh = session
            try fresh.takeTokens(from: reply.json)
            fresh.refreshToken = fresh.refreshToken ?? old
            try save(fresh)
            session = fresh
            return fresh
        }
        guard reply.status == 400 || reply.status == 401 else { throw VaultError.busy }
        if reply.status == 400, Self.saysRemoved(reply), try await deviceStatusSaysRemoved(old) {
            throw VaultError.deviceRemoved
        }
        throw VaultError.signInAgain
    }

    /// One answer alone never erases: a second address of the server has to say the same.
    private func deviceStatusSaysRemoved(_ token: String) async throws -> Bool {
        var request = Self.request("POST", try session.server.url("/api/tenancy/device-status"))
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = JSON.object(["refresh_token": .string(token)]).data
        guard let reply = try? await transport(request) else { return false }
        return reply.status == 401 && Self.saysRemoved(reply)
    }

    private static func saysRemoved(_ reply: HTTPReply) -> Bool {
        guard let json = try? JSON(parsing: reply.body), case .object(let fields) = json else { return false }
        return fields["error"] == .string("invalid_grant") && fields["ky_error"] == .string("device_revoked")
    }

    static func form(_ url: URL, _ fields: [(String, String)]) -> URLRequest {
        var allowed = CharacterSet.alphanumerics.intersection(CharacterSet(charactersIn: Unicode.Scalar(0)..<Unicode.Scalar(128)))
        allowed.insert(charactersIn: "-._~")
        var request = request("POST", url)
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(fields.map { name, value in
            name + "=" + (value.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")
        }.joined(separator: "&").utf8)
        return request
    }
}

extension Session {
    mutating func takeTokens(from answer: JSON) throws {
        guard let token = answer["access_token"]?.string, !token.isEmpty else { throw VaultError.notAVault }
        accessToken = token
        expires = .now.addingTimeInterval(Double(min(max(answer["expires_in"]?.int ?? 0, 0), 86_400)))
        refreshToken = answer["refresh_token"]?.string
    }
}
