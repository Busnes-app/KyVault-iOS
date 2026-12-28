import CryptoKit
import Foundation
import Testing
@testable import VaultKit

/// A server made of a function, which remembers what it was asked.
final class FakeServer: @unchecked Sendable {
    private let lock = NSLock()
    private var log: [URLRequest] = []
    private let answer: @Sendable (URLRequest, Int) throws -> HTTPReply

    init(_ answer: @escaping @Sendable (URLRequest, Int) throws -> HTTPReply) { self.answer = answer }

    var requests: [URLRequest] { lock.withLock { log } }
    func count(_ path: String) -> Int { requests.count { $0.url!.path() == path } }

    var transport: Transport {
        { request in
            let count = self.lock.withLock { self.log.append(request); return self.log.count }
            await Task.yield()
            return try self.answer(request, count)
        }
    }
}

func reply(_ status: Int, _ json: JSON = .object([:])) -> HTTPReply { HTTPReply(status: status, body: json.data) }

private final class Saved: @unchecked Sendable {
    private let lock = NSLock()
    private var sessions: [Session] = []
    var all: [Session] { lock.withLock { sessions } }
    func add(_ session: Session) { lock.withLock { sessions.append(session) } }
}

private func session(refresh: String? = "old-refresh", expires: Date = .now.addingTimeInterval(3600)) -> Session {
    Session(
        server: ServerAddress(typed: "vault.example.test")!, email: "a@example.test", userID: nil, deviceID: "d",
        accessToken: "old", expires: expires, refreshToken: refresh, isKrotri: false
    )
}

@Suite struct AccountTests {
    @Test func addresses() {
        #expect(ServerAddress(typed: " Vault.Example.org/ ")?.origin == "https://vault.example.org")
        #expect(ServerAddress(typed: "https://example.org:8443/vault/")?.origin == "https://example.org:8443/vault")
        for bad in ["", "http://example.org", "https://me@example.org", "ftp://example.org", "https://a.org/../b", "https://"] {
            #expect(ServerAddress(typed: bad) == nil, "\(bad)")
        }
    }

    @Test func manyRequestsRefreshOnceAndSaveFirst() async throws {
        let saved = Saved()
        let server = FakeServer { request, _ in
            if request.url!.path() == "/identity/connect/token" {
                return reply(200, .object(["access_token": .string("new"), "expires_in": .int(7200), "refresh_token": .string("next")]))
            }
            guard request.value(forHTTPHeaderField: "Authorization") == "Bearer new" else { return reply(401) }
            #expect(saved.all.last?.accessToken == "new")
            return HTTPReply(status: 200, body: Data("42".utf8))
        }
        let api = VaultAPI(session: session(), transport: server.transport, save: saved.add)
        try await withThrowingTaskGroup(of: Int64.self) { group in
            for _ in 0..<8 { group.addTask { try await api.revision() } }
            for try await revision in group { #expect(revision == 42) }
        }
        #expect(server.count("/identity/connect/token") == 1)
        #expect(saved.all.map(\.refreshToken) == ["next"])
    }

    /// The contract with the server: which answers erase this phone's copy.
    @Test func onlyTwoAnswersErase() async throws {
        let url = Bundle.module.url(forResource: "device-status", withExtension: "json", subdirectory: "Vectors")!
        let cases = try #require(try JSON(parsing: Data(contentsOf: url))["cases"]?.array)
        #expect(cases.count > 3)
        for entry in cases {
            let server = FakeServer { request, _ in
                let part = entry[request.url!.path() == "/identity/connect/token" ? "refresh" : "device_status"]
                let status = part?["status"]?.int ?? 500
                if status == 200 { return reply(200, .object(["access_token": .string("new"), "expires_in": .int(7200)])) }
                return reply(status, part?["body"] ?? .object([:]))
            }
            let api = VaultAPI(session: session(expires: .distantPast), transport: { request in
                request.url!.path() == "/api/accounts/revision-date"
                    ? HTTPReply(status: 200, body: Data("1".utf8)) : try await server.transport(request)
            }, save: { _ in })
            var erases = false
            do { _ = try await api.revision() } catch VaultError.deviceRemoved { erases = true } catch {}
            #expect(erases == entry["erase"]?.bool, "\(entry["name"]?.string ?? "")")
        }
    }

    @Test func anEndedSignInWithoutRefreshAsksAgain() async throws {
        let server = FakeServer { _, _ in reply(401) }
        let api = VaultAPI(session: session(refresh: nil), transport: server.transport, save: { _ in })
        await #expect(throws: VaultError.signInAgain) { _ = try await api.sync() }
        await #expect(throws: VaultError.notAVault) { try await api.trashItem("../accounts") }
    }

    @Test func passwordSignInWithASecondStep() async throws {
        let vectors = try Vectors.load("v1"), key = try Vectors.userKey(vectors)
        let password = try #require(vectors["password"]?.string)
        let sealed = try #require(vectors["masters"]?.array?.first?["key"]?.string)
        let master = try MasterKey(password: password, email: "v@example.test", kdf: .pbkdf2(iterations: 600_000))
        let hash = try master.loginHash()
        let server = FakeServer { request, _ in
            if request.url!.path().hasSuffix("prelogin") {
                return reply(200, .object(["kdf": .int(0), "kdfIterations": .int(600_000)]))
            }
            let form = URLComponents(string: "?" + String(decoding: request.httpBody!, as: UTF8.self))!.queryItems!
            func value(_ name: String) -> String? { form.first { $0.name == name }?.value }
            #expect(!String(decoding: request.httpBody!, as: UTF8.self).contains("horse"))
            guard value("password") == hash else {
                return reply(400, .object(["errorModel": .object(["message": .string("Username or password is incorrect.")])]))
            }
            guard value("two_factor_token") == "123456" else {
                return reply(400, .object(["error": .string("invalid_grant"), "TwoFactorProviders2": .object(["0": .null, "7": .null])]))
            }
            return reply(200, .object(["access_token": .string("t"), "expires_in": .int(60), "refresh_token": .string("r"), "Key": .string(sealed)]))
        }
        let phone = PhoneInfo(id: "d", name: "iPhone")
        let address = ServerAddress(typed: "vault.example.test")!
        let wrong = PasswordSignIn(server: address, email: "v@example.test", phone: phone, transport: server.transport)
        await #expect(throws: VaultError.refused("Username or password is incorrect.")) { _ = try await wrong.start(password: "x") }
        let signIn = PasswordSignIn(server: address, email: " V@Example.test ", phone: phone, transport: server.transport)
        await #expect(throws: VaultError.secondFactor([.authenticator])) { _ = try await signIn.start(password: password) }
        let (session, opened) = try await signIn.finish((.authenticator, "123 456"))
        #expect(opened.encoded == key.encoded)
        #expect(session.refreshToken == "r" && session.email == "v@example.test")
        #expect("\(session)" == "Session(redacted)")
    }

    /// After a lost answer the same token is sent once more at once, while the server still repeats its answer.
    @Test func aLostRefreshAnswerIsAskedForAgain() async throws {
        let server = FakeServer { request, count in
            guard request.url!.path() == "/identity/connect/token" else { return HTTPReply(status: 200, body: Data("1".utf8)) }
            #expect(String(decoding: request.httpBody!, as: UTF8.self).contains("refresh_token=old-refresh"))
            if count == 1 { throw VaultError.unreachable }
            return reply(200, .object(["access_token": .string("new"), "expires_in": .int(7200), "refresh_token": .string("next")]))
        }
        let saved = Saved()
        let api = VaultAPI(session: session(expires: .distantPast), transport: server.transport, save: saved.add)
        #expect(try await api.revision() == 1)
        #expect(saved.all.map(\.refreshToken) == ["next"])

        let gone = FakeServer { _, _ in throw VaultError.unreachable }
        let offline = VaultAPI(session: session(expires: .distantPast), transport: gone.transport, save: saved.add)
        await #expect(throws: VaultError.unreachable) { _ = try await offline.revision() }
        #expect(gone.requests.count == 2 && saved.all.count == 1)
    }

    @Test func weakerSettingsThanBeforeGetNothing() async throws {
        let argon = KDF.argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)
        let cases: [(before: KDF, now: KDF, salt: String?, passes: Bool)] = [
            (.pbkdf2(iterations: 600_000), .pbkdf2(iterations: 100_000), nil, false),
            (.pbkdf2(iterations: 100_000), .pbkdf2(iterations: 100_000), nil, true),
            (.pbkdf2(iterations: 100_000), .pbkdf2(iterations: 100_000), "a@example.test", true),
            (.pbkdf2(iterations: 100_000), .pbkdf2(iterations: 100_000), "other", false),
            (.pbkdf2(iterations: 100_000), .pbkdf2(iterations: 100_001), nil, true),
            (.pbkdf2(iterations: 600_000), argon, nil, true),
            (.pbkdf2(iterations: 600_000), .argon2id(iterations: 2, memoryMiB: 15, parallelism: 1), nil, false),
            (argon, .argon2id(iterations: 6, memoryMiB: 32, parallelism: 4), nil, true),
            (argon, .argon2id(iterations: 2, memoryMiB: 64, parallelism: 4), nil, false),
            (argon, .pbkdf2(iterations: 10_000_000), nil, false),
        ]
        for (before, now, salt, passes) in cases {
            let server = FakeServer { request, _ in
                guard request.url!.path().hasSuffix("prelogin") else { return reply(400) }
                var answer: JSON = switch now {
                case .pbkdf2(let iterations): .object(["kdf": .int(0), "kdfIterations": .int(Int64(iterations))])
                case .argon2id(let iterations, let memory, let parallelism): .object([
                        "kdf": .int(1), "kdfIterations": .int(Int64(iterations)), "kdfMemory": .int(Int64(memory)),
                        "kdfParallelism": .int(Int64(parallelism)),
                    ])
                }
                answer["salt"] = .optional(salt)
                return reply(200, answer)
            }
            var earlier = session()
            earlier.stretching = Stretching(kdf: before, salt: "a@example.test")
            let phone = PhoneInfo(id: "d", name: "p")
            let signIn = PasswordSignIn(
                server: earlier.server, email: "A@example.test", phone: phone, earlier: earlier, transport: server.transport
            )
            do { _ = try await signIn.start(password: "x"); Issue.record("Signed in") } catch {
                #expect((error as? VaultError == .weakerKDF) == !passes, "\(before) \(now)")
            }
            #expect(server.requests.count == (passes ? 2 : 1))
        }
    }

    @Test func anEditMustKnowTheServersVersion() async throws {
        let id = UUID().uuidString, body = JSON.object(["lastKnownRevisionDate": .string("2026-12-01T10:00:00.1Z")]).data
        for (current, passes) in [("2026-12-01T10:00:00.1Z", true), ("2026-12-01T10:00:00.9Z", false), (nil, false)] {
            let server = FakeServer { _, _ in reply(200, .object(["revisionDate": .optional(current)])) }
            let api = VaultAPI(session: session(), transport: server.transport, save: { _ in })
            do { _ = try await api.saveItem(body, id: id); #expect(passes) } catch VaultError.changedElsewhere { #expect(!passes) }
            #expect(server.requests.map(\.httpMethod) == (passes ? ["GET", "PUT"] : ["GET"]))
        }
    }

    @Test func offlineCopy() throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = StoredKey(key: try VaultKey(encoded: Data.random(64))), cache = VaultCache(directory: directory)
        #expect(try cache.load(key: key) == nil && cache.keyID() == nil)
        let content = VaultCache.Content(sync: Data("secret folder".utf8), revision: 7)
        try cache.save(content, key: key)
        #expect(try cache.load(key: key) == content && cache.keyID() == key.id)
        #expect(try cache.load(key: StoredKey(id: key.id, key: VaultKey(encoded: Data.random(64)))) == nil)
        #expect(cache.load(key: StoredKey(key: key.key)) == nil)
        let file = directory.appending(path: "vault.sealed")
        #expect(try Data(contentsOf: file).range(of: Data("secret folder".utf8)) == nil)
        cache.erase()
        #expect(!FileManager.default.fileExists(atPath: file.path()))
    }
}
