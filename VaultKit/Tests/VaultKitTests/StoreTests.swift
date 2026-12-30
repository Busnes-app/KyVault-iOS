import Foundation
import Synchronization
import Testing
@testable import VaultKit

/// A keychain made of a dictionary, which can refuse.
private final class FakeSecrets: PhoneSecrets {
    struct Content { var session: Session?, keys: [UUID: VaultKey] = [:], refusesSession = false, refusesKey = false }
    let content = Mutex(Content())
    /// Runs before each write, to look at what lies on the phone if the app ends there.
    let beforeKey = Mutex<(@Sendable () -> Void)?>(nil)

    func saveSession(_ session: Session) throws {
        try content.withLock { if $0.refusesSession { throw VaultError.storage } else { $0.session = session } }
    }
    func addUserKey(_ key: StoredKey) throws {
        beforeKey.withLock { $0 }?()
        try content.withLock { if $0.refusesKey { throw VaultError.noPasscode } else { $0.keys[key.id] = key.key } }
    }
    func removeUserKey(_ id: UUID) { content.withLock { $0.keys[id] = nil } }
    func erase() { content.withLock { $0.session = nil; $0.keys = [:] } }

    var token: String? { content.withLock { $0.session?.accessToken } }
    var ids: Set<UUID> { content.withLock { Set($0.keys.keys) } }
}

@Suite struct StoreTests {
    private let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    private let secrets = FakeSecrets()
    private var cache: VaultCache { VaultCache(directory: directory) }

    init() throws { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }

    private func key() throws -> StoredKey { StoredKey(key: try VaultKey(encoded: Data.random(64))) }
    private func content(_ text: String) -> VaultCache.Content { .init(sync: Data(text.utf8), revision: 1) }
    private func session(_ token: String) -> Session {
        Session(
            server: ServerAddress(typed: "vault.example.test")!, email: "", userID: nil, deviceID: "d", accessToken: token,
            expires: .now, refreshToken: nil, isKrotri: false
        )
    }

    private func signedIn(_ key: StoredKey) throws -> SignInStore {
        let store = SignInStore(secrets, cache: cache, isStored: false)
        try store.activate(session("one"), key: key, content: content("one"), replacing: nil)
        return store
    }

    /// What unlocking finds.
    private var opened: String? {
        guard let id = try? cache.keyID(), let key = secrets.content.withLock({ $0.keys[id] }) else { return nil }
        return cache.load(key: StoredKey(id: id, key: key)).map { String(decoding: $0.sync, as: UTF8.self) }
    }

    @Test func aRepeatedSignInReplacesTheFirst() throws {
        let first = try key(), second = try key(), old = try signedIn(first)
        #expect(opened == "one" && secrets.token == "one")
        let new = SignInStore(secrets, cache: cache, isStored: false)
        try new.save(session("too early"))
        #expect(secrets.token == "one")
        try new.activate(session("two"), key: second, content: content("two"), replacing: old)
        #expect(opened == "two" && secrets.token == "two" && secrets.ids == [second.id])
        #expect(throws: VaultError.signInAgain) { try old.save(session("late")) }
        #expect(throws: VaultError.cancelled) { try old.save(content("late"), key: first) }
        #expect(opened == "two" && secrets.token == "two")
    }

    @Test(arguments: ["key", "copy", "session"]) func aFailedRepeatKeepsTheVault(_ failing: String) throws {
        let first = try key(), old = try signedIn(first)
        let next = directory.appending(path: "vault.sealed.next")
        switch failing {
        case "key": secrets.content.withLock { $0.refusesKey = true }
        case "copy": try FileManager.default.createDirectory(at: next, withIntermediateDirectories: false)
        default: secrets.content.withLock { $0.refusesSession = true }
        }
        let new = SignInStore(secrets, cache: cache, isStored: false)
        #expect(throws: VaultError.self) {
            try new.activate(session("two"), key: key(), content: content("two"), replacing: old)
        }
        // The newer copy is fine too once it was written: it belongs to the same person.
        #expect(opened == (failing == "session" ? "two" : "one") && secrets.token == "one" && secrets.ids.contains(first.id))
        // The earlier sign-in goes on, with its own key.
        secrets.content.withLock { $0.refusesKey = false; $0.refusesSession = false }
        try? FileManager.default.removeItem(at: next)
        try old.save(session("three"))
        try old.save(content("three"), key: first)
        #expect(opened == "three" && secrets.token == "three")
    }

    /// A change the server took must be here after locking, even when no sync brings it.
    @Test func anAcceptedChangeStays() throws {
        let vectors = try Vectors.load("v1"), key = StoredKey(key: try Vectors.userKey(vectors)), store = try signedIn(key)
        let sync = try Vectors.sync(vectors), all = try JSON(parsing: sync)["ciphers"]!.array!
        try store.save(.init(sync: sync, revision: 7), key: key)
        var changed = all[0], added = all[0]
        changed["favorite"] = .bool(changed["favorite"]?.bool != true)
        added["id"] = .string("new")
        for answer in [changed, added] { try store.save(change: answer.data, key: key) }
        let content = try #require(cache.load(key: key)), after = try JSON(parsing: content.sync)["ciphers"]!.array!
        #expect(content.revision == 7 && after.count == all.count + 1)
        #expect(after.contains(changed) && after.contains(added) && !after.contains(all[0]) && after.contains(all[1]))
        #expect(try Vault(sync: content.sync, userKey: key.key).items.count == all.count + 1)
        #expect(throws: CryptoError.self) { try store.save(change: Data("{}".utf8), key: key) }
        #expect(cache.load(key: key) == content)
        store.erase()
        #expect(throws: VaultError.cancelled) { try store.save(change: added.data, key: key) }
        #expect(try cache.keyID() == nil)
    }

    /// An answer this phone can't read never takes the place of an item it can read, whether the vault is open or locked.
    @Test(arguments: ["key", "type"]) func anUnreadableAnswerChangesNothing(_ spoiled: String) throws {
        let vectors = try Vectors.load("v1"), key = StoredKey(key: try Vectors.userKey(vectors)), store = try signedIn(key)
        var sync = try JSON(parsing: Vectors.sync(vectors))
        let item = sync["ciphers"]!.array!.first { $0["organizationId"]?.string == nil }!
        sync["ciphers"] = .array([item])
        try store.save(.init(sync: sync.data, revision: 7), key: key)
        let before = try #require(cache.load(key: key))
        var open = try Vault(sync: before.sync, userKey: key.key)
        let items = open.items
        #expect(items.count == 1 && items[0].content != nil)

        var answer = item
        answer[spoiled] = spoiled == "key" ? .string("9.AAAA") : .int(99)
        #expect(throws: VaultError.unreadable) { try open.replace(with: answer.data) }
        #expect(open.items == items)
        #expect(throws: VaultError.unreadable) { try store.save(change: answer.data, key: key) }
        // The full sync that follows is refused as well.
        sync["ciphers"] = .array([answer])
        #expect(throws: VaultError.unreadable) { try Vault(sync: sync.data, userKey: key.key, isNew: true, replacing: open) }
        #expect(cache.load(key: key) == before)
        #expect(try Vault(sync: #require(cache.load(key: key)).sync, userKey: key.key).items == items)
    }

    /// An item in a newer format can still be moved or made a favourite.
    @Test func anItemThatWasNeverReadableMayChange() throws {
        let vectors = try Vectors.load("v1"), key = StoredKey(key: try Vectors.userKey(vectors)), store = try signedIn(key)
        var sync = try JSON(parsing: Vectors.sync(vectors)), item = sync["ciphers"]!.array![0]
        item["key"] = .string("9.AAAA")
        item["favorite"] = .bool(false)
        sync["ciphers"] = .array([item])
        try store.save(.init(sync: sync.data, revision: 7), key: key)
        item["favorite"] = .bool(true)
        try store.save(change: item.data, key: key)
        let after = try Vault(sync: #require(cache.load(key: key)).sync, userKey: key.key).items
        #expect(after.count == 1 && after[0].isFavorite && after[0].content == nil)
    }

    @Test func aFailedFirstSignInLeavesNothing() throws {
        secrets.content.withLock { $0.refusesSession = true }
        #expect(throws: VaultError.storage) { _ = try signedIn(key()) }
        #expect(try secrets.ids.isEmpty && secrets.token == nil && cache.keyID() == nil)
    }

    /// No key and no copy may lie on the phone while the app doesn't know of an account: AutoFill would open them.
    @Test func aFirstSignInBeginsWithTheSession() throws {
        let secrets = secrets, seen = Mutex<String?>(nil)
        secrets.beforeKey.withLock { $0 = { seen.withLock { $0 = secrets.token } } }
        _ = try signedIn(key())
        #expect(seen.withLock { $0 } == "one")
    }

    @Test func nothingIsWrittenAfterASignOut() async throws {
        for _ in 0..<50 {
            let key = try key(), store = try signedIn(key), late = content("late"), session = session("late")
            await withTaskGroup(of: Void.self) { group in
                for _ in 0..<4 {
                    group.addTask { try? store.save(late, key: key) }
                    group.addTask { try? store.save(session) }
                }
                group.addTask { store.erase() }
            }
            #expect(try secrets.ids.isEmpty && secrets.token == nil && cache.keyID() == nil)
        }
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path(percentEncoded: false)).isEmpty)
    }
}
