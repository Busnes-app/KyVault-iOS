import Foundation
import Testing
@testable import VaultKit

/// `Vectors/v1.json` and `v2.json` hold throwaway accounts made with another implementation of both formats.
enum Vectors {
    static func load(_ name: String) throws -> JSON {
        let url = try #require(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Vectors"))
        return try JSON(parsing: Data(contentsOf: url))
    }

    static func userKey(_ vectors: JSON) throws -> VaultKey {
        try VaultKey(encoded: #require(vectors["userKey"]?.string.flatMap { Data(base64Encoded: $0) }))
    }

    /// What a server would answer to a sync of these accounts.
    static func sync(_ vectors: JSON) throws -> Data {
        var ciphers: [JSON] = []
        for (index, item) in (vectors["items"]?.array ?? []).enumerated() {
            var cipher = try #require(item["enc"]?["cipher"])
            cipher["id"] = .string("item-\(index)")
            cipher["revisionDate"] = .string("2026-12-01T10:00:00.123456Z")
            ciphers.append(cipher)
        }
        var profile: JSON = .object(["id": vectors["userId"]!, "email": .string("v@example.test")])
        profile["privateKey"] = vectors["privateKey"]
        if let id = vectors["orgId"], let key = vectors["orgKey"] {
            profile["organizations"] = .array([.object(["id": id, "key": key, "name": .string("Team")])])
        }
        var folder = try #require(vectors["folder"])
        folder["id"] = .string("folder")
        return JSON.object(["profile": profile, "ciphers": .array(ciphers), "folders": .array([folder])]).data
    }

    static func vault(_ name: String) throws -> Vault {
        let vectors = try load(name)
        return try Vault(sync: sync(vectors), userKey: userKey(vectors))
    }
}

@Suite struct FormatTests {
    @Test(arguments: ["v1", "v2"]) func readsEveryItem(_ name: String) throws {
        let vectors = try Vectors.load(name), vault = try Vectors.vault(name)
        #expect(vault.folders.map(\.name) == ["Work"])
        let items = try #require(vectors["items"]?.array)
        #expect(vault.items.count == items.count)
        for (index, item) in items.enumerated() {
            let view = try #require(item["view"]), read = try #require(vault.items.first { $0.id == "item-\(index)" })
            let content = try #require(read.content)
            #expect(content.name == view["name"]?.string)
            #expect(content.notes == view["notes"]?.string ?? "")
            for field in read.kind.fields {
                #expect(content[field.id] == view[read.kind.field]?[field.id]?.string ?? "", "\(field.id)")
            }
            #expect(content.uris.map(\.uri) == (view["login"]?["uris"]?.array ?? []).map { $0["uri"]?.string })
            #expect(content.fields.map(\.name) == (view["fields"]?.array ?? []).map { $0["name"]?.string ?? "" })
            #expect(content.history.map(\.password) == (view["passwordHistory"]?.array ?? []).map { $0["password"]?.string })
        }
    }

    @Test func masterPasswordOpensTheAccount() throws {
        let vectors = try Vectors.load("v1"), key = try Vectors.userKey(vectors)
        let kdfs: [KDF] = [.pbkdf2(iterations: 600_000), .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)]
        for (kdf, master) in zip(kdfs, try #require(vectors["masters"]?.array)) {
            let sealed = try #require(master["key"]?.string), email = try #require(vectors["email"]?.string)
            let right = try MasterKey(password: vectors["password"]!.string!, email: email, kdf: kdf)
            #expect(try right.openUserKey(sealed) == key)
            let wrong = try MasterKey(password: "wrong", email: email, kdf: kdf)
            #expect(throws: CryptoError.wrongKey) { try wrong.openUserKey(sealed) }
        }
    }

    @Test func refusesWeakOrExhaustingKDFs() {
        for kdf in [KDF.pbkdf2(iterations: 1), .pbkdf2(iterations: 5_000), .argon2id(iterations: 3, memoryMiB: 1, parallelism: 4),
                    .argon2id(iterations: 3, memoryMiB: 100_000, parallelism: 4)] {
            #expect(throws: CryptoError.unsupported) { try MasterKey(password: "a", email: "b", kdf: kdf) }
        }
    }

    @Test(arguments: ["v1", "v2"]) func anEditKeepsTheRest(_ name: String) throws {
        var vault = try Vectors.vault(name)
        let item = try #require(vault.items.first { $0.id == "item-0" }), old = try #require(item.content)
        var edited = old
        edited["password"] = "new one"
        edited.name = "Renamed"
        let saved = try save(edited, item.id, in: &vault)
        #expect(saved.name == "Renamed")
        #expect(saved["password"] == "new one")
        #expect(saved.history.map(\.password) == [old.password, "old"])
        #expect(saved.uris == old.uris && saved.fields == old.fields && saved.totp == old.totp && saved.notes == old.notes)
    }

    @Test(arguments: ["v1", "v2"]) func savesNewItemsOfEveryKind(_ name: String) throws {
        var vault = try Vectors.vault(name)
        for kind in ItemKind.allCases {
            var content = ItemContent(kind: kind)
            content.name = "New \(kind)"
            for field in kind.fields { content[field.id] = "value of \(field.id)" }
            content.fields = [CustomField(name: "a", value: "b", kind: .hidden)]
            if kind == .login { content.uris = [LoginURI(uri: "https://a.test", match: 3), LoginURI(uri: "b.test")] }
            #expect(try save(content, nil, in: &vault) == content)
        }
    }

    @Test func fieldsThisAppDoesNotKnowSurviveAnEdit() throws {
        for name in ["v1", "v2"] {
            let vectors = try Vectors.load(name), key = try Vectors.userKey(vectors)
            let vault = try Vectors.vault(name)
            let before = try document(JSON(parsing: Vectors.sync(vectors))["ciphers"]!.array![0], key)
            let item = try #require(vault.items.first { $0.id == "item-0" })
            var edited = try #require(item.content)
            edited.notes = "changed"
            let body = try JSON(parsing: vault.saveRequest(edited, of: item, folderID: nil, favorite: false, needsCheck: false))
            let after = try document(body, key)
            // Only the notes differ, byte for byte, in the opened document or the encrypted fields.
            switch (before, after) {
            case (.left(let old), .left(var new)):
                var content = try #require(new["content"])
                #expect(content["notes"]?.text == "changed")
                content.set("notes", old["content"]!["notes"]!)
                new.set("content", content)
                #expect(new == old)
            case (.right(let old), .right):
                #expect(body["name"] == old["name"] && body["login"] == old["login"] && body["key"] == old["key"])
                #expect(body["notes"] != old["notes"])
            default: Issue.record("The format changed")
            }
        }
    }

    @Test func unknownPartsOfListEntriesSurviveAnEdit() throws {
        let vectors = try Vectors.load("v1"), key = try Vectors.userKey(vectors)
        var sync = try JSON(parsing: Vectors.sync(vectors)), ciphers = sync["ciphers"]!.array!
        var login = ciphers[0]["login"]!
        func seal(_ text: String) throws -> JSON { .string(try EncString.encrypt(text, key: key)) }
        ciphers[0]["key"] = nil
        login = .object([
            "username": try seal("me"), "password": try seal("p"),
            "uris": .array([
                .object(["uri": try seal("https://a.test"), "match": .null, "later": .int(1)]),
                .object(["uri": try seal("https://b.test"), "match": .int(7), "later": .int(2)]),
                .object(["uri": try seal("https://c.test"), "match": .null, "later": .int(3)]),
                .object(["app": .string("another kind of entry")]),
            ]),
        ])
        ciphers[0]["login"] = login
        ciphers[0]["name"] = try seal("n")
        ciphers[0]["notes"] = .null
        ciphers[0]["fields"] = .array([.object(["name": try seal("f"), "value": try seal("v"), "type": .int(9), "later": .int(4)])])
        ciphers[0]["passwordHistory"] = .array([.object(["password": try seal("o"), "lastUsedDate": .string("x"), "later": .int(5)]), .object(["later": .int(6)])])
        sync["ciphers"] = .array([ciphers[0]])
        let vault = try Vault(sync: sync.data, userKey: key), item = vault.items[0]
        var edited = try #require(item.content)
        edited["password"] = "new"
        edited.uris.remove(at: 0)
        edited.uris.swapAt(0, 1)
        edited.uris[1].uri = "https://bb.test"
        edited.fields[0].value = "w"
        let body = try JSON(parsing: vault.saveRequest(edited, of: item, folderID: nil, favorite: false, needsCheck: false))
        let uris = try #require(body["login"]?["uris"]?.array), before = login["uris"]!.array!
        #expect(uris.count == 3 && uris[0] == before[2] && uris[2] == before[3])
        #expect(uris[1]["later"] == .int(2) && uris[1]["match"] == .int(7) && uris[1]["uri"] != before[1]["uri"])
        #expect(body["fields"]?.array?.first?["later"] == .int(4) && body["fields"]?.array?.first?["type"] == .int(9))
        #expect(body["passwordHistory"]?.array?.dropFirst().map { $0["later"] } == [.int(5), .int(6)])
        edited.uris = []
        let emptied = try JSON(parsing: vault.saveRequest(edited, of: item, folderID: nil, favorite: false, needsCheck: false))
        #expect(emptied["login"]?["uris"]?.array == [before[3]])
    }

    @Test func unknownPartsOfSealedListEntriesSurviveAnEdit() throws {
        func entry(_ pairs: [(String, CBOR)]) -> CBOR { .map(pairs.map { (.text($0.0), $0.1) }) }
        var document = ItemContent.emptyDocument(.login)
        var content = document["content"]!, part = content["typeData"]!
        part.set("uris", .array([
            entry([("uri", .text("a")), ("later", .int(1))]), entry([("uri", .text("b")), ("later", .int(2))]), entry([("later", .int(4))]),
        ]))
        content.set("typeData", part)
        content.set("fields", .array([entry([("name", .text("f")), ("type", .int(9)), ("later", .int(3))])]))
        document.set("content", content)
        let old = try ItemContent(document: document, kind: .login)
        var edited = old
        edited.uris.removeFirst()
        edited.uris[0].match = 3
        edited.fields[0].name = "g"
        try edited.write(into: &document, old: old, now: .now)
        let after = document["content"]!
        #expect(after["typeData"]!["uris"] == .array([entry([("uri", .text("b")), ("later", .int(2)), ("match", .int(3))]), entry([("later", .int(4))])]))
        #expect(after["fields"] == .array([entry([("name", .text("g")), ("type", .int(9)), ("later", .int(3))])]))
    }

    /// A format from the future is neither shown as an older one nor written over.
    @Test func unknownFormatsAreLeftAlone() throws {
        for name in ["v1", "v2"] {
            let vectors = try Vectors.load(name), key = try Vectors.userKey(vectors)
            let sync = try JSON(parsing: Vectors.sync(vectors)), cipher = sync["ciphers"]!.array![0]
            func read(_ data: JSON?, bare: Bool = false) throws -> VaultItem {
                var changed = cipher, answer = sync
                changed["data"] = data
                if bare { changed["name"] = nil; changed["login"] = nil }
                answer["ciphers"] = .array([changed])
                return try Vault(sync: answer.data, userKey: key).items[0]
            }
            let future = JSON.object(["format_version": .int(2), "blob": .string("x")])
            for data in [.string(String(decoding: future.data, as: UTF8.self)), future, .string("new"), .string(""), .int(1), .array([])] {
                let item = try read(data)
                #expect(item.content == nil, "\(name) \(data)")
            }
            #expect(try read(nil, bare: true).content == nil)
            #expect(try read(.object(["name": .string("x")]), bare: true).content == nil)
        }
        // What some servers put beside the older format.
        let vectors = try Vectors.load("v1")
        var sync = try JSON(parsing: Vectors.sync(vectors)), cipher = sync["ciphers"]!.array![0]
        for data in [JSON.object(["Name": .string("x")]), .string("{\"Name\":\"x\"}"), .null] {
            cipher["data"] = data
            sync["ciphers"] = .array([cipher])
            let vault = try Vault(sync: sync.data, userKey: Vectors.userKey(vectors)), item = vault.items[0]
            let content = try #require(item.content)
            let body = try JSON(parsing: vault.saveRequest(content, of: item, folderID: nil, favorite: false, needsCheck: false))
            #expect(body["data"] == nil && body["name"] == cipher["name"])
        }
    }

    /// The readable copy on the phone must not give way to one its key does not open.
    @Test(arguments: ["v1", "v2"]) func aVaultUnderAnotherKeyIsRefused(_ name: String) throws {
        let vectors = try Vectors.load(name), key = try Vectors.userKey(vectors), sync = try Vectors.sync(vectors)
        let other = try Vectors.userKey(Vectors.load(name == "v1" ? "v2" : "v1"))
        _ = try Vault(sync: sync, userKey: key, isNew: true)
        for wrong in [other, try VaultKey(encoded: Data.random(64))] {
            #expect(throws: VaultError.otherKey) { try Vault(sync: sync, userKey: wrong, isNew: true) }
        }
        // One damaged item and one of an unknown format do not lock the person out of the rest.
        var answer = try JSON(parsing: sync), ciphers = answer["ciphers"]!.array!
        ciphers[0]["key"] = .string("2.AAAA|AAAA|AAAA")
        ciphers[1]["data"] = .object(["format_version": .int(2)])
        answer["ciphers"] = .array(ciphers)
        let vault = try Vault(sync: answer.data, userKey: key, isNew: true)
        #expect(vault.items.count { $0.content == nil } == 2)
        // An encryption this app does not know tells nothing, but something has to open.
        let own = ciphers[2...].first { $0["organizationId"]?.string == nil }!
        func sealed(_ key: String) -> JSON { var item = own; item["key"] = .string(key); return item }
        func copy(_ items: [JSON]) -> Data {
            var answer = answer
            answer["ciphers"] = .array(items)
            answer["folders"] = .array([])
            return answer.data
        }
        _ = try Vault(sync: copy([own, sealed("9.AAAA"), sealed("9.AAAA")]), userKey: key, isNew: true)
        // An item key that opens and is no key reads nothing.
        let noKey = try EncString.encrypt("no key", key: key)
        for items in [[sealed("9.AAAA")], [sealed(noKey)], [own, sealed(noKey), sealed(noKey)]] {
            #expect(throws: VaultError.otherKey) { try Vault(sync: copy(items), userKey: key, isNew: true) }
        }
        // Without own items and folders, the private key tells.
        answer["ciphers"] = .array([])
        answer["folders"] = .array([])
        var profile = answer["profile"]!
        profile["privateKey"] = .string(try EncString.encrypt("a private key", key: key))
        answer["profile"] = profile
        _ = try Vault(sync: answer.data, userKey: key, isNew: true)
        #expect(throws: VaultError.otherKey) { try Vault(sync: answer.data, userKey: other, isNew: true) }
        // It does not make up for an item under another key.
        let foreign = try JSON(parsing: Vectors.sync(Vectors.load(name == "v1" ? "v2" : "v1")))["ciphers"]!.array![0]
        answer["ciphers"] = .array([foreign])
        #expect(throws: VaultError.otherKey) { try Vault(sync: answer.data, userKey: key, isNew: true) }
        answer["ciphers"] = .array([])
        // An empty vault without one fits every key.
        profile["privateKey"] = nil
        answer["profile"] = profile
        _ = try Vault(sync: answer.data, userKey: other, isNew: true)
    }

    /// The copy on the phone stays when the server's makes most items unreadable, a few of them at a time or all at once.
    @Test func aReadableCopyIsNotSpoiled() throws {
        let vectors = try Vectors.load("v1"), key = try Vectors.userKey(vectors), sync = try JSON(parsing: Vectors.sync(vectors))
        let own = sync["ciphers"]!.array!.first { $0["organizationId"]?.string == nil }!
        /// Five items, some of them spoiled or missing.
        func copy(spoiled: Set<Int> = [], gone: Set<Int> = [], kind: Int64? = nil, key: String = "9.AAAA") -> Data {
            var answer = sync
            answer["ciphers"] = .array((0..<5).filter { !gone.contains($0) }.map {
                var item = own
                item["id"] = .string("item-\($0)")
                if spoiled.contains($0) {
                    if let kind { item["type"] = .int(kind) } else { item["key"] = .string(key) }
                }
                return item
            })
            return answer.data
        }
        func take(_ new: Data, over old: Vault?) throws -> Vault { try Vault(sync: new, userKey: key, isNew: true, replacing: old) }

        let good = try take(copy(), over: nil), two = try take(copy(spoiled: [0, 1]), over: good)
        #expect(two.items.count { $0.content == nil } == 2)
        #expect(throws: VaultError.unreadable) { try take(copy(spoiled: [0, 1, 2]), over: good) }
        #expect(throws: VaultError.unreadable) { try take(copy(spoiled: [0, 1, 2]), over: two) }
        #expect(throws: VaultError.unreadable) { try take(copy(spoiled: [0, 1, 2], kind: 99), over: good) }
        // Most under a wrong key, while the account's own key still fits: a new sign-in would not help.
        #expect(throws: VaultError.unreadable) { try take(copy(spoiled: Set(0..<5), key: "2.AAAA|AAAA|AAAA"), over: good) }
        #expect(throws: VaultError.otherKey) { try take(copy(spoiled: Set(0..<5), key: "2.AAAA|AAAA|AAAA"), over: nil) }
        #expect(throws: VaultError.otherKey) {
            try Vault(sync: copy(), userKey: VaultKey(encoded: Data.random(64)), isNew: true, replacing: good)
        }
        // Deleting is no spoiling, and what was never readable here is no loss.
        #expect(try take(copy(gone: [0, 1, 2, 3]), over: good).items.count == 1)
        let bad = try take(copy(spoiled: [0, 1, 2]), over: nil)
        _ = try take(copy(spoiled: [0, 1, 2]), over: bad)
        _ = try take(copy(), over: bad)
    }

    /// With organization items only, a copy that opens none of them is refused, whatever the reason.
    @Test func aSharedVaultNeedsItsOrganizationKey() throws {
        let vectors = try Vectors.load("v1"), key = try Vectors.userKey(vectors)
        var sync = try JSON(parsing: Vectors.sync(vectors))
        let mixed = sync, shared = sync["ciphers"]!.array!.filter { $0["organizationId"]?.string != nil }
        #expect(!shared.isEmpty)
        sync["ciphers"] = .array(shared)
        sync["folders"] = .array([])
        let vault = try Vault(sync: sync.data, userKey: key, isNew: true)
        #expect(vault.items.allSatisfy { $0.content != nil })

        func with(_ sync: JSON, _ change: (inout JSON) -> Void) -> Data {
            var sync = sync, profile = sync["profile"]!
            change(&profile)
            sync["profile"] = profile
            return sync.data
        }
        func otherOrganizationKey(_ profile: inout JSON) {
            var organization = profile["organizations"]!.array![0]
            organization["key"] = .string("4.AAAA")
            profile["organizations"] = .array([organization])
        }
        for broken in [with(sync, otherOrganizationKey), with(sync) { $0["organizations"] = .array([]) },
                       with(sync) { $0["privateKey"] = nil }] {
            #expect(throws: VaultError.otherKey) { try Vault(sync: broken, userKey: key, isNew: true) }
        }
        // Beside own items, it holds up nothing.
        _ = try Vault(sync: with(mixed, otherOrganizationKey), userKey: key, isNew: true)
    }

    @Test(arguments: ["4.||", "4.", "4.|", "6.|x", ".", "", "4.AAAA"]) func aBrokenOrganizationKeyIsPassedOver(_ sealed: String) throws {
        let vectors = try Vectors.load("v1")
        var sync = try JSON(parsing: Vectors.sync(vectors)), profile = sync["profile"]!
        profile["organizations"] = .array([.object(["id": .string("o"), "key": .string(sealed), "name": .string("Team")])])
        sync["profile"] = profile
        #expect(try Vault(sync: sync.data, userKey: Vectors.userKey(vectors)).organizations.isEmpty)
    }

    @Test(arguments: ["v1", "v2"]) func anEditOfAnotherVersionIsRefused(_ name: String) throws {
        var vault = try Vectors.vault(name)
        let item = try #require(vault.items.first { $0.id == "item-0" }), content = try #require(item.content)
        var cipher = try JSON(parsing: Vectors.sync(Vectors.load(name)))["ciphers"]!.array![0]
        cipher["revisionDate"] = .string("2026-12-01T10:00:00.123457Z")
        _ = try vault.replace(with: cipher.data)
        #expect(throws: VaultError.changedElsewhere) {
            try vault.saveRequest(content, of: item, folderID: nil, favorite: false, needsCheck: false)
        }
        cipher["revisionDate"] = nil
        let undated = try vault.replace(with: cipher.data)
        #expect(throws: VaultError.changedElsewhere) {
            try vault.saveRequest(content, of: undated, folderID: nil, favorite: false, needsCheck: false)
        }
    }

    /// With `INTEROP_OUT` set, writes what the app would send, so that other software can try to open it.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["INTEROP_OUT"] != nil)) func writeInteropFile() throws {
        var out: JSON = .object([:])
        for name in ["v1", "v2"] {
            let vault = try Vectors.vault(name)
            var saved: [JSON] = []
            for item in vault.items {
                var content = try #require(item.content)
                content.name += " edited"
                content.notes = "Notes ü"
                if item.kind == .login { content["password"] = "changed"; content.uris.append(LoginURI(uri: "https://new.test")) }
                saved.append(try JSON(parsing: vault.saveRequest(content, of: item, folderID: nil, favorite: true, needsCheck: true)))
            }
            for kind in ItemKind.allCases {
                var content = ItemContent(kind: kind)
                content.name = "New"
                for field in kind.fields { content[field.id] = "value of \(field.id)" }
                content.fields = [CustomField(name: "a", value: "b", kind: .hidden)]
                if kind == .login { content.uris = [LoginURI(uri: "https://a.test", match: 3)] }
                saved.append(try JSON(parsing: vault.saveRequest(content, of: nil, folderID: nil, favorite: false, needsCheck: false)))
            }
            out[name] = .array(saved)
        }
        try out.data.write(to: URL(filePath: ProcessInfo.processInfo.environment["INTEROP_OUT"]!))
    }

    @Test func aChangedByteIsRefused() throws {
        for (name, dot) in [("v1", "2."), ("v2", "7.")] {
            let key = try Vectors.userKey(Vectors.load(name)), sealed = try EncString.encrypt("secret", key: key)
            #expect(sealed.hasPrefix(dot))
            #expect(try EncString.decryptText(sealed, key: key) == "secret")
            var characters = Array(sealed)
            let index = characters.count - 9
            characters[index] = characters[index] == "A" ? "B" : "A"
            #expect(throws: (any Error).self) { try EncString.decrypt(String(characters), key: key) }
        }
        let old = try Vectors.userKey(Vectors.load("v1")), new = try Vectors.userKey(Vectors.load("v2"))
        #expect(throws: CryptoError.wrongKey) { try EncString.decrypt(EncString.encrypt("a", key: old), key: new) }
        #expect(throws: CryptoError.unsupported) { try EncString.decrypt("0.AAAA|AAAA", key: old) }
    }

    /// The document of a sealed item, or the cipher itself.
    private enum Either { case left(CBOR), right(JSON) }
    private func document(_ cipher: JSON, _ userKey: VaultKey) throws -> Either {
        guard let data = cipher["data"]?.string else { return .right(cipher) }
        let itemKey = try VaultKey(encoded: EncString.decrypt(#require(cipher["key"]?.string), key: userKey))
        return .left(try SealedItem.open(data, itemKey: itemKey))
    }

    private func save(_ content: ItemContent, _ id: String?, in vault: inout Vault) throws -> ItemContent {
        let item = id.flatMap { id in vault.items.first { $0.id == id } }
        var body = try JSON(parsing: vault.saveRequest(content, of: item, folderID: nil, favorite: false, needsCheck: false))
        body["id"] = .string(id ?? "new")
        body["revisionDate"] = .string("2026-12-02T10:00:00.5Z")
        return try #require(try vault.replace(with: body.data).content)
    }
}

/// Published values for the ciphers written here.
@Suite struct CipherTests {
    private func data(_ hex: String) -> Data {
        Data(stride(from: 0, to: hex.count, by: 2).map { offset in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        })
    }

    /// draft-irtf-cfrg-xchacha-03, A.3.1.
    @Test func xChaCha20Poly1305() throws {
        let plain = Data("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
        let sealed = try VaultKit.XChaCha20Poly1305.seal(
            plain, key: data("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
            nonce: data("404142434445464748494a4b4c4d4e4f5051525354555657"), aad: data("50515253c0c1c2c3c4c5c6c7")
        )
        #expect(sealed.suffix(16) == data("c0875924c1c7987947deafd8780acf49"))
    }

    /// C2SP XAES-256-GCM, both vectors.
    @Test func xAES256GCM() throws {
        let nonce = Data("ABCDEFGHIJKLMNOPQRSTUVWX".utf8), plain = Data("XAES-256-GCM".utf8)
        let first = try XAES256GCM.seal(plain, key: Data(repeating: 1, count: 32), nonce: nonce, aad: Data())
        #expect(first == data("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"))
        let second = try XAES256GCM.seal(plain, key: Data(repeating: 3, count: 32), nonce: nonce, aad: Data("c2sp.org/XAES-256-GCM".utf8))
        #expect(second == data("986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"))
    }

    @Test func cborRefusesDamage() {
        for hex in ["", "5f", "9affffffff", "bb7fffffffffffffff", "62ff", "61ff", "0000", String(repeating: "81", count: 40)] {
            #expect(throws: (any Error).self) { try CBOR(decoding: data(hex)) }
        }
    }
}
