import Foundation

public struct VaultItem: Identifiable, Equatable, Sendable {
    public let id: String
    public let kind: ItemKind
    /// Nil when this phone holds no key for it or does not know its format.
    public let content: ItemContent?
    public let organizationID: String?
    public let folderID: String?
    public let isFavorite: Bool
    /// The person asked to be checked again before its secrets are shown.
    public let needsCheck: Bool
    public let isDeleted: Bool
    public let isArchived: Bool
    public let canEdit: Bool
    public let canSeeSecrets: Bool
    public let canDelete: Bool
    public let attachments: Int
    public let created: Date?
    public let changed: Date?
    /// The server's own words for `changed`, which a save has to repeat exactly.
    let revision: String?

    public var name: String {
        guard let content else { return "Can't be read" }
        return content.name.isEmpty ? "No name" : content.name
    }

    public var subtitle: String {
        guard let content else { return "Open it in the web vault" }
        switch kind {
        case .login: return content.username
        case .card:
            let last = content["number"].filter(\.isNumber).suffix(4)
            return [content["brand"], last.count == 4 ? "•••• \(last)" : ""].filter { !$0.isEmpty }.joined(separator: " ")
        case .identity:
            return [content["firstName"], content["lastName"]].filter { !$0.isEmpty }.joined(separator: " ")
        case .bankAccount: return content["bankName"]
        case .sshKey: return content["fingerprint"]
        case .secureNote: return "Secure note"
        case .driversLicense, .passport: return content["issuingCountry"]
        }
    }

    public func matches(_ search: String) -> Bool {
        guard let content else { return false }
        return ([content.name, subtitle, content.notes] + content.uris.map(\.uri))
            .contains { $0.localizedStandardContains(search) }
    }
}

public struct VaultFolder: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
}

public struct VaultOrganization: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
}

/// The opened vault: a server's answer to `/api/sync` and the keys that read it. Lives in memory only.
public struct Vault: Sendable {
    public let userID: String
    public let email: String
    public private(set) var items: [VaultItem] = []
    public private(set) var folders: [VaultFolder] = []
    public private(set) var organizations: [VaultOrganization] = []

    private let userKey: VaultKey
    private var organizationKeys: [String: VaultKey] = [:]
    private var raw: [String: JSON] = [:]

    /// `isNew`: this comes from the server and is about to replace the copy on this phone. It is refused when most of it
    /// is encrypted with another key, so that a readable copy never gives way to one nobody can read here.
    /// `old`: the opened copy it would replace.
    public init(sync: Data, userKey: VaultKey, isNew: Bool = false, replacing old: Vault? = nil) throws {
        let answer = try JSON(parsing: sync)
        guard let profile = answer["profile"], let id = profile["id"]?.string, let ciphers = answer["ciphers"]?.array
        else { throw CryptoError.malformed }
        userID = id
        email = profile["email"]?.string ?? ""
        self.userKey = userKey

        let memberships = profile["organizations"]?.array ?? []
        let wrapped = profile["accountKeys"]?["publicKeyEncryptionKeyPair"]?["wrappedPrivateKey"]?.string
            ?? profile["privateKey"]?.string
        if !memberships.isEmpty, let wrapped, let rsa = try? RSAKey(pkcs8: EncString.decrypt(wrapped, key: userKey)) {
            for organization in memberships {
                guard let id = organization["id"]?.string, let sealed = organization["key"]?.string,
                      let key = try? VaultKey(encoded: rsa.open(sealed)) else { continue }
                organizationKeys[id] = key
                organizations.append(VaultOrganization(id: id, name: organization["name"]?.string ?? "Organisation"))
            }
        }
        if isNew, !fits(privateKey: wrapped, ciphers: ciphers, folders: answer["folders"]?.array ?? []) {
            // With the account's own key still right, a new sign-in would not help.
            let isSameKey = wrapped.map { (try? EncString.decrypt($0, key: userKey)) != nil } ?? false
            throw old != nil && isSameKey ? VaultError.unreadable : .otherKey
        }
        folders = (answer["folders"]?.array ?? []).compactMap { folder in
            guard let id = folder["id"]?.string, let sealed = folder["name"]?.string else { return nil }
            return VaultFolder(id: id, name: (try? EncString.decryptText(sealed, key: userKey)) ?? "Can't be read")
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        for cipher in ciphers {
            guard let item = read(cipher) else { continue }
            items.append(item)
            raw[item.id] = cipher
        }
        if let old, spoils(old, count: ciphers.count, ids: Set(ciphers.compactMap { $0["id"]?.string })) { throw VaultError.unreadable }
        sort()
    }

    /// True when items that could be read in the old copy no longer can, and most of the new one can't be read either. A few
    /// such items may be in a newer format; they are no reason to stop syncing. Items that are gone count as deleted.
    private func spoils(_ old: Vault, count: Int, ids: Set<String>) -> Bool {
        let readable = Set(items.filter { $0.content != nil }.map(\.id))
        let isWorse = old.items.contains { $0.content != nil && ids.contains($0.id) && !readable.contains($0.id) }
        return isWorse && readable.count * 2 < count
    }

    /// Asks the outermost value of each entry, so an item format this app does not know says nothing about the key. Single
    /// damaged entries are no reason to refuse the rest, nor is an organization that can't be opened beside own entries.
    /// Without own items and folders, the private key and the organizations' items decide.
    private func fits(privateKey: String?, ciphers: [JSON], folders: [JSON]) -> Bool {
        /// Nil when the encryption itself is unknown here, which tells nothing either way.
        func opens(_ text: String, _ key: VaultKey?, isKey: Bool = false) -> Bool? {
            guard let key else { return false }
            do {
                let plain = try EncString.decrypt(text, key: key)
                if isKey { _ = try VaultKey(encoded: plain) }
                return true
            } catch CryptoError.unsupported {
                return nil
            } catch {
                return false
            }
        }
        func opens(_ cipher: JSON) -> Bool? {
            let owner = cipher["organizationId"]?.string.map { organizationKeys[$0] } ?? userKey
            if let key = cipher["key"]?.string, !key.isEmpty { return opens(key, owner, isKey: true) }
            guard let name = cipher["name"]?.string, !name.isEmpty else { return nil }
            return opens(name, owner)
        }
        func most(_ answers: [Bool]) -> Bool { answers.count { $0 } * 2 >= answers.count }

        let names = folders.compactMap { $0["name"]?.string }.filter { !$0.isEmpty }
        let own = ciphers.filter { $0["organizationId"]?.string == nil }.compactMap(opens)
            + names.compactMap { opens($0, userKey) }
        guard own.isEmpty else { return most(own) }
        let account = [privateKey].compactMap { $0 }.filter { !$0.isEmpty }
        if ciphers.isEmpty, names.isEmpty { return account.allSatisfy { opens($0, userKey) == true } }
        let shared = ciphers.filter { $0["organizationId"]?.string != nil }.compactMap(opens)
        return most(account.compactMap { opens($0, userKey) }) && most(shared) && shared.contains(true)
    }

    /// Takes over the server's answer to a change, without a full sync. An answer that can't be read here changes nothing,
    /// unless the item was already one this phone can't read.
    @discardableResult
    public mutating func replace(with answer: Data) throws -> VaultItem {
        let cipher = try JSON(parsing: answer)
        guard let item = read(cipher), item.content != nil || items.contains(where: { $0.id == item.id && $0.content == nil })
        else { throw VaultError.unreadable }
        items.removeAll { $0.id == item.id }
        items.append(item)
        raw[item.id] = cipher
        sort()
        return item
    }

    private mutating func sort() {
        items.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    // MARK: Reading

    private func ownerKey(_ organizationID: String?) throws -> VaultKey {
        guard let organizationID else { return userKey }
        guard let key = organizationKeys[organizationID] else { throw CryptoError.wrongKey }
        return key
    }

    private func itemKey(_ cipher: JSON) throws -> VaultKey {
        let owner = try ownerKey(cipher["organizationId"]?.string)
        guard let sealed = cipher["key"]?.string, !sealed.isEmpty else { return owner }
        return try VaultKey(encoded: EncString.decrypt(sealed, key: owner))
    }

    private func read(_ cipher: JSON) -> VaultItem? {
        guard let id = cipher["id"]?.string, let kind = cipher["type"]?.int.flatMap(ItemKind.init) else { return nil }
        let content = try? { () throws -> ItemContent in
            let key = try itemKey(cipher)
            if let data = try SealedItem.text(in: cipher, kind: kind) {
                return try ItemContent(document: SealedItem.open(data, itemKey: key), kind: kind)
            }
            return try ItemContent(fields: cipher, kind: kind, key: key)
        }()
        let canEdit = cipher["edit"]?.bool ?? true
        func date(_ name: String) -> Date? { cipher[name]?.string.flatMap { Date(vaultDate: $0) } }
        return VaultItem(
            id: id, kind: kind, content: content, organizationID: cipher["organizationId"]?.string,
            folderID: cipher["folderId"]?.string, isFavorite: cipher["favorite"]?.bool ?? false,
            needsCheck: cipher["reprompt"]?.int == 1, isDeleted: cipher["deletedDate"]?.string != nil,
            isArchived: cipher["archivedDate"]?.string != nil, canEdit: canEdit,
            canSeeSecrets: cipher["viewPassword"]?.bool ?? true,
            canDelete: cipher["permissions"]?["delete"]?.bool ?? canEdit,
            attachments: cipher["attachments"]?.array?.count ?? 0,
            created: date("creationDate"), changed: date("revisionDate"),
            revision: cipher["revisionDate"]?.string
        )
    }

    // MARK: Writing

    /// The body that saves a new personal item (`base` nil) or a change to `base`, the item as it was when the person
    /// began to edit it.
    public func saveRequest(
        _ edited: ItemContent, of base: VaultItem?, folderID: String?, favorite: Bool, needsCheck: Bool, now: Date = .now
    ) throws -> Data {
        var content = edited
        var body: JSON
        if let base {
            guard let cipher = raw[base.id], let item = items.first(where: { $0.id == base.id }), let old = item.content,
                  item.canEdit, item.kind == edited.kind
            else { throw CryptoError.unsupported }
            guard let revision = item.revision, revision == base.revision else { throw VaultError.changedElsewhere }
            content.rememberPassword(of: old, at: now)
            // Only what a save may say. The server refuses or ignores the rest of its own answer.
            let kept = ["type", "key", "organizationId", "name", "notes", "fields", "passwordHistory", "data",
                        "archivedDate", item.kind.field]
            body = .object(Dictionary(uniqueKeysWithValues: kept.compactMap { name in cipher[name].map { (name, $0) } }))
            body["lastKnownRevisionDate"] = .string(revision)
            let key = try itemKey(cipher)
            if let data = try SealedItem.text(in: cipher, kind: item.kind) {
                var document = try SealedItem.open(data, itemKey: key)
                try content.write(into: &document, old: old, now: now)
                body["data"] = .string(try SealedItem.seal(document, itemKey: key))
            } else {
                body["data"] = nil
                try content.write(into: &body, old: old, key: key, now: now)
            }
        } else {
            let old = ItemContent(kind: edited.kind)
            content.history = []
            body = .object(["type": .int(Int64(edited.kind.rawValue)), "organizationId": .null])
            if case .cose = userKey {
                let key = try VaultKey.newItemKey()
                var document = ItemContent.emptyDocument(edited.kind)
                try content.write(into: &document, old: old, now: now)
                body["name"] = .null
                body["key"] = .string(try EncString.encrypt(key.encoded, content: .legacyKey, key: userKey))
                body["data"] = .string(try SealedItem.seal(document, itemKey: key))
            } else {
                try content.write(into: &body, old: old, key: userKey, now: now)
            }
        }
        body["folderId"] = .optional(folderID)
        body["favorite"] = .bool(favorite)
        body["reprompt"] = .int(needsCheck ? 1 : 0)
        body["encryptedFor"] = .string(userID)
        if body["organizationId"]?.string == nil, let keyID = userKey.id { body["encryptedByKeyId"] = .string(keyID) }
        return body.data
    }

    public func folderRequest(_ name: String) throws -> Data {
        JSON.object(["name": .string(try EncString.encrypt(name, key: userKey))]).data
    }
}
