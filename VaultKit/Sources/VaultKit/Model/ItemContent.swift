import CryptoKit
import Foundation

public struct LoginURI: Equatable, Sendable, Identifiable {
    public let id: UUID
    public var uri: String
    /// How it is compared with a website; nil is the usual way (`URIMatch`).
    public var match: Int?

    public init(uri: String = "", match: Int? = nil) {
        id = UUID()
        self.uri = uri
        self.match = match
    }

    public static func == (a: LoginURI, b: LoginURI) -> Bool { a.uri == b.uri && a.match == b.match }
}

public struct CustomField: Equatable, Sendable, Identifiable {
    public enum Kind: Int, Sendable, CaseIterable { case text, hidden, boolean, linked }

    public let id: UUID
    public var name: String
    public var value: String
    public var kind: Kind
    public var linkedID: Int?

    public init(name: String = "", value: String = "", kind: Kind = .text, linkedID: Int? = nil) {
        id = UUID()
        self.name = name
        self.value = value
        self.kind = kind
        self.linkedID = linkedID
    }

    public static func == (a: CustomField, b: CustomField) -> Bool {
        a.name == b.name && a.value == b.value && a.kind == b.kind && a.linkedID == b.linkedID
    }
}

public struct OldPassword: Equatable, Sendable {
    public let password: String
    public let lastUsed: String
    public var date: Date? { Date(vaultDate: lastUsed) }
}

/// What a person sees and edits. The values of a kind keep the names the formats give them (`ItemKind.fields`).
public struct ItemContent: Equatable, Sendable {
    public var kind: ItemKind
    public var name = ""
    public var notes = ""
    public var values: [String: String] = [:]
    public var uris: [LoginURI] = []
    public var fields: [CustomField] = []
    public internal(set) var history: [OldPassword] = []
    public internal(set) var hasPasskey = false

    public init(kind: ItemKind) { self.kind = kind }

    public subscript(field: String) -> String {
        get { values[field] ?? "" }
        set { values[field] = newValue.isEmpty ? nil : newValue }
    }

    public var username: String { self["username"] }
    public var password: String { self["password"] }
    public var totp: String { self["totp"] }

    static let historyLimit = 5

    /// A changed password joins the history, so a mistake can be undone.
    mutating func rememberPassword(of old: ItemContent, at date: Date) {
        history = old.history
        guard kind == .login, !old.password.isEmpty, old.password != password else { return }
        history = Array(([OldPassword(password: old.password, lastUsed: date.vaultText)] + history).prefix(Self.historyLimit))
    }
}

extension Date {
    var vaultText: String { formatted(.iso8601.year().month().day().time(includingFractionalSeconds: true)) + "Z" }

    init?(vaultDate text: String) {
        let whole = text.prefix(19)
        guard whole.utf8.count == 19, let date = try? Date(whole + "Z", strategy: .iso8601) else { return nil }
        self = date
    }
}

// MARK: The older format: each value encrypted by itself

extension ItemContent {
    init(fields raw: JSON, kind: ItemKind, key: VaultKey) throws {
        self.init(kind: kind)
        func open(_ value: JSON?) throws -> String? {
            guard let text = value?.string, !text.isEmpty else { return nil }
            return try EncString.decryptText(text, key: key)
        }
        name = try open(raw["name"]) ?? ""
        notes = try open(raw["notes"]) ?? ""
        let part = raw[kind.field] ?? .null
        for field in kind.fields { values[field.id] = try open(part[Self.wireName(field.id, in: part)]) }
        uris = try (part["uris"]?.array ?? []).compactMap { entry in
            try open(entry["uri"]).map { LoginURI(uri: $0, match: entry["match"]?.int) }
        }
        fields = try (raw["fields"]?.array ?? []).map { entry in
            CustomField(
                name: try open(entry["name"]) ?? "", value: try open(entry["value"]) ?? "",
                kind: entry["type"]?.int.flatMap(CustomField.Kind.init) ?? .hidden, linkedID: entry["linkedId"]?.int
            )
        }
        history = try (raw["passwordHistory"]?.array ?? []).compactMap { entry in
            try open(entry["password"]).map { OldPassword(password: $0, lastUsed: entry["lastUsedDate"]?.string ?? "") }
        }
        hasPasskey = part["fido2Credentials"]?.array?.isEmpty == false
    }

    /// `raw` with what differs from `old` encrypted again. Everything else keeps its bytes.
    func write(into raw: inout JSON, old: ItemContent, key: VaultKey, now: Date) throws {
        func seal(_ value: String) throws -> JSON {
            value.isEmpty ? .null : .string(try EncString.encrypt(value, key: key))
        }
        if name != old.name { raw["name"] = try seal(name) }
        if notes != old.notes { raw["notes"] = try seal(notes) }
        var part = raw[kind.field].flatMap { $0.isObject ? $0 : nil } ?? .object([:])
        for field in kind.fields where self[field.id] != old[field.id] {
            part[Self.wireName(field.id, in: part)] = try seal(self[field.id])
        }
        if kind == .secureNote, part["type"] == nil { part["type"] = .int(0) }
        if password != old.password, kind == .login, !old.password.isEmpty {
            part["passwordRevisionDate"] = .string(now.vaultText)
        }
        if uris != old.uris {
            part["uris"] = uris.isEmpty ? .null : .array(try uris.map { entry in
                .object([
                    "uri": try seal(entry.uri), "match": entry.match.map { .int(Int64($0)) } ?? .null,
                    "uriChecksum": try seal(Data(SHA256.hash(data: Data(entry.uri.utf8))).base64EncodedString()),
                ])
            })
        }
        // Servers add this copy of the first address for old clients.
        if kind == .login { part["uri"] = nil }
        raw[kind.field] = part
        if fields != old.fields {
            raw["fields"] = fields.isEmpty ? .null : .array(try fields.map { field in
                .object([
                    "name": try seal(field.name), "value": try seal(field.value), "type": .int(Int64(field.kind.rawValue)),
                    "linkedId": field.linkedID.map { .int(Int64($0)) } ?? .null,
                ])
            })
        }
        if history != old.history {
            raw["passwordHistory"] = .array(try history.map {
                .object(["password": try seal($0.password), "lastUsedDate": .string($0.lastUsed)])
            })
        }
    }

    /// One name differs between the formats.
    private static func wireName(_ field: String, in part: JSON) -> String {
        field == "fingerprint" && part["fingerprint"] == nil ? "keyFingerprint" : field
    }
}

// MARK: The newer format: one sealed document

extension ItemContent {
    init(document: CBOR, kind: ItemKind) throws {
        self.init(kind: kind)
        guard document["version"]?.text == "1", let content = document["content"], let part = content["typeData"],
              part["type"]?.text == kind.field
        else { throw CryptoError.unsupported }
        name = content["name"]?.text ?? ""
        notes = content["notes"]?.text ?? ""
        for field in kind.fields { values[field.id] = part[field.id]?.text }
        uris = (part["uris"]?.array ?? []).compactMap { entry in
            entry["uri"]?.text.map { LoginURI(uri: $0, match: entry["match"]?.int.map(Int.init)) }
        }
        fields = (content["fields"]?.array ?? []).map { entry in
            CustomField(
                name: entry["name"]?.text ?? "", value: entry["value"]?.text ?? "",
                kind: entry["type"]?.int.flatMap { CustomField.Kind(rawValue: Int($0)) } ?? .hidden,
                linkedID: entry["linkedId"]?.int.map(Int.init)
            )
        }
        history = (content["passwordHistory"]?.array ?? []).compactMap { entry in
            entry["password"]?.text.map { OldPassword(password: $0, lastUsed: entry["lastUsedDate"]?.text ?? "") }
        }
        hasPasskey = part["fido2Credentials"]?.array?.isEmpty == false
    }

    /// The document of a new item, with every value of its kind named and empty.
    static func emptyDocument(_ kind: ItemKind) -> CBOR {
        var part: [(CBOR, CBOR)] = [(.text("type"), .text(kind.field))]
        part += kind.fields.map { (.text($0.id), .null) }
        if kind == .login { part += [(.text("passwordRevisionDate"), .null), (.text("autofillOnPageLoad"), .null)] }
        if kind == .secureNote { part.append((.text("secureNoteType"), .int(0))) }
        return .map([
            (.text("version"), .text("1")),
            (.text("content"), .map([(.text("name"), .text("")), (.text("notes"), .null), (.text("typeData"), .map(part))])),
        ])
    }

    func write(into document: inout CBOR, old: ItemContent, now: Date) throws {
        guard var content = document["content"], var part = content["typeData"] else { throw CryptoError.malformed }
        func value(_ text: String) -> CBOR { text.isEmpty ? .null : .text(text) }
        func number(_ int: Int?) -> CBOR { int.map { .int(Int64($0)) } ?? .null }
        if name != old.name { content.set("name", .text(name)) }
        if notes != old.notes { content.set("notes", value(notes)) }
        for field in kind.fields where self[field.id] != old[field.id] { part.set(field.id, value(self[field.id])) }
        if password != old.password, kind == .login, !old.password.isEmpty {
            part.set("passwordRevisionDate", .text(now.vaultText))
        }
        if uris != old.uris {
            part.set("uris", .array(uris.map {
                .map([(.text("uri"), .text($0.uri)), (.text("match"), number($0.match))])
            }))
        }
        content.set("typeData", part)
        if fields != old.fields {
            content.set("fields", .array(fields.map {
                .map([
                    (.text("name"), value($0.name)), (.text("value"), value($0.value)),
                    (.text("type"), number($0.kind.rawValue)), (.text("linkedId"), number($0.linkedID)),
                ])
            }))
        }
        if history != old.history {
            content.set("passwordHistory", .array(history.map {
                .map([(.text("password"), .text($0.password)), (.text("lastUsedDate"), .text($0.lastUsed))])
            }))
        }
        document.set("content", content)
    }
}
