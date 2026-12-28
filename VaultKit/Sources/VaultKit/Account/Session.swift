import Foundation

/// A sign-in on this phone. Holds tokens: it belongs in the keychain and in no log.
public struct Session: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var server: ServerAddress
    /// Empty until the first sync of a Krotri sign-in names it.
    public var email: String
    /// Nil until the first sync.
    public var userID: String?
    public let deviceID: String
    public var accessToken: String
    public var expires: Date
    /// Nil for a sign-in that ends with its access token.
    public var refreshToken: String?
    /// Signed in with a Krotri account, not a master password.
    public let isKrotri: Bool
    /// How the server had the master password stretched when it last proved to be the right one.
    public var stretching: Stretching?

    public var description: String { "Session(redacted)" }
    public var debugDescription: String { description }
}

public struct Stretching: Codable, Equatable, Sendable {
    public let kdf: KDF
    public let salt: String
}

/// What a request says about this phone.
public struct PhoneInfo: Sendable {
    public let id: String
    public let name: String

    /// `id` stays the same for as long as the app is installed, so the server counts one device.
    public init(id: String, name: String) {
        self.id = id
        self.name = String(name.prefix(50))
    }
}
