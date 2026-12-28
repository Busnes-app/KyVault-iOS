import Foundation

/// The address of a vault server. Always HTTPS; a path before the API stays, for servers below one.
public struct ServerAddress: Codable, Equatable, Sendable {
    public let origin: String

    /// Reads what a person typed: `vault.example.org`, or the whole address.
    public init?(typed: String) {
        var text = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.contains("://") { text = "https://" + text }
        guard let parts = URLComponents(string: text), parts.scheme?.lowercased() == "https",
              let host = parts.encodedHost, !host.isEmpty, parts.user == nil, parts.password == nil,
              !parts.percentEncodedPath.contains("%"), !parts.percentEncodedPath.contains("..")
        else { return nil }
        var path = parts.percentEncodedPath
        while path.hasSuffix("/") { path.removeLast() }
        origin = "https://" + host.lowercased() + (parts.port.map { ":\($0)" } ?? "") + path
    }

    public var name: String { String(origin.dropFirst("https://".count)) }

    func url(_ path: String) throws -> URL {
        guard let url = URL(string: origin + path) else { throw VaultError.notAVault }
        return url
    }
}
