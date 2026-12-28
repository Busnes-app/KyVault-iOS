import Foundation

public struct HTTPReply: Sendable {
    public let status: Int
    public let body: Data

    public init(status: Int, body: Data) {
        self.status = status
        self.body = body
    }

    var isSuccess: Bool { (200..<300).contains(status) }
    var json: JSON { (try? JSON(parsing: body)) ?? .null }

    /// A refusal in the server's words, short enough to show.
    var message: String? {
        let json = json
        let text = [json["errorModel"]?["message"], json["message"], json["error_description"]]
            .compactMap { $0?.string }.first { !$0.isEmpty }
        return text.map { String($0.prefix(300)) }
    }
}

/// How requests leave the phone. Tests put their own server here.
public typealias Transport = @Sendable (URLRequest) async throws -> HTTPReply

/// No cookies, no cache, no redirects: a redirect could carry a sign-in to another server.
public final class HTTPClient: NSObject, URLSessionTaskDelegate, Sendable {
    private static let maxBody = 100 * 1024 * 1024
    private let session: URLSession

    public override init() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 20
        configuration.timeoutIntervalForResource = 120
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
        session = URLSession(configuration: configuration)
        super.init()
    }

    public func send(_ request: URLRequest) async throws -> HTTPReply {
        guard let (body, response) = try? await session.data(for: request, delegate: self),
              let http = response as? HTTPURLResponse
        else { throw VaultError.unreachable }
        guard body.count <= Self.maxBody else { throw VaultError.refused("The vault is too large for this app.") }
        return HTTPReply(status: http.statusCode, body: body)
    }

    public func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? { nil }
}
