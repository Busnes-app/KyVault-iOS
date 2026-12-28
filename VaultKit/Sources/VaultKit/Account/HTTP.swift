import Foundation
import Synchronization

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
public final class HTTPClient: Sendable {
    private let session: URLSession
    private let maxBody: Int

    public convenience init() { self.init(maxBody: 100 * 1024 * 1024, protocols: nil) }

    init(maxBody: Int, protocols: [AnyClass]?) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 20
        configuration.timeoutIntervalForResource = 120
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
        if let protocols { configuration.protocolClasses = protocols }
        session = URLSession(configuration: configuration)
        self.maxBody = maxBody
    }

    deinit { session.finishTasksAndInvalidate() }

    public func send(_ request: URLRequest) async throws -> HTTPReply {
        let task = session.dataTask(with: request)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                task.delegate = Answer(maxBody: maxBody, continuation)
                task.resume()
            }
        } onCancel: { task.cancel() }
    }
}

/// One answer as it comes in. It is given up as soon as it is too large, before it can fill the memory.
private final class Answer: NSObject, URLSessionDataDelegate, Sendable {
    private struct State { var body = Data(), isTooLarge = false }

    private let maxBody: Int
    private let continuation: CheckedContinuation<HTTPReply, any Error>
    private let state = Mutex(State())

    init(maxBody: Int, _ continuation: CheckedContinuation<HTTPReply, any Error>) {
        self.maxBody = maxBody
        self.continuation = continuation
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? { nil }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let isTooLarge = state.withLock { state in
            if state.body.count + data.count > maxBody { state = State(isTooLarge: true) }
            if !state.isTooLarge { state.body.append(data) }
            return state.isTooLarge
        }
        if isTooLarge { dataTask.cancel() }
    }

    /// The last call of every task.
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        let (body, isTooLarge) = state.withLock { ($0.body, $0.isTooLarge) }
        if isTooLarge {
            continuation.resume(throwing: VaultError.refused("The vault is too large for this app."))
        } else if error == nil, let http = task.response as? HTTPURLResponse {
            continuation.resume(returning: HTTPReply(status: http.statusCode, body: body))
        } else {
            continuation.resume(throwing: VaultError.unreachable)
        }
    }
}
