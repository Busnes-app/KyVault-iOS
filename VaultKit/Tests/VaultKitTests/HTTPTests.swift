import Foundation
import Testing
@testable import VaultKit

/// Answers inside the test: `/size/N` sends N bytes in pieces, `/away` redirects, anything else fails.
private final class LocalAnswers: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let url = request.url!
        func answer(_ status: Int, _ headers: [String: String] = [:]) -> HTTPURLResponse {
            HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: headers)!
        }
        if url.path() == "/away" {
            let next = URLRequest(url: URL(string: "https://other.test/size/1")!)
            client?.urlProtocol(self, wasRedirectedTo: next, redirectResponse: answer(302, ["Location": next.url!.absoluteString]))
            client?.urlProtocolDidFinishLoading(self)
        } else if var left = Int(url.lastPathComponent) {
            client?.urlProtocol(self, didReceive: answer(200), cacheStoragePolicy: .notAllowed)
            while left > 0 {
                client?.urlProtocol(self, didLoad: Data(repeating: 7, count: min(left, 400)))
                left -= 400
            }
            client?.urlProtocolDidFinishLoading(self)
        } else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
        }
    }
}

@Suite struct HTTPTests {
    private let client = HTTPClient(maxBody: 1000, protocols: [LocalAnswers.self])

    private func get(_ path: String) async throws -> HTTPReply {
        try await client.send(URLRequest(url: URL(string: "https://vault.test" + path)!))
    }

    @Test func readsAnswersUpToTheLimit() async throws {
        for size in [0, 1, 1000] {
            let reply = try await get("/size/\(size)")
            #expect(reply.status == 200 && reply.body == Data(repeating: 7, count: size))
        }
        await #expect(throws: VaultError.refused("The vault is too large for this app.")) { _ = try await get("/size/1001") }
        await #expect(throws: VaultError.refused("The vault is too large for this app.")) { _ = try await get("/size/900000") }
        await #expect(throws: VaultError.unreachable) { _ = try await get("/nothing") }
    }

    @Test func followsNoRedirect() async throws {
        let reply = try? await get("/away")
        #expect(reply == nil || reply?.status == 302 && reply?.body.isEmpty == true)
    }

    @Test func aCancelledRequestEnds() async {
        let task = Task { try await get("/size/10") }
        task.cancel()
        _ = await task.result
    }
}
