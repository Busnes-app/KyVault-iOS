import AuthenticationServices
import UIKit
import VaultKit

/// The system's sign-in sheet for a Krotri account.
@MainActor
final class WebSignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    /// Right after an install iOS may not know yet that the app belongs to the site, and refuses the page for a moment.
    func open(_ url: URL, host: String) async throws -> URL {
        for _ in 0..<5 {
            do { return try await show(url, host: host) } catch let refused as PageRefused where refused.mayPass {
                try await Task.sleep(for: .seconds(1))
            }
        }
        return try await show(url, host: host)
    }

    private func show(_ url: URL, host: String) async throws -> URL {
        defer { session = nil }
        return try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(
                url: url, callback: .https(host: host, path: HostedVault.callbackPath)
            ) { @Sendable callback, error in
                if let callback {
                    continuation.resume(returning: callback)
                } else {
                    let refused = PageRefused(error)
                    continuation.resume(throwing: refused.isClosed ? VaultError.cancelled : refused)
                }
            }
            session.presentationContextProvider = self
            // Keeps the browser trusted, so that a later sign-in needs no approval from another device.
            session.prefersEphemeralWebBrowserSession = false
            self.session = session
            // A session that did not start never answers.
            if !session.start() { session.cancel(); continuation.resume(throwing: PageRefused(nil)) }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.first { $0.activationState == .foregroundActive }?.keyWindow ?? ASPresentationAnchor(windowScene: scenes[0])
    }
}

/// iOS did not show the page, or lost it.
struct PageRefused: Error {
    /// For the screen: iOS's own words, if it has any.
    let reason: String
    /// For the log: only the kind and number.
    let code: String
    /// Somebody closed the page. iOS has the same number for an app it can't match to the site, but then it says why.
    let isClosed: Bool
    let mayPass: Bool

    init(_ error: (any Error)?) {
        let known = error as NSError?, why = known?.localizedFailureReason
        code = known.map { "\($0.domain) \($0.code)" } ?? "not started"
        reason = why ?? code
        let isCancel = (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
        isClosed = isCancel && why == nil
        mayPass = isCancel && why != nil
    }
}

extension HostedVault {
    static var current: HostedVault {
        #if DEBUG
        .staging
        #else
        .production
        #endif
    }
}
