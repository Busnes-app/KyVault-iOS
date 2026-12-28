import AuthenticationServices
import UIKit
import VaultKit

/// The system's sign-in sheet for a Krotri account.
@MainActor
final class WebSignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    func open(_ url: URL, host: String) async throws -> URL {
        defer { session = nil }
        return try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(
                url: url, callback: .https(host: host, path: HostedVault.callbackPath)
            ) { @Sendable callback, error in
                if let callback {
                    continuation.resume(returning: callback)
                } else {
                    let closed = (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
                    continuation.resume(throwing: closed ? VaultError.cancelled : VaultError.unfinished)
                }
            }
            session.presentationContextProvider = self
            // Keeps the browser trusted, so that a later sign-in needs no approval from another device.
            session.prefersEphemeralWebBrowserSession = false
            self.session = session
            // A session that did not start never answers.
            if !session.start() { session.cancel(); continuation.resume(throwing: VaultError.unfinished) }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.first { $0.activationState == .foregroundActive }?.keyWindow ?? ASPresentationAnchor(windowScene: scenes[0])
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
