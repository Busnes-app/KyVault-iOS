import AuthenticationServices
import SwiftUI
import UIKit
import VaultKit

/// Fills logins and codes into apps and websites. It reads the copy of the vault on this phone, each time after Face ID,
/// Touch ID or the passcode; it has no sign-in of its own and never talks to a server.
final class CredentialProvider: ASCredentialProviderViewController {
    override func prepareCredentialList(for services: [ASCredentialServiceIdentifier]) {
        show(sites: services.map(\.identifier), wants: .password, only: nil)
    }

    override func prepareOneTimeCodeCredentialList(for services: [ASCredentialServiceIdentifier]) {
        show(sites: services.map(\.identifier), wants: .code, only: nil)
    }

    /// The key to the vault opens only with the person's say-so, so nothing is ever filled in silently.
    override func provideCredentialWithoutUserInteraction(for request: any ASCredentialRequest) {
        extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
    }

    override func prepareInterfaceToProvideCredential(for request: any ASCredentialRequest) {
        let identity = request.credentialIdentity
        show(
            sites: [identity.serviceIdentifier.identifier], wants: request.type == .oneTimeCode ? .code : .password,
            only: identity.recordIdentifier ?? ""
        )
    }

    private func show(sites: [String], wants: FillView.Wish, only: String?) {
        AppFont.applyToUIKit()
        let theme = ThemeChoice(defaults: AppGroup.defaults)
        let fill = FillView(sites: sites, wants: wants, only: only) { [weak self] item in self?.finish(item, wants) }
        let root = fill
            .environment(\.themePair, theme.pair)
            .font(AppFont.ui(.body))
            .tint(ThemeColor.themeAccent)
        let host = UIHostingController(rootView: root)
        host.overrideUserInterfaceStyle = theme.appearance.interfaceStyle
        for child in children {
            child.willMove(toParent: nil)
            child.view.removeFromSuperview()
            child.removeFromParent()
        }
        addChild(host)
        host.view.frame = self.view.bounds
        host.view.autoresizingMask = [UIView.AutoresizingMask.flexibleWidth, .flexibleHeight]
        self.view.addSubview(host.view)
        host.didMove(toParent: self)
    }

    private func finish(_ item: VaultItem?, _ wants: FillView.Wish) {
        guard let login = item?.content else {
            return extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
        }
        switch wants {
        case .password:
            extensionContext.completeRequest(
                withSelectedCredential: ASPasswordCredential(user: login.username, password: login.password)
            )
        case .code:
            guard let code = OneTimeCode(login.totp) else {
                return extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
            }
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code.code()))
        }
    }
}
