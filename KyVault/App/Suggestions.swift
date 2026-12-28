import AuthenticationServices
import VaultKit

/// The logins iOS offers above the keyboard: website and username, never a password. They stay on this phone.
/// One change at a time and in the order they were asked for, so nothing comes back after a sign-out cleared them.
@MainActor enum Suggestions {
    private static var last: Task<Void, Never>?

    static func update(with vault: Vault) {
        guard AppGroup.defaults.bool(forKey: Preference.suggestions) else { return clear() }
        next {
            let store = ASCredentialIdentityStore.shared
            guard await store.state().isEnabled else { return }
            try? await store.replaceCredentialIdentities(identities(vault))
        }
    }

    static func clear() { next { try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities() } }

    private static func next(_ change: @escaping @Sendable () async -> Void) {
        last = Task.detached { [last] in
            await last?.value
            await change()
        }
    }

    private nonisolated static func identities(_ vault: Vault) -> [any ASCredentialIdentity] {
        var identities: [any ASCredentialIdentity] = []
        for item in vault.items where item.canAutoFill {
            guard let login = item.content else { continue }
            for host in Set(login.uris.filter { $0.match != 5 }.compactMap { SiteMatch.host($0.uri) }) {
                let service = ASCredentialServiceIdentifier(identifier: host, type: .domain)
                if !login.password.isEmpty {
                    identities.append(ASPasswordCredentialIdentity(
                        serviceIdentifier: service, user: login.username, recordIdentifier: item.id
                    ))
                }
                if OneTimeCode(login.totp) != nil {
                    let label = login.username.isEmpty ? item.name : login.username
                    identities.append(ASOneTimeCodeCredentialIdentity(
                        serviceIdentifier: service, label: label, recordIdentifier: item.id
                    ))
                }
            }
        }
        return identities
    }
}
