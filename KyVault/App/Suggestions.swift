import AuthenticationServices
import VaultKit

/// The logins iOS offers above the keyboard: website and username, never a password. They stay on this phone.
enum Suggestions {
    static func update(with vault: Vault) async {
        guard AppGroup.defaults.bool(forKey: Preference.suggestions) else { return await clear() }
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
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
        try? await store.replaceCredentialIdentities(identities)
    }

    static func clear() async { try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities() }
}
