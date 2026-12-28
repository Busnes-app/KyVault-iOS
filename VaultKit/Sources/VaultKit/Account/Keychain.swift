import Foundation
import LocalAuthentication
import Security

/// What this phone keeps: the sign-in, for the app alone, and the user key, which the AutoFill extension shares and
/// which opens only after Face ID, Touch ID or the passcode.
public struct Keychain: Sendable {
    private static let service = "org.kysecurity.vault"
    private static let sessionAccount = "session"
    private static let keyAccount = "user-key"

    private let sharedGroup: String

    public init(sharedGroup: String) { self.sharedGroup = sharedGroup }

    // MARK: The sign-in

    public func saveSession(_ session: Session) throws {
        guard let data = try? JSONEncoder().encode(session) else { throw VaultError.storage }
        // Changed in place: a gap between deleting and adding could lose the only tokens.
        var status = SecItemUpdate(query(Self.sessionAccount) as CFDictionary, [kSecValueData: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = query(Self.sessionAccount)
            item[kSecValueData] = data
            item[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(item as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw VaultError.storage }
    }

    /// Nil when nobody is signed in. Throws when the keychain can't say, which must not look like "nobody".
    public func session() throws -> Session? {
        var item = query(Self.sessionAccount)
        item[kSecReturnData] = true
        var result: CFTypeRef?
        switch SecItemCopyMatching(item as CFDictionary, &result) {
        case errSecSuccess:
            guard let data = result as? Data, let session = try? JSONDecoder().decode(Session.self, from: data)
            else { throw VaultError.storage }
            return session
        case errSecItemNotFound: return nil
        default: throw VaultError.storage
        }
    }

    // MARK: The user key

    public func saveUserKey(_ key: VaultKey) throws {
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, nil
        ) else { throw VaultError.storage }
        SecItemDelete(query(Self.keyAccount, group: sharedGroup) as CFDictionary)
        var item = query(Self.keyAccount, group: sharedGroup)
        item[kSecValueData] = key.encoded
        item[kSecAttrAccessControl] = access
        switch SecItemAdd(item as CFDictionary, nil) {
        case errSecSuccess: return
        case errSecNotAvailable, errSecAuthFailed: throw VaultError.noPasscode
        default: throw VaultError.storage
        }
    }

    /// Asks for Face ID, Touch ID or the passcode through `context`. Call it off the main thread: it waits.
    public func userKey(_ context: LAContext) throws -> VaultKey? {
        var item = query(Self.keyAccount, group: sharedGroup)
        item[kSecReturnData] = true
        item[kSecUseAuthenticationContext] = context
        var result: CFTypeRef?
        switch SecItemCopyMatching(item as CFDictionary, &result) {
        case errSecSuccess:
            guard let data = result as? Data else { throw VaultError.storage }
            return try VaultKey(encoded: data)
        // Also when the phone's passcode was turned off, which makes iOS delete the key.
        case errSecItemNotFound: return nil
        case errSecUserCanceled, errSecAuthFailed: throw VaultError.cancelled
        default: throw VaultError.storage
        }
    }

    public func erase() {
        SecItemDelete(query(Self.sessionAccount) as CFDictionary)
        SecItemDelete(query(Self.keyAccount, group: sharedGroup) as CFDictionary)
    }

    private func query(_ account: String, group: String? = nil) -> [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: Self.service, kSecAttrAccount: account,
            kSecUseDataProtectionKeychain: true,
        ]
        if let group { query[kSecAttrAccessGroup] = group }
        return query
    }
}
