import Foundation
import LocalAuthentication
import VaultKit

/// What the app shares with its AutoFill extension.
enum AppGroup {
    /// The staging build is an app of its own: "group." and KY_APP_ID from the project.
    #if DEBUG
    static let name = "group.org.kysecurity.vault.staging"
    #else
    static let name = "group.org.kysecurity.vault"
    #endif

    static let keychain = Keychain(sharedGroup: name)
    static var defaults: UserDefaults { UserDefaults(suiteName: name) ?? .standard }

    /// Nil only when the app is signed without its App Group.
    static let cache = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: name)
        .map(VaultCache.init(directory:))
}

/// One check of Face ID, Touch ID or the passcode.
enum Presence {
    static func check(_ reason: String) async throws -> LAContext {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { throw VaultError.noPasscode }
        do {
            _ = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch LAError.passcodeNotSet {
            throw VaultError.noPasscode
        } catch {
            throw VaultError.cancelled
        }
        return context
    }

    static var phoneHasPasscode: Bool { LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) }

    static var name: String {
        switch biometry {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        case .opticID: "Optic ID"
        default: "passcode"
        }
    }

    static var symbol: String {
        switch biometry {
        case .faceID: "faceid"
        case .touchID: "touchid"
        case .opticID: "opticid"
        default: "lock.open"
        }
    }

    private static var biometry: LABiometryType {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType
    }
}

/// The vault as this phone has it, opened with the person's say-so.
enum OfflineVault {
    static func key(_ context: LAContext) async throws -> StoredKey? {
        // Only the keychain uses the context while this waits, and it may do so from any thread.
        nonisolated(unsafe) let context = context
        return try await Task.detached {
            guard let id = try AppGroup.cache?.keyID() else { return nil }
            return try AppGroup.keychain.userKey(id, context).map { StoredKey(id: id, key: $0) }
        }.value
    }

    static func open(_ key: StoredKey) async -> (vault: Vault, content: VaultCache.Content)? {
        await Task.detached {
            guard let content = AppGroup.cache?.load(key: key),
                  let vault = try? Vault(sync: content.sync, userKey: key.key)
            else { return nil }
            return (vault, content)
        }.value
    }
}
