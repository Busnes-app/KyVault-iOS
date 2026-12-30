import Foundation

public enum SecondFactor: Int, Sendable, CaseIterable, Identifiable {
    case authenticator = 0, email = 1, yubiKey = 3

    public var id: Int { rawValue }
}

public enum VaultError: Error, Equatable {
    case unreachable
    case busy
    case notAVault
    /// The server's own words.
    case refused(String)
    /// The server wants a code. Empty: only ways this app does not have.
    case secondFactor([SecondFactor])
    case signInAgain
    /// Two answers agree that this phone or its person was removed. The only case that erases the vault here.
    case deviceRemoved
    case weakKDF
    /// The server asks for less than at the sign-in before.
    case weakerKDF
    case changedElsewhere
    /// The Krotri account has no vault yet.
    case noVault
    /// The sign-in page gave this phone no key.
    case noKeyring
    /// The vault is locked with another version of the account's key than this phone was given.
    case oldKeyring
    case otherAccount
    /// The server's vault is encrypted with another key than this phone holds.
    case otherKey
    /// Most of the server's vault can't be read here, though the copy on this phone can.
    case unreadable
    /// A Krotri server that belongs to another build of this app.
    case otherBuild
    case unfinished
    case noPasscode
    case cancelled
    case storage
}

extension VaultError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .unreachable: "Could not reach the server. Check your connection and try again."
        case .busy: "The server is busy. Try again in a moment."
        case .notAVault: "There is no vault server at this address. Check the address and try again."
        case .refused(let text): text
        case .secondFactor(let ways):
            ways.isEmpty
                ? "This account uses a second step this app can't do yet. Add an authenticator app or email code in the web vault."
                : "Enter your verification code."
        case .unreadable: "This app can't read what the server sent, so it kept the copy on this phone. Update the app."
        case .otherBuild: "This app can't sign in to this server."
        case .signInAgain: "Your sign-in has ended. Sign in again to sync. Your vault stays on this phone."
        case .deviceRemoved: "This phone was removed from the account, so its copy of the vault was erased."
        case .weakKDF: """
            This account protects its master password with settings this app does not accept. Raise them in the web \
            vault under Settings, Security, Keys, then try again.
            """
        case .weakerKDF: """
            The server now protects your master password with other, weaker settings than before, so nothing was sent to it. \
            If you changed them yourself, sign out here and sign in again.
            """
        case .changedElsewhere: """
            This item was changed somewhere else, so your changes were not saved. Close it, look at the new version and \
            edit that.
            """
        case .noVault: "Your vault isn't set up yet. Open it in a browser once, then come back."
        case .noKeyring: "You signed in without your encryption key, and the vault can't open without it. Try again."
        case .oldKeyring: "Your encryption key was changed. Open your vault in a browser once, then sign in here again."
        case .otherAccount: "The server answered for another account. Sign out and sign in again."
        case .otherKey: """
            The vault on the server is encrypted with another key, so the copy on this phone was left as it was. Sign in \
            again to get the new key.
            """
        case .unfinished: "Sign-in didn't finish. Try again."
        case .noPasscode: "Set a passcode for this phone in Settings first. It protects your vault."
        case .cancelled: "Cancelled."
        case .storage: "The vault could not be saved on this phone. Check the free space and try again."
        }
    }
}
