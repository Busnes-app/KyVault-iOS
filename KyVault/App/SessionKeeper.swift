import Foundation
import Synchronization
import VaultKit

/// Saves the tokens of one sign-in while it is this phone's sign-in. An answer that arrives after "Sign out" must not
/// bring the sign-in back.
final class SessionKeeper: Sendable {
    private enum State { case pending, active, closed }
    private let state: Mutex<State>
    private let keychain: Keychain

    init(_ keychain: Keychain, isStored: Bool) {
        self.keychain = keychain
        state = Mutex(isStored ? .active : .pending)
    }

    func save(_ session: Session) throws {
        try state.withLock { state in
            switch state {
            case .pending: return
            case .active: try keychain.saveSession(session)
            case .closed: throw VaultError.signInAgain
            }
        }
    }

    /// From here on this is the phone's sign-in.
    func activate(_ session: Session) throws {
        try state.withLock { state in
            guard case .pending = state else { throw VaultError.signInAgain }
            try keychain.saveSession(session)
            state = .active
        }
    }

    func close() { state.withLock { $0 = .closed } }
}
