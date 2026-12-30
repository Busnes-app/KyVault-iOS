import Foundation
import Synchronization

/// The key that opens the vault, and the name under which this phone keeps it.
public struct StoredKey: Sendable {
    public let id: UUID
    public let key: VaultKey

    public init(id: UUID = UUID(), key: VaultKey) {
        self.id = id
        self.key = key
    }
}

/// Where the tokens and the user key lie. Tests put their own here.
public protocol PhoneSecrets: Sendable {
    func saveSession(_ session: Session) throws
    func addUserKey(_ key: StoredKey) throws
    func removeUserKey(_ id: UUID)
    func erase()
}

/// Everything one sign-in writes on this phone. Writing, replacing and erasing wait for each other, so an answer that
/// arrives after "Sign out" can't bring anything back.
public final class SignInStore: Sendable {
    private enum State { case pending, active, closed }
    private let state: Mutex<State>
    private let secrets: any PhoneSecrets
    private let cache: VaultCache?

    /// `isStored`: this is already the phone's sign-in.
    public init(_ secrets: any PhoneSecrets, cache: VaultCache?, isStored: Bool) {
        self.secrets = secrets
        self.cache = cache
        state = Mutex(isStored ? .active : .pending)
    }

    public func save(_ session: Session) throws {
        try state.withLock { state in
            switch state {
            case .pending: return
            case .active: try secrets.saveSession(session)
            case .closed: throw VaultError.signInAgain
            }
        }
    }

    public func save(_ content: VaultCache.Content, key: StoredKey) throws {
        try state.withLock { state in
            guard case .active = state else { throw VaultError.cancelled }
            guard let cache else { throw VaultError.storage }
            try cache.save(content, key: key)
        }
    }

    /// Keeps a change the server has accepted in the copy on this phone, unless it would make an item unreadable here.
    public func save(change answer: Data, key: StoredKey) throws {
        try state.withLock { state in
            guard case .active = state else { throw VaultError.cancelled }
            guard let cache, var content = cache.load(key: key) else { throw VaultError.storage }
            var vault = try Vault(sync: content.sync, userKey: key.key)
            try content.replace(with: answer)
            try vault.replace(with: answer)
            try cache.save(content, key: key)
        }
    }

    /// From here on this is the phone's sign-in. When it can't be saved, the one before (`old`) stays as it was.
    public func activate(
        _ session: Session, key: StoredKey, content: VaultCache.Content, replacing old: SignInStore?
    ) throws {
        guard let old else {
            do { return try take(session, key, content, isFirst: true) } catch {
                erase()
                throw error
            }
        }
        try old.state.withLock { state in
            guard case .active = state else { throw VaultError.cancelled }
            try take(session, key, content, isFirst: false)
            state = .closed
        }
    }

    /// The offline copy names the key that opens it. Replacing that one file therefore moves this phone from the old
    /// key and copy to the new ones in a single step, and both keys exist until everything is saved.
    /// A first sign-in begins with the session: should the app end here, no copy lies on the phone without an account,
    /// and an account without a copy asks for a new sign-in.
    private func take(_ session: Session, _ key: StoredKey, _ content: VaultCache.Content, isFirst: Bool) throws {
        try state.withLock { state in
            guard case .pending = state else { throw VaultError.cancelled }
            guard let cache else { throw VaultError.storage }
            let previous = try cache.keyID()
            if isFirst { try secrets.saveSession(session) }
            try secrets.addUserKey(key)
            do { try cache.save(content, key: key) } catch {
                secrets.removeUserKey(key.id)
                throw error
            }
            if !isFirst { try secrets.saveSession(session) }
            if let previous { secrets.removeUserKey(previous) }
            state = .active
        }
    }

    public func erase() {
        state.withLock { state in
            state = .closed
            secrets.erase()
            cache?.erase()
        }
    }
}
