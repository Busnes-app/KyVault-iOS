import OSLog
import SwiftUI
import UIKit
import VaultKit

/// The state of the app: who is signed in, and the vault while it is open.
@MainActor @Observable
final class AppModel {
    enum Phase { case starting, signedOut, locked, open }

    private(set) var phase = Phase.starting
    private(set) var vault: Vault?
    private(set) var account: Session?
    private(set) var lastSync: Date?
    private(set) var isSyncing = false
    private(set) var isUnlocking = false
    /// The server ended the sign-in. The vault stays readable.
    private(set) var needsSignIn = false
    /// Locked by hand: the person does not want the unlock question at once.
    private(set) var lockedByHand = false
    /// Shown in an alert.
    var problem: String?
    /// Shown for a moment at the bottom.
    private(set) var toast: String?

    @ObservationIgnored private var key: StoredKey?
    @ObservationIgnored private var revision: Int64?
    @ObservationIgnored private var api: VaultAPI?
    @ObservationIgnored private var keeper: SignInStore?
    /// Changes with every lock and sign-out, so that late answers find nothing to change.
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var syncAgain = false
    /// How many changes the server has accepted. An answer asked for before the last one may lack it.
    @ObservationIgnored private var accepted = 0
    /// The last write to the copy on this phone. The next one waits for it.
    @ObservationIgnored private var writing: Task<Void, any Error>?
    @ObservationIgnored private var leftAt: ContinuousClock.Instant?
    /// Since when the open vault has not been in use: Control Center and calls cover the app without it leaving the screen.
    @ObservationIgnored private var idleSince: ContinuousClock.Instant?
    @ObservationIgnored private var toastTask: Task<Void, Never>?
    private let http = HTTPClient()
    private static let log = Logger(subsystem: Bundle.main.bundleIdentifier ?? "Vault", category: "sign-in")

    var transport: Transport { { [http] in try await http.send($0) } }
    var phone: PhoneInfo { PhoneInfo(id: Preference.thisDevice, name: UIDevice.current.name) }

    // MARK: Start, lock, unlock

    /// Reads who is signed in. Waits while the phone has not been unlocked since it started: its storage is closed.
    func start() {
        guard phase == .starting, UIApplication.shared.isProtectedDataAvailable else { return }
        clearEarlierInstallation()
        do {
            guard let session = try AppGroup.keychain.session() else {
                // In case the app ended in the middle of a sign-in or sign-out.
                AppGroup.keychain.erase()
                AppGroup.cache?.erase()
                Suggestions.clear()
                return phase = .signedOut
            }
            use(session)
            phase = .locked
        } catch { problem = message(error) }
    }

    /// iOS keeps the keychain when an app is deleted. A new installation starts empty.
    private func clearEarlierInstallation() {
        let marker = URL.applicationSupportDirectory.appending(path: "installed")
        guard !FileManager.default.fileExists(atPath: marker.path(percentEncoded: false)) else { return }
        AppGroup.keychain.erase()
        AppGroup.cache?.erase()
        try? FileManager.default.createDirectory(at: .applicationSupportDirectory, withIntermediateDirectories: true)
        try? Data().write(to: marker)
    }

    private func use(_ session: Session) {
        let keeper = SignInStore(AppGroup.keychain, cache: AppGroup.cache, isStored: true)
        self.keeper = keeper
        account = session
        // A session on the other build's server is not used. The copy on this phone stays readable.
        api = HostedVault.current.allows(session.server)
            ? VaultAPI(session: session, transport: transport) { try keeper.save($0) } : nil
    }

    func unlock() async {
        guard phase == .locked, !isUnlocking else { return }
        isUnlocking = true
        defer { isUnlocking = false }
        let mine = generation
        do {
            let context = try await Presence.check("Unlock your vault")
            defer { context.invalidate() }
            guard let key = try await OfflineVault.key(context) else {
                // iOS deletes the key when the phone's passcode is turned off.
                return erase("The key to your vault is no longer on this phone. Sign in again.")
            }
            if let (vault, content) = await OfflineVault.open(key) {
                guard mine == generation else { return }
                open(vault, key: key, content: content)
                Task { await sync() }
            } else {
                let (vault, content) = try await fetch(key)
                guard mine == generation else { return }
                try keeper?.save(content, key: key)
                open(vault, key: key, content: content)
            }
        } catch VaultError.cancelled {
        } catch VaultError.deviceRemoved {
            guard mine == generation else { return }
            erase(message(VaultError.deviceRemoved))
        } catch {
            guard mine == generation else { return }
            // Without the copy on this phone, signing in is the only way on.
            if [.signInAgain, .otherKey].contains(error as? VaultError) { needsSignIn = true }
            problem = message(error)
        }
    }

    private func open(_ vault: Vault, key: StoredKey, content: VaultCache.Content) {
        self.vault = vault
        self.key = key
        revision = content.revision
        lastSync = content.date
        phase = .open
        Suggestions.update(with: vault)
    }

    func lock(byHand: Bool = false) {
        guard phase == .open else { return }
        lockedByHand = byHand
        generation += 1
        forget()
        idleSince = nil
        phase = .locked
    }

    private func forget() {
        vault = nil
        key = nil
        revision = nil
        isSyncing = false
        syncAgain = false
        toast = nil
    }

    func sceneChanged(to scene: ScenePhase) {
        switch scene {
        case .inactive:
            if phase == .open, idleSince == nil { idleSince = .now }
        case .background:
            leftAt = .now
            if AppGroup.defaults.integer(forKey: Preference.lockAfter) == 0 { lock() }
        case .active:
            start()
            if leftAt != nil { lockedByHand = false }
            // Going to the background locks at once if the person chose that. The app's own Face ID question also makes
            // it inactive, so without the background a few seconds are always allowed.
            let limit = max(AppGroup.defaults.integer(forKey: Preference.lockAfter), leftAt == nil ? 15 : 0)
            // This clock runs on while the phone sleeps and ignores changes to the time of day.
            if let since = idleSince ?? leftAt, since.duration(to: .now) >= .seconds(limit) { lock() }
            idleSince = nil
            if leftAt != nil, phase == .open { Task { await sync() } }
            leftAt = nil
        default: break
        }
    }

    // MARK: Signing in and out

    /// Ends a sign-in, first or repeated, by bringing the vault to this phone. A cancelled task saves nothing.
    func finishSignIn(_ signedIn: (session: Session, key: VaultKey), transport: Transport? = nil) async throws {
        guard Presence.phoneHasPasscode else { throw VaultError.noPasscode }
        let mine = generation
        var old = self.vault
        // Locked in the meantime: the copy on this phone is opened with its own key, to compare the new one with it.
        if old == nil, account != nil, try AppGroup.cache?.keyID() != nil {
            let context = try await Presence.check("Unlock your vault")
            defer { context.invalidate() }
            if let key = try await OfflineVault.key(context) { old = await OfflineVault.open(key)?.vault }
        }
        let keeper = SignInStore(AppGroup.keychain, cache: AppGroup.cache, isStored: false)
        let api = VaultAPI(session: signedIn.session, transport: transport ?? self.transport) { try keeper.save($0) }
        let key = StoredKey(key: signedIn.key)
        let (vault, content, session) = try await current { [old] in
            let (vault, content) = try await Self.fetch(api, key: key, old: old)
            return (vault, content, await api.session)
        }
        if let known = account?.userID, known != vault.userID { throw VaultError.otherAccount }
        guard mine == generation else { throw VaultError.cancelled }
        try Task.checkCancellation()

        try keeper.activate(session, key: key, content: content, replacing: self.keeper)
        self.api = api
        self.keeper = keeper
        account = session
        needsSignIn = false
        generation += 1
        isSyncing = false
        open(vault, key: key, content: content)
    }

    /// A sign-in with a Krotri account. Only closing the page or the Face ID question ends it without a word.
    func finish(_ signIn: KrotriSignIn, _ work: () async throws -> (Session, VaultKey)) async throws {
        do {
            // The account keeps this transport, so it must not keep the sign-in, which holds the key.
            try await finishSignIn(try await work()) { [weak signIn, transport] request in
                guard let signIn else { return try await transport(request) }
                return try await signIn.noting(request)
            }
        } catch VaultError.noVault { throw VaultError.noVault } catch {
            let refused = error as? PageRefused
            let last = await signIn.step
            let step = refused.map { "page, \($0.isUnlinked ? "app and site not linked yet" : $0.code)" } ?? last
            Self.log.error("Krotri sign-in ended at: \(last, privacy: .public) \(refused?.code ?? "", privacy: .public)")
            if error as? VaultError == .cancelled, step == "page" || account != nil { throw VaultError.cancelled }
            throw SignInProblem(text: message(refused != nil || error as? VaultError == .cancelled ? VaultError.unfinished : error), step: step)
        }
    }

    func signOut() { erase(nil) }

    private func erase(_ reason: String?) {
        keeper?.erase()
        generation += 1
        forget()
        api = nil
        keeper = nil
        account = nil
        lastSync = nil
        needsSignIn = false
        phase = .signedOut
        problem = reason
        Suggestions.clear()
    }

    // MARK: Syncing

    private func fetch(_ key: StoredKey) async throws -> (Vault, VaultCache.Content) {
        guard let api else { throw VaultError.otherBuild }
        return try await current { try await Self.fetch(api, key: key, old: self.vault) }
    }

    /// Asks again when the server has accepted a change from this phone meanwhile.
    private func current<Answer>(_ ask: () async throws -> Answer) async throws -> Answer {
        while true {
            let before = accepted, answer = try await ask()
            if before == accepted { return answer }
        }
    }

    private static func fetch(_ api: VaultAPI, key: StoredKey, old: Vault?) async throws -> (Vault, VaultCache.Content) {
        // Asked first: a change made during the sync then brings another one.
        let revision = try await api.revision(), data = try await api.sync()
        let vault = try await Task.detached { try Vault(sync: data, userKey: key.key, isNew: true, replacing: old) }.value
        try await api.claim(userID: vault.userID, email: vault.email)
        return (vault, VaultCache.Content(sync: data, revision: revision))
    }

    /// Writes to the copy on this phone, in the order of the calls.
    private func write(_ work: @escaping @Sendable () throws -> Void) async throws {
        let task = Task.detached { [writing] in
            _ = await writing?.result
            try work()
        }
        writing = task
        try await task.value
    }

    /// `asked`: the person wants to know how it went.
    func sync(asked: Bool = false, force: Bool = false) async {
        guard phase == .open, let key, let keeper else { return }
        guard !isSyncing else { return syncAgain = syncAgain || force }
        let mine = generation
        isSyncing = true
        defer { if mine == generation { isSyncing = false } }
        var fetches = force || asked
        do {
            guard let api else { throw VaultError.otherBuild }
            repeat {
                if syncAgain { fetches = true }
                syncAgain = false
                if !fetches, try await api.revision() == revision {
                    guard mine == generation else { return }
                    lastSync = .now
                    continue
                }
                let (vault, content) = try await fetch(key)
                guard mine == generation else { return }
                self.vault = vault
                revision = content.revision
                lastSync = content.date
                try await write { try keeper.save(content, key: key) }
                guard mine == generation else { return }
                Suggestions.update(with: vault)
            } while syncAgain
            needsSignIn = false
        } catch {
            guard mine == generation else { return }
            failed(error, tell: asked)
        }
    }

    private func failed(_ error: any Error, tell: Bool) {
        switch error as? VaultError {
        case .deviceRemoved: erase(message(error))
        case .signInAgain, .otherKey:
            needsSignIn = true
            if tell { problem = message(error) }
        case .unreadable: problem = message(error)
        case .changedElsewhere:
            problem = message(error)
            Task { await sync(force: true) }
        default: if tell { problem = message(error) }
        }
    }

    func message(_ error: any Error) -> String {
        if let problem = error as? SignInProblem { return "\(problem.text)\n\nStep: \(problem.step)" }
        return (error as? VaultError)?.localizedDescription ?? "The answer from the server could not be read. Update the app or try again."
    }

    // MARK: Changes

    /// Sends a change, then brings this phone's copy up to date. False when it failed, which is then on screen.
    private func change(_ work: (VaultAPI) async throws -> Data?) async -> Bool {
        guard phase == .open, let key else { return false }
        let mine = generation, person = account?.userID
        do {
            guard let api else { throw VaultError.otherBuild }
            let answer = try await work(api)
            accepted += 1
            if let answer {
                do { try await take(answer, person: person, key: key) } catch {
                    if mine == generation { problem = message(error) }
                }
                Task { await sync(force: true) }
            }
            guard mine == generation else { return false }
            return true
        } catch {
            guard mine == generation else { return false }
            failed(error, tell: true)
            return false
        }
    }

    /// The server has the change already, so this phone keeps it too, even when the next sync fails. Meanwhile the vault may
    /// have been locked, opened again or signed in to again; then the change goes into the copy that is there now.
    private func take(_ answer: Data, person: String?, key: StoredKey) async throws {
        guard let current = self.keeper, account?.userID == person, let id = try AppGroup.cache?.keyID() else { return }
        if self.key?.key == key.key {
            try vault?.replace(with: answer)
            if let vault { Suggestions.update(with: vault) }
        }
        // Refused when the copy is under another key by now: it does not open with this one and stays as it is.
        try await write { try current.save(change: answer, key: StoredKey(id: id, key: key.key)) }
    }

    /// `base`: the item as it was when the person began to edit it.
    func save(_ content: ItemContent, of base: VaultItem?, folderID: String?, favorite: Bool, needsCheck: Bool) async -> Bool {
        await change { api in
            guard let vault else { return nil }
            let body = try vault.saveRequest(content, of: base, folderID: folderID, favorite: favorite, needsCheck: needsCheck)
            return try await api.saveItem(body, id: base?.id)
        }
    }

    func place(_ item: VaultItem, folderID: String?, favorite: Bool) async -> Bool {
        await change { try await $0.placeItem(item.id, folderID: folderID, favorite: favorite) }
    }

    func trash(_ item: VaultItem) async -> Bool { await removal { try await $0.trashItem(item.id) } }
    func restore(_ item: VaultItem) async -> Bool { await removal { try await $0.restoreItem(item.id) } }
    func deleteForever(_ item: VaultItem) async -> Bool { await removal { try await $0.deleteItemForever(item.id) } }
    func deleteFolder(_ id: String) async -> Bool { await removal { try await $0.deleteFolder(id) } }

    func saveFolder(_ name: String, id: String?) async -> Bool {
        await removal { api in
            guard let vault else { return }
            try await api.saveFolder(try vault.folderRequest(name), id: id)
        }
    }

    /// A change the server answers without the new state: the sync that brings it is part of it.
    private func removal(_ work: (VaultAPI) async throws -> Void) async -> Bool {
        let done = await change { try await work($0); return nil }
        if done { await sync(force: true) }
        return done
    }

    // MARK: Small things

    func copy(_ text: String, _ label: String) {
        let seconds = TimeInterval(AppGroup.defaults.integer(forKey: Preference.clipboardSeconds))
        UIPasteboard.general.setItems(
            [["public.utf8-plain-text": text]], options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(seconds)]
        )
        show("\(label) copied")
    }

    func show(_ text: String) {
        toast = text
        toastTask?.cancel()
        toastTask = Task {
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled { toast = nil }
        }
    }
}

/// What went wrong and where, for somebody to pass on.
private struct SignInProblem: Error {
    let text: String
    let step: String
}
