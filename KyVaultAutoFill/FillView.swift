import SwiftUI
import VaultKit

struct FillView: View {
    enum Wish { case password, code }

    let sites: [String]
    let wants: Wish
    /// The one item iOS already knows the person picked.
    let only: String?
    let done: (VaultItem?) -> Void

    @Environment(\.scenePhase) private var scenePhase
    @State private var items: [VaultItem]?
    @State private var problem: String?
    @State private var search = ""
    @State private var picked: VaultItem?

    init(sites: [String], wants: Wish, only: String?, done: @escaping (VaultItem?) -> Void) {
        self.sites = sites
        self.wants = wants
        self.only = only
        self.done = done
    }

    private var site: String? { sites.first.flatMap(SiteMatch.host) ?? sites.first }

    var body: some View {
        NavigationStack {
            Group {
                if let problem {
                    ContentUnavailableView {
                        Label("Vault is locked", systemImage: "lock")
                    } description: { Text(problem) } actions: {
                        Button("Try again") { Task { await open() } }.themedProminentButton()
                    }
                } else if let items { list(items) } else { BrandMark(size: 88) }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(.themeBackground)
            .navigationTitle(site ?? "Vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel) { done(nil) } }
            }
        }
        .task { await open() }
    }

    private func list(_ items: [VaultItem]) -> some View {
        let matching = items.filter { item in sites.contains { item.belongs(to: $0) } }
        let found = search.isEmpty ? [] : items.filter { $0.matches(search) }
        return ThemedList {
            if search.isEmpty {
                Section { rows(matching, asks: false) }
            } else {
                Section { rows(found, asks: true) }
            }
        }
        .overlay {
            if !search.isEmpty, found.isEmpty { ContentUnavailableView.search(text: search) }
            if search.isEmpty, matching.isEmpty {
                ContentUnavailableView(
                    "No login for this site", systemImage: "magnifyingglass",
                    description: Text("Search your vault to use another one.")
                )
            }
        }
        .searchable(text: $search, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search your vault")
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .alert("Use it here?", isPresented: Binding { picked != nil } set: { if !$0 { picked = nil } }, presenting: picked) { item in
            Button("Use \(item.name)") { done(item) }
            Button("Cancel", role: .cancel) {}
        } message: { _ in Text("This login was not saved for \(site ?? "this app"). Fill it in only if you trust it.") }
    }

    private func rows(_ items: [VaultItem], asks: Bool) -> some View {
        ForEach(items) { item in
            Button {
                if asks, !sites.contains(where: item.belongs) { picked = item } else { done(item) }
            } label: { ItemRow(item: item) }
                .foregroundStyle(Color.primary)
        }
    }

    private func open() async {
        problem = nil
        do {
            let context = try await Presence.check("Fill in from your vault")
            defer { context.invalidate() }
            guard let key = try await OfflineVault.key(context), let (vault, _) = await OfflineVault.open(key) else {
                return problem = "Open the Vault app and sign in first."
            }
            let usable = vault.items.filter {
                $0.canAutoFill && (wants == .code ? OneTimeCode($0.content?.totp ?? "") != nil : $0.content?.password.isEmpty == false)
            }
            // What iOS suggests can be older than the vault: the item has to belong to this site still.
            if let only, let item = usable.first(where: { $0.id == only }), sites.contains(where: item.belongs) {
                return done(item)
            }
            items = usable
        } catch VaultError.cancelled {
            done(nil)
        } catch { problem = (error as? VaultError)?.localizedDescription ?? "The vault could not be opened." }
    }
}
