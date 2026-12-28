import SwiftUI
import VaultKit

struct VaultListView: View {
    private enum Scope: Hashable {
        case all, noFolder, archive, trash
        case folder(VaultFolder), organization(VaultOrganization)

        var title: String {
            switch self {
            case .all: "Vault"
            case .noFolder: "No folder"
            case .archive: "Archive"
            case .trash: "Trash"
            case .folder(let folder): folder.name
            case .organization(let organization): organization.name
            }
        }

        func holds(_ item: VaultItem) -> Bool {
            switch self {
            case .trash: item.isDeleted
            case .archive: item.isArchived && !item.isDeleted
            default:
                !item.isDeleted && !item.isArchived && {
                    switch self {
                    case .noFolder: item.folderID == nil
                    case .folder(let folder): item.folderID == folder.id
                    case .organization(let organization): item.organizationID == organization.id
                    default: true
                    }
                }()
            }
        }
    }

    @Environment(AppModel.self) private var model
    @State private var scope = Scope.all
    @State private var kind: ItemKind?
    @State private var search = ""
    @State private var newKind: ItemKind?
    @State private var signsIn = false

    var body: some View {
        let inScope = model.vault?.items.filter(scope.holds) ?? []
        let kinds = ItemKind.allCases.filter { kind in inScope.contains { $0.kind == kind } }
        let shown = inScope.filter { (kind == nil || $0.kind == kind) && (search.isEmpty || $0.matches(search)) }
        let favorites = search.isEmpty && scope != .trash ? shown.filter(\.isFavorite) : []
        NavigationStack {
            ThemedList {
                if model.needsSignIn { Section { signInAgain } }
                if kinds.count > 1 { chips(kinds) }
                if !favorites.isEmpty {
                    Section { rows(favorites) } header: { Text("Favourites").sectionHeaderStyle() }
                }
                let rest = favorites.isEmpty ? shown : shown.filter { !$0.isFavorite }
                if !rest.isEmpty {
                    Section { rows(rest) } header: {
                        Text(rest.count == 1 ? "1 item" : "\(rest.count) items").sectionHeaderStyle()
                    }
                }
            }
            .listSectionSpacing(.compact)
            .overlay { if shown.isEmpty { empty } }
            .navigationTitle(scope.title)
            .navigationDestination(for: String.self) { ItemView(id: $0) }
            .searchable(text: $search, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search your vault")
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .refreshable { await model.sync(asked: true) }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) { scopeMenu }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu("Add", systemImage: "plus") {
                        ForEach(ItemKind.creatable) { kind in
                            Button(kind.title, systemImage: kind.symbol) { newKind = kind }
                        }
                    }
                }
            }
            .sheet(item: $newKind) { kind in
                EditItemView(kind: kind, folderID: { if case .folder(let folder) = scope { folder.id } else { nil } }())
            }
            .sheet(isPresented: $signsIn) { SignInAgainView() }
            .onChange(of: scope) { kind = nil }
            // The folder shown can be renamed or deleted elsewhere.
            .onChange(of: model.vault?.folders) { _, folders in
                if case .folder(let folder) = scope {
                    scope = folders?.first { $0.id == folder.id }.map(Scope.folder) ?? .all
                }
            }
        }
    }

    private func rows(_ items: [VaultItem]) -> some View {
        ForEach(items) { item in
            NavigationLink(value: item.id) { ItemRow(item: item) }
                .swipeActions(edge: .leading) {
                    if item.canCopyPassword {
                        Button("Password", systemImage: "doc.on.doc") { model.copy(item.content?.password ?? "", "Password") }
                            .tint(ThemeColor.themeAccent)
                    }
                }
                .contextMenu {
                    if let content = item.content, item.kind == .login {
                        if !content.username.isEmpty {
                            Button("Copy username", systemImage: "person") { model.copy(content.username, "Username") }
                        }
                        if item.canCopyPassword {
                            Button("Copy password", systemImage: "key") { model.copy(content.password, "Password") }
                        }
                        if item.canSeeSecrets, !item.needsCheck, let code = OneTimeCode(content.totp) {
                            Button("Copy code", systemImage: "clock") { model.copy(code.code(), "Code") }
                        }
                    }
                }
        }
    }

    private func chips(_ kinds: [ItemKind]) -> some View {
        ScrollView(.horizontal) {
            HStack(spacing: 8) {
                Chip(title: "All", symbol: nil, isOn: kind == nil) { kind = nil }
                ForEach(kinds) { one in
                    Chip(title: one.plural, symbol: one.symbol, isOn: kind == one) { kind = kind == one ? nil : one }
                }
            }
            .padding(.horizontal, 20)
        }
        .scrollIndicators(.hidden)
        .listRowInsets(EdgeInsets())
        .listRowBackground(Color.clear)
        .listRowSeparator(.hidden)
    }

    private var scopeMenu: some View {
        Menu("Show", systemImage: "line.3.horizontal.decrease") {
            Picker("Show", selection: $scope) {
                Label("All items", systemImage: "square.stack").tag(Scope.all)
                ForEach(model.vault?.folders ?? []) { Label($0.name, systemImage: "folder").tag(Scope.folder($0)) }
                if model.vault?.folders.isEmpty == false { Label("No folder", systemImage: "tray").tag(Scope.noFolder) }
                ForEach(model.vault?.organizations ?? []) {
                    Label($0.name, systemImage: "person.2").tag(Scope.organization($0))
                }
            }
            .pickerStyle(.inline)
            Picker("More", selection: $scope) {
                Label("Archive", systemImage: "archivebox").tag(Scope.archive)
                Label("Trash", systemImage: "trash").tag(Scope.trash)
            }
            .pickerStyle(.inline)
        }
    }

    private var signInAgain: some View {
        Button { signsIn = true } label: {
            HStack {
                StatusLabel("Sign in again to sync", .warning)
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.secondary)
            }
            .font(AppFont.ui(.subheadline, weight: .medium))
        }
        .listRowBackground(Rectangle().fill(.themeWarningSoft))
    }

    @ViewBuilder private var empty: some View {
        if !search.isEmpty {
            ContentUnavailableView.search(text: search)
        } else {
            switch scope {
            case .trash: ContentUnavailableView("The trash is empty", systemImage: "trash")
            case .archive: ContentUnavailableView("Nothing archived", systemImage: "archivebox")
            default:
                ContentUnavailableView {
                    Label("Nothing here yet", systemImage: "lock.rectangle.stack")
                } description: {
                    Text("Keep your first password safe.")
                } actions: {
                    Button("Add a login") { newKind = .login }.themedProminentButton().buttonBorderShape(.capsule)
                }
            }
        }
    }
}

extension VaultItem {
    /// Items that ask for a check first are copied from their own screen.
    var canCopyPassword: Bool { canSeeSecrets && !needsCheck && content?.password.isEmpty == false }
}

private struct Chip: View {
    let title: String
    let symbol: String?
    let isOn: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if let symbol { Image(systemName: symbol).font(.caption) }
                Text(title)
            }
            .font(AppFont.ui(.subheadline, weight: .medium))
            .padding(.horizontal, 14).padding(.vertical, 8)
            .foregroundStyle(isOn ? AnyShapeStyle(.themeOnAccent) : AnyShapeStyle(.primary))
            .background(isOn ? AnyShapeStyle(.themeAccent) : AnyShapeStyle(.themeSurface), in: .capsule)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}
