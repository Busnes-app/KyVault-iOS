import AuthenticationServices
import SwiftUI
import VaultKit

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @AppStorage(Preference.lockAfter, store: AppGroup.defaults) private var lockAfter = 60
    @AppStorage(Preference.clipboardSeconds, store: AppGroup.defaults) private var clipboardSeconds = 60
    @AppStorage(Preference.suggestions, store: AppGroup.defaults) private var suggestions = true
    @State private var isAutoFillOn = false
    @State private var asksToSignOut = false
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            ThemedForm {
                account
                autoFill
                Section {
                    Picker("Lock", selection: $lockAfter) {
                        ForEach(Preference.lockChoices, id: \.self) {
                            Text($0 == 0 ? "Immediately" : "After \(Preference.duration($0))").tag($0)
                        }
                    }
                    Picker("Clear copied values", selection: $clipboardSeconds) {
                        ForEach(Preference.clipboardChoices, id: \.self) { Text("After \(Preference.duration($0))").tag($0) }
                    }
                    Button("Lock now", systemImage: "lock") { model.lock(byHand: true) }
                } header: { Text("Security").sectionHeaderStyle() } footer: {
                    Text("The time counts from when you leave the app.").sectionFooterStyle()
                }
                Section {
                    NavigationLink { AppearanceView() } label: { Label("Appearance", systemImage: "paintpalette") }
                    NavigationLink { FoldersView() } label: { Label("Folders", systemImage: "folder") }
                    NavigationLink { AboutView() } label: { Label("About", systemImage: "info.circle") }
                }
                Section { Button("Sign out", role: .destructive) { asksToSignOut = true } }
            }
            .navigationTitle("Settings")
        }
        .signOutQuestion($asksToSignOut)
        .task(id: scenePhase) { isAutoFillOn = await ASCredentialIdentityStore.shared.state().isEnabled }
        .onChange(of: suggestions) { if let vault = model.vault { Suggestions.update(with: vault) } }
        .onChange(of: isAutoFillOn) { if let vault = model.vault { Suggestions.update(with: vault) } }
    }

    private var account: some View {
        Section {
            HStack(spacing: 14) {
                Image(systemName: "person.crop.circle.fill").font(.largeTitle).foregroundStyle(.themeAccent)
                VStack(alignment: .leading, spacing: 2) {
                    Text(model.account?.email ?? "").font(AppFont.ui(.body, weight: .semibold)).lineLimit(1)
                    Text(model.account?.server.name ?? "").font(AppFont.ui(.footnote)).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            .accessibilityElement(children: .combine)
            Button { Task { await model.sync(asked: true) } } label: {
                HStack {
                    Label("Sync now", systemImage: "arrow.triangle.2.circlepath")
                    Spacer()
                    if model.isSyncing { ProgressView() } else if let date = model.lastSync {
                        Text(date, format: .relative(presentation: .named)).font(AppFont.ui(.footnote)).foregroundStyle(.secondary)
                    }
                }
            }
            .disabled(model.isSyncing)
        }
    }

    private var autoFill: some View {
        Section {
            if isAutoFillOn {
                StatusLabel("AutoFill is on", .success)
                Toggle("Suggest logins above the keyboard", isOn: $suggestions)
            } else {
                Button("Turn on AutoFill", systemImage: "rectangle.and.pencil.and.ellipsis") {
                    Task {
                        // Asks in place; where iOS doesn't, its settings open.
                        if await !ASSettingsHelper.requestToTurnOnCredentialProviderExtension() {
                            try? await ASSettingsHelper.openCredentialProviderAppSettings()
                        }
                        isAutoFillOn = await ASCredentialIdentityStore.shared.state().isEnabled
                    }
                }
            }
        } header: { Text("AutoFill").sectionHeaderStyle() } footer: {
            Text("Fills your passwords and codes in apps and websites. Suggestions keep websites and usernames, never passwords, in iOS on this phone.")
                .sectionFooterStyle()
        }
    }
}

private struct AppearanceView: View {
    @AppStorage(ThemePair.defaultsKey, store: AppGroup.defaults) private var pair = ThemePair.heather.rawValue
    @AppStorage(Appearance.defaultsKey, store: AppGroup.defaults) private var appearance = Appearance.system.rawValue

    var body: some View {
        ThemedForm {
            Section {
                Picker("Appearance", selection: $appearance) {
                    ForEach(Appearance.allCases) { Text($0.title).tag($0.rawValue) }
                }
                .pickerStyle(.segmented)
            }
            Section {
                ForEach(ThemePair.allCases) { one in
                    Button { pair = one.rawValue } label: {
                        HStack(spacing: 14) {
                            ThemeSwatch(pair: one)
                            Text(one.title).foregroundStyle(Color.primary)
                            Spacer()
                            if one.rawValue == pair { Image(systemName: "checkmark").fontWeight(.semibold) }
                        }
                    }
                    .accessibilityAddTraits(one.rawValue == pair ? .isSelected : [])
                }
            } header: { Text("Colours").sectionHeaderStyle() }
        }
        .navigationTitle("Appearance")
    }
}

private struct FoldersView: View {
    @Environment(AppModel.self) private var model
    @State private var name = ""
    @State private var editing: VaultFolder?
    @State private var isNaming = false

    var body: some View {
        let folders = model.vault?.folders ?? []
        ThemedList {
            ForEach(folders) { folder in
                Button {
                    editing = folder
                    name = folder.name
                    isNaming = true
                } label: { Label(folder.name, systemImage: "folder").foregroundStyle(Color.primary) }
                .swipeActions { Button("Delete", role: .destructive) { Task { _ = await model.deleteFolder(folder.id) } } }
            }
            if !folders.isEmpty {
                Text("Deleting a folder keeps its items.").sectionFooterStyle().foregroundStyle(.secondary)
                    .listRowBackground(Color.clear)
            }
        }
        .overlay { if folders.isEmpty { ContentUnavailableView("No folders", systemImage: "folder") } }
        .navigationTitle("Folders")
        .toolbar {
            Button("New folder", systemImage: "plus") {
                editing = nil
                name = ""
                isNaming = true
            }
        }
        .alert(editing == nil ? "New folder" : "Rename folder", isPresented: $isNaming) {
            TextField("Name", text: $name)
            Button("Save") {
                let name = name.trimmingCharacters(in: .whitespaces), id = editing?.id
                if !name.isEmpty { Task { _ = await model.saveFolder(name, id: id) } }
            }
            Button("Cancel", role: .cancel) {}
        }
    }
}

private struct AboutView: View {
    private var version: String {
        let info = Bundle.main.infoDictionary
        return "\(info?["CFBundleShortVersionString"] as? String ?? "") (\(info?["CFBundleVersion"] as? String ?? ""))"
    }

    var body: some View {
        ThemedForm {
            Section {
                VStack(spacing: 14) {
                    BrandMark(size: 80)
                    Text("Krotri Vault").font(AppFont.ui(.title2, weight: .bold))
                    Text("Version \(version)").foregroundStyle(.secondary)
                    Text("Krotri, built on Ky Technologies.").font(AppFont.ui(.footnote)).foregroundStyle(.secondary)
                    LegalLinks()
                }
                .frame(maxWidth: .infinity)
            }
            .listRowBackground(Color.clear)
            Section {
                ForEach(["Argon2", "EFF word list", "Public suffix list", "Space Grotesk"], id: \.self) { name in
                    NavigationLink(name) { LicenceView(name: name) }
                }
            } header: { Text("Works by others").sectionHeaderStyle() }
        }
        .navigationTitle("About")
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct LicenceView: View {
    let name: String

    private var text: String {
        switch name {
        case "Argon2": Licences.argon2
        case "EFF word list": Licences.wordList
        case "Public suffix list": Licences.publicSuffixes
        default:
            Bundle.main.url(forResource: "SpaceGrotesk-OFL", withExtension: "txt")
                .flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        }
    }

    var body: some View {
        ScrollView { Text(text).font(.footnote).frame(maxWidth: .infinity, alignment: .leading).padding(20) }
            .background(.themeBackground)
            .navigationTitle(name)
            .navigationBarTitleDisplayMode(.inline)
    }
}
