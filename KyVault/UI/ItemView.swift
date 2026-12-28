import SwiftUI
import VaultKit

struct ItemView: View {
    let id: String

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var isEditing = false
    @State private var asksToDelete = false
    @State private var isChecked = false
    @State private var showsHistory = false

    var body: some View {
        // Always the newest state: a sync can change or remove the item while it is on screen.
        if let item = model.vault?.items.first(where: { $0.id == id }) {
            page(item)
        } else {
            ContentUnavailableView("This item is gone", systemImage: "trash").background(.themeBackground)
        }
    }

    private func page(_ item: VaultItem) -> some View {
        ThemedList {
            header(item).listRowBackground(Color.clear).listRowSeparator(.hidden)
            if let content = item.content {
                if item.needsCheck && !isChecked { checkFirst } else { details(item, content) }
            } else {
                Text("This phone can't read this item. Open it in the web vault.").foregroundStyle(.secondary)
            }
            facts(item)
        }
        .listSectionSpacing(.compact)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { toolbar(item) }
        .sheet(isPresented: $isEditing) { EditItemView(item: item) }
        .confirmationDialog(
            item.isDeleted ? "Delete this item forever?" : "Move this item to the trash?", isPresented: $asksToDelete,
            titleVisibility: .visible
        ) {
            Button(item.isDeleted ? "Delete forever" : "Move to trash", role: .destructive) {
                Task { if await item.isDeleted ? model.deleteForever(item) : model.trash(item) { dismiss() } }
            }
        }
    }

    private func header(_ item: VaultItem) -> some View {
        VStack(spacing: 12) {
            ItemTile(item: item, size: 72)
            Text(item.name).font(AppFont.ui(.title2, weight: .bold)).multilineTextAlignment(.center)
            let places = [
                model.vault?.organizations.first { $0.id == item.organizationID }.map { ($0.name, "person.2.fill") },
                model.vault?.folders.first { $0.id == item.folderID }.map { ($0.name, "folder.fill") },
            ].compactMap { $0 }
            if !places.isEmpty {
                HStack(spacing: 14) { ForEach(places, id: \.0) { Label($0.0, systemImage: $0.1) } }
                    .font(AppFont.ui(.footnote)).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }

    private var checkFirst: some View {
        Section {
            VStack(spacing: 14) {
                Text("This item asks for another check before it is shown.")
                    .multilineTextAlignment(.center).foregroundStyle(.secondary)
                WideButton("Show with \(Presence.name)", symbol: Presence.symbol) {
                    do {
                        try await Presence.check("Show this item").invalidate()
                        isChecked = true
                    } catch VaultError.cancelled {
                    } catch { model.problem = model.message(error) }
                }
            }
            .padding(.vertical, 8)
        }
    }

    @ViewBuilder private func details(_ item: VaultItem, _ content: ItemContent) -> some View {
        let shown = item.kind.fields.filter { !content[$0.id].isEmpty && $0.id != "totp" }
        if !shown.isEmpty || !content.totp.isEmpty {
            Section {
                ForEach(shown) { field in
                    ValueRow(
                        label: field.label, value: content[field.id], style: field.style,
                        isHidden: field.style.isSecret && !item.canSeeSecrets
                    )
                }
                if item.canSeeSecrets, !content.totp.isEmpty { CodeRow(secret: content.totp) }
            } footer: {
                if !item.canSeeSecrets { Text("Your organisation hides the passwords of this item.").sectionFooterStyle() }
            }
        }
        if content.hasPasskey {
            Section { Label("Has a passkey. Use it in the web vault's browser extension.", systemImage: "person.badge.key") }
        }
        if !content.uris.isEmpty {
            Section { ForEach(content.uris) { WebsiteRow(uri: $0.uri) } } header: { Text("Websites").sectionHeaderStyle() }
        }
        if !content.fields.isEmpty {
            Section {
                ForEach(content.fields) { field in
                    switch field.kind {
                    case .boolean:
                        LabeledContent(field.name) {
                            Image(systemName: field.value == "true" ? "checkmark.circle.fill" : "circle")
                                .accessibilityLabel(field.value == "true" ? "On" : "Off")
                        }
                    case .linked: LabeledContent(field.name, value: "Linked field")
                    case .text: ValueRow(label: field.name, value: field.value, style: .text)
                    case .hidden:
                        ValueRow(label: field.name, value: field.value, style: .secret, isHidden: !item.canSeeSecrets)
                    }
                }
            } header: { Text("More fields").sectionHeaderStyle() }
        }
        if !content.notes.isEmpty {
            Section {
                Text(content.notes).textSelection(.enabled)
            } header: { Text("Notes").sectionHeaderStyle() }
        }
        if item.canSeeSecrets, !content.history.isEmpty {
            Section {
                DisclosureGroup("Earlier passwords", isExpanded: $showsHistory) {
                    ForEach(Array(content.history.enumerated()), id: \.offset) { _, old in
                        ValueRow(
                            label: old.date?.formatted(date: .abbreviated, time: .shortened) ?? "Earlier",
                            value: old.password, style: .password
                        )
                    }
                }
            }
        }
    }

    private func facts(_ item: VaultItem) -> some View {
        Section {
            if item.attachments > 0 {
                Label(
                    "\(item.attachments == 1 ? "1 file" : "\(item.attachments) files") in the web vault", systemImage: "paperclip"
                )
            }
            if let changed = item.changed {
                LabeledContent("Changed", value: changed.formatted(date: .abbreviated, time: .shortened))
            }
            if let created = item.created {
                LabeledContent("Created", value: created.formatted(date: .abbreviated, time: .shortened))
            }
        }
        .font(AppFont.ui(.footnote))
        .foregroundStyle(.secondary)
    }

    @ToolbarContentBuilder private func toolbar(_ item: VaultItem) -> some ToolbarContent {
        ToolbarItemGroup(placement: .topBarTrailing) {
            if item.isDeleted {
                Button("Restore") { Task { if await model.restore(item) { dismiss() } } }.disabled(!item.canDelete)
            } else {
                Button(item.isFavorite ? "Remove from favourites" : "Add to favourites", systemImage: item.isFavorite ? "star.fill" : "star") {
                    Task { _ = await model.place(item, folderID: item.folderID, favorite: !item.isFavorite) }
                }
                if item.canEdit, item.canSeeSecrets, item.content != nil, !item.needsCheck || isChecked {
                    Button("Edit") { isEditing = true }
                }
            }
        }
        ToolbarItem(placement: .topBarTrailing) {
            Menu("More", systemImage: "ellipsis") {
                if !item.isDeleted, let folders = model.vault?.folders, !folders.isEmpty {
                    Picker(selection: Binding { item.folderID } set: { folder in
                        Task { _ = await model.place(item, folderID: folder, favorite: item.isFavorite) }
                    }) {
                        Text("No folder").tag(String?.none)
                        ForEach(folders) { Text($0.name).tag(String?.some($0.id)) }
                    } label: { Label("Folder", systemImage: "folder") }
                    .pickerStyle(.menu)
                }
                Button(item.isDeleted ? "Delete forever" : "Move to trash", systemImage: "trash", role: .destructive) {
                    asksToDelete = true
                }
                .disabled(!item.canDelete)
            }
        }
    }
}

/// One value: a tap copies it.
struct ValueRow: View {
    let label: String
    let value: String
    let style: ItemField.Style
    /// The person may not see it: no reveal, no copy.
    let isHidden: Bool

    @Environment(AppModel.self) private var model
    @State private var isShown = false

    init(label: String, value: String, style: ItemField.Style, isHidden: Bool = false) {
        self.label = label
        self.value = value
        self.style = style
        self.isHidden = isHidden
    }

    var body: some View {
        HStack {
            Button { if !isHidden { model.copy(value, label.isEmpty ? "Value" : label) } } label: {
                VStack(alignment: .leading, spacing: 3) {
                    Text(label).font(AppFont.ui(.footnote)).foregroundStyle(.secondary)
                    text.frame(maxWidth: .infinity, alignment: .leading)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityHint(isHidden ? "" : "Copies it")
            if style.isSecret, !isHidden { RevealButton(isShown: $isShown) }
        }
        .privacySensitive(style.isSecret)
    }

    @ViewBuilder private var text: some View {
        if style.isSecret, !isShown || isHidden {
            Text(verbatim: "••••••••••").accessibilityLabel("Hidden")
        } else if style == .password {
            PasswordText(value)
        } else {
            Text(value).font([.secret, .secretDigits, .number, .digits, .code].contains(style) ? .body.monospaced() : AppFont.ui(.body))
        }
    }
}

/// A password in which letters, digits and symbols can be told apart.
struct PasswordText: View {
    let password: String

    init(_ password: String) { self.password = password }

    var body: some View {
        password.reduce(Text(verbatim: "")) { text, character in
            let one = Text(verbatim: String(character))
            return if character.isNumber {
                Text("\(text)\(one.foregroundStyle(.themeAccent))")
            } else if character.isLetter {
                Text("\(text)\(one)")
            } else {
                Text("\(text)\(one.foregroundStyle(.themeDanger))")
            }
        }
        .font(.body.monospaced())
        .accessibilityLabel(Text(verbatim: password).speechSpellsOutCharacters())
    }
}

/// The current code of an authenticator key, with the time it has left.
private struct CodeRow: View {
    let secret: String
    @Environment(AppModel.self) private var model

    var body: some View {
        if let code = OneTimeCode(secret) {
            TimelineView(.periodic(from: .init(timeIntervalSince1970: 0), by: 1)) { time in
                let left = code.secondsLeft(at: time.date), now = code.code(at: time.date)
                Button { model.copy(code.code(), "Code") } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Verification code").font(AppFont.ui(.footnote)).foregroundStyle(.secondary)
                            Text(OneTimeCode.grouped(now)).font(.title2.monospacedDigit().weight(.semibold))
                                .contentTransition(.numericText())
                        }
                        Spacer()
                        ZStack {
                            Circle().stroke(.quaternary, lineWidth: 3)
                            Circle().trim(from: 0, to: Double(left) / Double(code.period))
                                .stroke(left <= 5 ? .themeDanger : .themeAccent, style: .init(lineWidth: 3, lineCap: .round))
                                .rotationEffect(.degrees(-90))
                            Text("\(left)").font(.caption2.monospacedDigit())
                        }
                        .frame(width: 32, height: 32)
                    }
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Verification code \(now), \(left) seconds left")
                .accessibilityHint("Copies it")
            }
        } else {
            LabeledContent("Verification code", value: "The key can't be read")
        }
    }
}

private struct WebsiteRow: View {
    let uri: String
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL

    /// Only web addresses open: an item could hold any other kind.
    private var website: URL? {
        guard let url = URL(string: uri.contains("://") ? uri : "https://" + uri),
              ["https", "http"].contains(url.scheme?.lowercased()), url.host() != nil else { return nil }
        return url
    }

    var body: some View {
        HStack {
            Button { model.copy(uri, "Address") } label: {
                Text(uri).lineLimit(2).frame(maxWidth: .infinity, alignment: .leading).contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityHint("Copies it")
            if let website {
                Button("Open", systemImage: "safari") { openURL(website) }.labelStyle(.iconOnly).buttonStyle(.borderless)
            }
        }
    }
}
