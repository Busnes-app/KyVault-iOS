import SwiftUI
import VaultKit

struct EditItemView: View {
    private struct Draft: Equatable {
        var content: ItemContent
        var folderID: String?
        var favorite = false
        var needsCheck = false
    }

    /// The item as it was when this opened. A sync meanwhile may change it, and then this can't be saved over it.
    @State private var base: VaultItem?
    @State private var original: Draft

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var draft: Draft
    @State private var isSaving = false
    @State private var asksToDiscard = false
    @State private var generates = false
    @FocusState private var isNaming: Bool

    init(kind: ItemKind, folderID: String?) {
        var content = ItemContent(kind: kind)
        if kind == .login { content.uris = [LoginURI()] }
        self.init(base: nil, Draft(content: content, folderID: folderID))
    }

    init(item: VaultItem) {
        self.init(base: item, Draft(
            content: item.content ?? ItemContent(kind: item.kind), folderID: item.folderID, favorite: item.isFavorite,
            needsCheck: item.needsCheck
        ))
    }

    private init(base: VaultItem?, _ draft: Draft) {
        _base = State(initialValue: base)
        _original = State(initialValue: draft)
        _draft = State(initialValue: draft)
    }

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            ThemedForm {
                Section {
                    TextField("Name", text: $draft.content.name, prompt: Text("Name").placeholderStyle())
                        .font(AppFont.ui(.title3, weight: .semibold)).focused($isNaming)
                }
                if !draft.content.kind.fields.isEmpty {
                    Section {
                        ForEach(draft.content.kind.fields) { field in
                            FieldEditor(field: field, value: $draft.content[field.id]) { generates = true }
                        }
                    }
                }
                if draft.content.kind == .login { websites }
                Section {
                    TextField("Notes", text: $draft.content.notes, prompt: Text("Notes").placeholderStyle(), axis: .vertical)
                        .lineLimit(draft.content.kind == .secureNote ? 8... : 3...)
                }
                customFields
                Section {
                    Picker("Folder", selection: $draft.folderID) {
                        Text("No folder").tag(String?.none)
                        ForEach(model.vault?.folders ?? []) { Text($0.name).tag(String?.some($0.id)) }
                    }
                    Toggle("Favourite", isOn: $draft.favorite)
                    Toggle("Ask for \(Presence.name) again", isOn: $draft.needsCheck)
                }
            }
            .navigationTitle(base == nil ? "New \(draft.content.kind.title.lowercased())" : "Edit")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { if draft == original { dismiss() } else { asksToDiscard = true } }
                        .confirmationDialog("Discard your changes?", isPresented: $asksToDiscard, titleVisibility: .visible) {
                            Button("Discard changes", role: .destructive) { dismiss() }
                        }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSaving { ProgressView() } else {
                        Button("Save") { Task { await save() } }.disabled(draft == original || !hasName)
                    }
                }
            }
            .sheet(isPresented: $generates) {
                GeneratorSheet { draft.content["password"] = $0 }
            }
        }
        .interactiveDismissDisabled(draft != original || isSaving)
        // The app's own alert lies behind this sheet.
        .problemAlert($model.problem)
        .onAppear { if base == nil { isNaming = true } }
    }

    private var hasName: Bool { !draft.content.name.trimmingCharacters(in: .whitespaces).isEmpty }

    private var websites: some View {
        Section {
            ForEach($draft.content.uris) { $uri in
                TextField("Website", text: $uri.uri, prompt: Text("example.com").placeholderStyle())
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            .onDelete { draft.content.uris.remove(atOffsets: $0) }
            Button("Add website", systemImage: "plus") { draft.content.uris.append(LoginURI()) }
        } header: { Text("Websites").sectionHeaderStyle() }
    }

    private var customFields: some View {
        Section {
            ForEach($draft.content.fields) { $field in
                VStack(alignment: .leading, spacing: 6) {
                    TextField("Label", text: $field.name, prompt: Text("Label").placeholderStyle())
                        .font(AppFont.ui(.footnote)).foregroundStyle(.secondary)
                    switch field.kind {
                    case .boolean: Toggle("On", isOn: Binding { field.value == "true" } set: { field.value = $0 ? "true" : "false" })
                    case .linked: Text("Linked field").foregroundStyle(.secondary)
                    case .hidden: SecretInput(label: field.name, value: $field.value)
                    case .text: TextField("Value", text: $field.value, prompt: Text("Value").placeholderStyle(), axis: .vertical)
                    }
                }
            }
            .onDelete { draft.content.fields.remove(atOffsets: $0) }
            Menu("Add field", systemImage: "plus") {
                Button("Text") { draft.content.fields.append(CustomField(kind: .text)) }
                Button("Hidden") { draft.content.fields.append(CustomField(kind: .hidden)) }
                Button("On or off") { draft.content.fields.append(CustomField(value: "false", kind: .boolean)) }
            }
        } header: { Text("More fields").sectionHeaderStyle() }
    }

    private func save() async {
        isSaving = true
        defer { isSaving = false }
        var content = draft.content
        content.uris.removeAll { $0.uri.trimmingCharacters(in: .whitespaces).isEmpty }
        if await model.save(
            content, of: base, folderID: draft.folderID, favorite: draft.favorite, needsCheck: draft.needsCheck
        ) {
            dismiss()
            model.show(base == nil ? "Saved" : "Changes saved")
        }
    }
}

private struct FieldEditor: View {
    let field: ItemField
    @Binding var value: String
    let generate: () -> Void

    var body: some View {
        HStack(alignment: .lastTextBaseline) {
            VStack(alignment: .leading, spacing: 3) {
                if !value.isEmpty {
                    Text(field.label).font(AppFont.ui(.footnote)).foregroundStyle(.secondary).accessibilityHidden(true)
                }
                input
            }
            if field.style == .password {
                Button("Generate a password", systemImage: "wand.and.stars", action: generate)
                    .labelStyle(.iconOnly).buttonStyle(.borderless)
            }
        }
    }

    @ViewBuilder private var input: some View {
        if field.style.isSecret {
            SecretInput(label: field.label, value: $value)
        } else {
            TextField(field.label, text: $value, prompt: Text(field.label).placeholderStyle())
                .keyboardType(field.style.keyboard)
                .textInputAutocapitalization(field.style == .text ? .words : .never)
                .autocorrectionDisabled()
        }
    }
}

private struct SecretInput: View {
    let label: String
    @Binding var value: String
    @State private var isShown = false

    var body: some View {
        HStack {
            Group {
                if isShown {
                    TextField(label, text: $value, prompt: Text(label).placeholderStyle()).font(.body.monospaced())
                } else {
                    SecureField(label, text: $value, prompt: Text(label).placeholderStyle())
                }
            }
            // Keeps iOS from offering to save or fill this one itself.
            .textContentType(.init(rawValue: "")).textInputAutocapitalization(.never).autocorrectionDisabled()
            RevealButton(isShown: $isShown)
        }
    }
}

private extension ItemField.Style {
    var keyboard: UIKeyboardType {
        switch self {
        case .email, .username: .emailAddress
        case .phone: .phonePad
        case .digits, .secretDigits, .number: .numbersAndPunctuation
        case .code: .asciiCapable
        case .text, .password, .secret: .default
        }
    }
}
