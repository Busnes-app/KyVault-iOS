import SwiftUI
import VaultKit

struct GeneratorTab: View {
    var body: some View {
        NavigationStack { GeneratorView(password: nil).navigationTitle("Generator") }
    }
}

/// The generator over an item's form, with a button that takes the password.
struct GeneratorSheet: View {
    let use: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""

    var body: some View {
        NavigationStack {
            GeneratorView(password: $password)
                .navigationTitle("New password")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel) { dismiss() } }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Use") {
                            use(password)
                            dismiss()
                        }
                    }
                }
        }
        .presentationDetents([.large])
    }
}

private struct GeneratorView: View {
    /// Where the form wants the password; nil in the tab.
    let password: Binding<String>?

    @Environment(AppModel.self) private var model
    @State private var recipe = PasswordRecipe.saved
    @State private var current = ""

    var body: some View {
        ThemedForm {
            Section {
                VStack(spacing: 18) {
                    PasswordText(current)
                        .font(.title3.monospaced())
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity, minHeight: 96)
                        .accessibilityIdentifier("generated")
                    StrengthBar(bits: recipe.strength)
                    HStack(spacing: 12) {
                        WideButton("New", symbol: "arrow.clockwise", isPlain: true) { renew() }
                        if password == nil {
                            WideButton("Copy", symbol: "doc.on.doc") { model.copy(current, "Password") }
                        }
                    }
                }
                .padding(.vertical, 8)
            }
            Section {
                Picker("Style", selection: $recipe.style) {
                    Text("Characters").tag(PasswordRecipe.Style.characters)
                    Text("Words").tag(PasswordRecipe.Style.words)
                }
                .pickerStyle(.segmented)
                switch recipe.style {
                case .characters:
                    amount("Length", $recipe.length, PasswordRecipe.lengths)
                    Toggle("Capital letters", isOn: $recipe.uppercase)
                    Toggle("Digits", isOn: $recipe.digits)
                    Toggle("Symbols", isOn: $recipe.symbols)
                    Toggle("Leave out look-alikes", isOn: $recipe.avoidsLookalikes)
                case .words:
                    amount("Words", $recipe.words, PasswordRecipe.wordCounts)
                    Picker("Between words", selection: $recipe.separator) {
                        Text("Hyphen").tag("-")
                        Text("Full stop").tag(".")
                        Text("Underscore").tag("_")
                        Text("Space").tag(" ")
                    }
                    Toggle("Capitalise", isOn: $recipe.capitalizes)
                    Toggle("Add a digit", isOn: $recipe.addsNumber)
                }
            }
        }
        .onAppear { if current.isEmpty { renew() } }
        .onChange(of: recipe) {
            PasswordRecipe.saved = recipe
            renew()
        }
    }

    private func amount(_ title: String, _ value: Binding<Int>, _ range: ClosedRange<Int>) -> some View {
        VStack(alignment: .leading) {
            LabeledContent(title) { Text("\(value.wrappedValue)").monospacedDigit() }
            Slider(
                value: Binding { Double(value.wrappedValue) } set: { value.wrappedValue = Int($0.rounded()) },
                in: Double(range.lowerBound)...Double(range.upperBound)
            ) { Text(title) }
        }
    }

    private func renew() {
        current = recipe.generate()
        password?.wrappedValue = current
    }
}

private struct StrengthBar: View {
    let bits: Double

    private var level: (Int, String, ThemeColor) {
        switch bits {
        case ..<50: (1, "Weak", .themeDanger)
        case ..<64: (2, "Fair", .themeWarning)
        case ..<100: (3, "Strong", .themeSuccess)
        default: (4, "Very strong", .themeSuccess)
        }
    }

    var body: some View {
        let (filled, word, color) = level
        VStack(spacing: 8) {
            HStack(spacing: 5) {
                ForEach(1...4, id: \.self) { step in
                    Capsule().fill(step <= filled ? AnyShapeStyle(color) : AnyShapeStyle(.quaternary)).frame(height: 5)
                }
            }
            Text(word).font(AppFont.ui(.footnote, weight: .medium)).foregroundStyle(color)
        }
        .animation(.snappy, value: filled)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Strength: \(word)")
    }
}
