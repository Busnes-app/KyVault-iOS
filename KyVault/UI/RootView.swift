import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model
    @AppStorage(ThemePair.defaultsKey, store: AppGroup.defaults) private var pair = ThemePair.heather.rawValue
    @AppStorage(Appearance.defaultsKey, store: AppGroup.defaults) private var appearance = Appearance.system.rawValue

    private var theme: ThemeChoice { ThemeChoice(storedPair: pair, storedAppearance: appearance) }

    var body: some View {
        @Bindable var model = model
        ZStack {
            Rectangle().fill(.themeBackground).ignoresSafeArea()
            switch model.phase {
            case .starting: BrandMark(size: 96)
            case .signedOut: WelcomeView()
            case .locked: LockView()
            case .open: MainView()
            }
        }
        .animation(.smooth(duration: 0.25), value: model.phase)
        .overlay(alignment: .bottom) {
            if let toast = model.toast {
                Label(toast, systemImage: "checkmark.circle.fill")
                    .font(AppFont.ui(.subheadline, weight: .medium))
                    .padding(.horizontal, 18).padding(.vertical, 12)
                    .glassEffect(.regular, in: .capsule)
                    .padding(.bottom, 72)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .allowsHitTesting(false)
            }
        }
        .animation(.snappy, value: model.toast)
        .sensoryFeedback(.success, trigger: model.toast) { _, new in new != nil }
        .problemAlert($model.problem)
        .font(AppFont.ui(.body))
        .tint(ThemeColor.themeAccent)
        .environment(\.themePair, theme.pair)
        .onChange(of: theme, initial: true) { theme.apply() }
        .onChange(of: model.toast) { _, new in if let new { AccessibilityNotification.Announcement(new).post() } }
    }
}

extension View {
    func problemAlert(_ problem: Binding<String?>) -> some View {
        alert("Vault", isPresented: Binding { problem.wrappedValue != nil } set: { if !$0 { problem.wrappedValue = nil } }) {
            Button("OK") {}
        } message: { Text(problem.wrappedValue ?? "") }
    }
}

extension ThemeChoice {
    /// Set on the window rather than through `preferredColorScheme`, so sheets, alerts and
    /// confirmation dialogs follow it and returning to System takes effect at once. The window
    /// tint colors UIKit alerts; SwiftUI views take the accent from `.tint(ThemeColor.themeAccent)`.
    @MainActor func apply() {
        for scene in UIApplication.shared.connectedScenes {
            for window in (scene as? UIWindowScene)?.windows ?? [] {
                window.overrideUserInterfaceStyle = appearance.interfaceStyle
                window.tintColor = UIColor(named: pair.assetName(.accent))
            }
        }
    }
}

private struct MainView: View {
    var body: some View {
        TabView {
            Tab("Vault", systemImage: "lock.rectangle.stack.fill") { VaultListView() }
            Tab("Generator", systemImage: "wand.and.stars") { GeneratorTab() }
            Tab("Settings", systemImage: "gearshape.fill") { SettingsView() }
        }
    }
}

struct LockView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var asksToSignOut = false
    @State private var signsIn = false
    @State private var hasAsked = false

    var body: some View {
        VStack(spacing: 0) {
            Spacer()
            BrandMark(size: 104)
            Text("Vault is locked").font(AppFont.ui(.title, weight: .bold)).padding(.top, 28)
            if let account = model.account {
                Text(account.email).foregroundStyle(.secondary).padding(.top, 6)
            }
            Spacer()
            VStack(spacing: 14) {
                if model.needsSignIn {
                    WideButton("Sign in again", symbol: "person.badge.key.fill") { signsIn = true }
                } else {
                    WideButton("Unlock with \(Presence.name)", symbol: Presence.symbol, isBusy: model.isUnlocking) {
                        await model.unlock()
                    }
                }
                Button("Sign out") { asksToSignOut = true }.padding(.vertical, 8)
            }
        }
        .padding(24)
        .frame(maxWidth: 460)
        .task(id: scenePhase) {
            guard scenePhase == .active, !hasAsked, !model.lockedByHand else { return }
            hasAsked = true
            // An unlock question while the app is still opening is dropped by iOS.
            try? await Task.sleep(for: .milliseconds(350))
            await model.unlock()
        }
        .signOutQuestion($asksToSignOut)
        .sheet(isPresented: $signsIn) { SignInAgainView() }
    }
}

extension View {
    func signOutQuestion(_ isShown: Binding<Bool>) -> some View { modifier(SignOutQuestion(isShown: isShown)) }
}

private struct SignOutQuestion: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var isShown: Bool

    func body(content: Content) -> some View {
        content.alert("Sign out?", isPresented: $isShown) {
            Button("Sign out", role: .destructive) { model.signOut() }
            Button("Cancel", role: .cancel) {}
        } message: { Text("This erases the vault from this phone. Everything stays on the server.") }
    }
}

/// The main action of a screen, across its width.
struct WideButton: View {
    let title: String
    let symbol: String?
    let isBusy: Bool
    let isPlain: Bool
    let action: () async -> Void
    @State private var isRunning = false

    init(_ title: String, symbol: String? = nil, isBusy: Bool = false, isPlain: Bool = false, action: @escaping () async -> Void) {
        self.title = title
        self.symbol = symbol
        self.isBusy = isBusy
        self.isPlain = isPlain
        self.action = action
    }

    var body: some View {
        let button = Button {
            isRunning = true
            Task {
                await action()
                isRunning = false
            }
        } label: {
            HStack(spacing: 10) {
                if isBusy || isRunning { ProgressView().tint(nil) } else if let symbol { Image(systemName: symbol) }
                Text(title)
            }
            .font(AppFont.ui(.body, weight: .semibold))
            .frame(maxWidth: .infinity, minHeight: 34)
        }
        .controlSize(.large)
        .buttonBorderShape(.capsule)
        .disabled(isBusy || isRunning)
        if isPlain { button.buttonStyle(.bordered) } else { button.themedProminentButton() }
    }
}
