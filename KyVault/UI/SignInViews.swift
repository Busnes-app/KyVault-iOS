import SwiftUI
import VaultKit

struct WelcomeView: View {
    @Environment(AppModel.self) private var model
    @State private var usesOwnServer = false

    var body: some View {
        VStack(spacing: 0) {
            Spacer()
            BrandMark(size: 112)
            Text("Krotri Vault").font(AppFont.ui(.largeTitle, weight: .bold)).padding(.top, 28)
            Text("Your passwords, cards and notes. Only you hold the key.")
                .multilineTextAlignment(.center).foregroundStyle(.secondary).padding(.top, 8).padding(.horizontal, 20)
            Spacer()
            VStack(spacing: 14) {
                KrotriButton()
                WideButton("Use your own server", isPlain: true) { usesOwnServer = true }
            }
            LegalLinks().padding(.top, 20)
        }
        .padding(24)
        .frame(maxWidth: 460)
        .sheet(isPresented: $usesOwnServer) { NavigationStack { ServerSignInView() } }
    }
}

private struct KrotriButton: View {
    @Environment(AppModel.self) private var model
    @State private var web = WebSignIn()
    @State private var problem: String?
    @State private var waiting: WaitingSignIn?

    var body: some View {
        WideButton("Sign in with Krotri") {
            let vault = HostedVault.current, web = web
            let signIn = KrotriSignIn(vault: vault, phone: model.phone, transport: model.transport)
            do {
                try await model.finish(signIn) { try await signIn.signIn { try await web.open($0, host: vault.host) } }
            } catch VaultError.noVault { waiting = WaitingSignIn(signIn: signIn) } catch VaultError.cancelled {
            } catch { problem = model.message(error) }
        }
        .problemAlert($problem)
        .sheet(item: $waiting) { NoVaultView(signIn: $0.signIn) }
    }
}

private struct WaitingSignIn: Identifiable {
    let id = UUID()
    let signIn: KrotriSignIn
}

/// A new Krotri account: only the web vault can create the first keys. The sign-in waits here, so it needs no repeat.
private struct NoVaultView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let signIn: KrotriSignIn
    @State private var isStillMissing = false
    @State private var running: Task<Void, any Error>?
    @State private var problem: String?

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Spacer()
                BrandMark(size: 88)
                Text("Your vault isn't set up yet").font(AppFont.ui(.title2, weight: .bold)).padding(.top, 24)
                Text("You're signed in. Open Krotri Vault in a browser once to set it up, then come back here and continue.")
                    .foregroundStyle(.secondary).padding(.top, 8)
                if isStillMissing {
                    Label("There is still no vault. Finish the setup in the browser first.", systemImage: "exclamationmark.circle")
                        .padding(.top, 20)
                }
                Spacer()
                VStack(spacing: 14) {
                    WideButton("Continue") { await goOn() }
                    Link("Open in browser", destination: URL(string: "https://\(HostedVault.current.host)")!).padding(.vertical, 8)
                }
            }
            .multilineTextAlignment(.center)
            .padding(24)
            .frame(maxWidth: 460)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(.themeBackground)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel) { cancel() } } }
        }
        .interactiveDismissDisabled()
        .problemAlert($problem)
    }

    /// The person changed their mind: an answer still on its way must not open the vault any more.
    private func cancel() {
        running?.cancel()
        dismiss()
    }

    private func goOn() async {
        let task = Task { try await model.finish(signIn) { try await signIn.openVault() } }
        running = task
        do {
            try await task.value
            dismiss()
        } catch VaultError.noVault {
            isStillMissing = true
            AccessibilityNotification.Announcement("There is still no vault.").post()
        } catch VaultError.cancelled {
        } catch { if !task.isCancelled { problem = model.message(error) } }
    }
}

/// For a sign-in the server ended. The vault on this phone stays until the same person has signed in again.
struct SignInAgainView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            if let account = model.account, !account.isKrotri {
                ServerSignInView(server: account.server.name, email: account.email)
            } else {
                VStack(spacing: 20) {
                    BrandMark(size: 88)
                    Text("Sign in again to sync your vault.").multilineTextAlignment(.center)
                    KrotriButton()
                }
                .padding(24)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(.themeBackground)
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel) { dismiss() } } }
            }
        }
        .onChange(of: model.needsSignIn) { _, needs in if !needs { dismiss() } }
    }
}

struct ServerSignInView: View {
    private enum Field { case server, email, password, code }

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var server: String
    @State private var email: String
    @State private var password = ""
    @State private var showsPassword = false
    @State private var code = ""
    @State private var ways: [SecondFactor] = []
    @State private var way = SecondFactor.authenticator
    @State private var signIn: PasswordSignIn?
    @State private var isBusy = false
    @State private var problem: String?
    @State private var emailSent = false
    @FocusState private var focus: Field?

    init(server: String = "", email: String = "") {
        _server = State(initialValue: server)
        _email = State(initialValue: email)
    }

    private var isRepeat: Bool { model.account != nil }

    var body: some View {
        ThemedForm {
            if ways.isEmpty { credentials } else { secondStep }
            Section {
                WideButton(ways.isEmpty ? "Sign in" : "Verify", isBusy: isBusy) { await submit() }
                    .disabled(!isComplete)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }
        }
        .navigationTitle(ways.isEmpty ? "Sign in" : "Second step")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel) { dismiss() } } }
        .interactiveDismissDisabled(isBusy)
        .onSubmit(next)
        .problemAlert($problem)
        .onAppear { focus = isRepeat ? .password : .server }
    }

    private var isComplete: Bool {
        !isBusy && (ways.isEmpty ? !server.isEmpty && !email.isEmpty && !password.isEmpty : !code.isEmpty)
    }

    @ViewBuilder private var credentials: some View {
        Section {
            TextField("Server", text: $server, prompt: Text("vault.example.com").placeholderStyle())
                .keyboardType(.URL).textContentType(.URL).focused($focus, equals: .server).disabled(isRepeat)
                .accessibilityIdentifier("server")
        } header: { Text("Server").sectionHeaderStyle() } footer: {
            Text("The address you use for the web vault. Works with Krotri Vault and Vaultwarden servers.").sectionFooterStyle()
        }
        Section {
            TextField("Email", text: $email, prompt: Text("Email").placeholderStyle())
                .keyboardType(.emailAddress).textContentType(.username).focused($focus, equals: .email).disabled(isRepeat)
            HStack {
                Group {
                    if showsPassword {
                        TextField("Master password", text: $password, prompt: Text("Master password").placeholderStyle())
                    } else {
                        SecureField("Master password", text: $password, prompt: Text("Master password").placeholderStyle())
                    }
                }
                .textContentType(.password).focused($focus, equals: .password).submitLabel(.go)
                RevealButton(isShown: $showsPassword)
            }
        } header: { Text("Account").sectionHeaderStyle() } footer: {
            Text("Your master password never leaves this phone.").sectionFooterStyle()
        }
        .textInputAutocapitalization(.never).autocorrectionDisabled()
    }

    @ViewBuilder private var secondStep: some View {
        Section {
            if ways.count > 1 {
                Picker("Method", selection: $way) { ForEach(ways) { Text($0.title).tag($0) } }
            }
            TextField("Code", text: $code, prompt: Text("Code").placeholderStyle())
                .keyboardType(way == .yubiKey ? .asciiCapable : .numberPad)
                .textContentType(.oneTimeCode).textInputAutocapitalization(.never).autocorrectionDisabled()
                .font(.title2.monospacedDigit()).focused($focus, equals: .code)
            if way == .email {
                Button(emailSent ? "Send another code" : "Send a code") {
                    Task {
                        do {
                            try await signIn?.sendEmailCode()
                            emailSent = true
                        } catch { problem = model.message(error) }
                    }
                }
            }
        } footer: { Text(way.hint).sectionFooterStyle() }
        .onAppear { focus = .code }
    }

    private func next() {
        switch focus {
        case .server: focus = .email
        case .email: focus = .password
        default: if isComplete { Task { await submit() } }
        }
    }

    private func submit() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            let result: (Session, VaultKey)
            if let signIn, !ways.isEmpty {
                result = try await signIn.finish((way, code))
            } else {
                guard let address = ServerAddress(typed: server) else { throw VaultError.notAVault }
                guard HostedVault.current.allows(address) else { throw VaultError.otherBuild }
                let signIn = PasswordSignIn(
                    server: address, email: email, phone: model.phone, earlier: model.account, transport: model.transport
                )
                self.signIn = signIn
                result = try await signIn.start(password: password)
            }
            try await model.finishSignIn(result)
            password = ""
            dismiss()
        } catch VaultError.secondFactor(let offered) {
            guard let first = offered.first else { return problem = VaultError.secondFactor([]).localizedDescription }
            ways = offered
            way = first
            password = ""
        } catch {
            code = ""
            problem = model.message(error)
        }
    }
}

private extension SecondFactor {
    var title: String {
        switch self {
        case .authenticator: "Authenticator app"
        case .email: "Email"
        case .yubiKey: "YubiKey"
        }
    }

    var hint: String {
        switch self {
        case .authenticator: "Enter the 6-digit code from your authenticator app."
        case .email: "Send a code to your email address, then enter it here."
        case .yubiKey: "Plug in your YubiKey and touch it."
        }
    }
}

struct RevealButton: View {
    @Binding var isShown: Bool

    var body: some View {
        Button { isShown.toggle() } label: {
            Image(systemName: isShown ? "eye.slash" : "eye").frame(minWidth: 32, minHeight: 32).contentShape(.rect)
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(isShown ? "Hide" : "Show")
    }
}

struct LegalLinks: View {
    var body: some View {
        HStack(spacing: 18) {
            Link("Terms", destination: URL(string: "https://krotri.com/eula.html")!)
            Link("Privacy", destination: URL(string: "https://krotri.com/privacy.html")!)
        }
        .font(AppFont.ui(.footnote))
    }
}
