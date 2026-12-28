import SwiftUI
import UIKit

@main
struct KyVaultApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup { RootView().environment(delegate.model) }
            .onChange(of: scenePhase, initial: true) { _, phase in
                delegate.cover.isShown = phase != .active
                delegate.model.sceneChanged(to: phase)
            }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate {
    let model = AppModel()
    let cover = PrivacyCover()

    func application(
        _ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        Preference.registerDefaults()
        AppFont.applyToUIKit()
        model.start()
        return true
    }

    func applicationProtectedDataDidBecomeAvailable(_ application: UIApplication) { model.start() }

    /// Other keyboards can read and send everything typed.
    func application(
        _ application: UIApplication, shouldAllowExtensionPointIdentifier point: UIApplication.ExtensionPointIdentifier
    ) -> Bool { point != .keyboard }
}

/// Hides the app in the app switcher. A window of its own, because sheets and alerts lie over the app's.
@MainActor final class PrivacyCover {
    private var windows: [UIWindow] = []

    var isShown = false {
        didSet {
            guard isShown != oldValue else { return }
            guard isShown else {
                for window in windows { window.isHidden = true }
                return windows = []
            }
            windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.map(Self.cover)
        }
    }

    private static func cover(_ scene: UIWindowScene) -> UIWindow {
        let cover = UIWindow(windowScene: scene)
        cover.windowLevel = .alert + 1
        cover.isUserInteractionEnabled = false
        cover.rootViewController = UIHostingController(rootView: CoverView())
        cover.overrideUserInterfaceStyle = ThemeChoice(defaults: AppGroup.defaults).appearance.interfaceStyle
        cover.isHidden = false
        return cover
    }
}

private struct CoverView: View {
    var body: some View {
        ZStack {
            Rectangle().fill(.themeBackground).ignoresSafeArea()
            BrandMark(size: 96)
        }
        .environment(\.themePair, ThemeChoice(defaults: AppGroup.defaults).pair)
    }
}
