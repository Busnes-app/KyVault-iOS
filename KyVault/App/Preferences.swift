import Foundation
import VaultKit

/// The names of the settings. Nothing secret is among them.
enum Preference {
    static let lockAfter = "lock-after"
    static let clipboardSeconds = "clipboard-seconds"
    static let suggestions = "autofill-suggestions"
    static let recipe = "password-recipe"
    static let deviceID = "device-id"

    static let lockChoices = [0, 60, 300, 900]
    static let clipboardChoices = [30, 60, 120, 300]

    static func registerDefaults() {
        AppGroup.defaults.register(defaults: [lockAfter: 60, clipboardSeconds: 60, suggestions: true])
    }

    static func duration(_ seconds: Int) -> String {
        Duration.seconds(seconds).formatted(.units(allowed: [.minutes, .seconds], width: .wide))
    }

    /// One random ID for as long as the app is installed, so a server counts one phone.
    static var thisDevice: String {
        if let id = AppGroup.defaults.string(forKey: deviceID) { return id }
        let id = UUID().uuidString.lowercased()
        AppGroup.defaults.set(id, forKey: deviceID)
        return id
    }
}

extension PasswordRecipe {
    static var saved: PasswordRecipe {
        get {
            AppGroup.defaults.data(forKey: Preference.recipe)
                .flatMap { try? JSONDecoder().decode(PasswordRecipe.self, from: $0) } ?? PasswordRecipe()
        }
        set { AppGroup.defaults.set(try? JSONEncoder().encode(newValue), forKey: Preference.recipe) }
    }
}
