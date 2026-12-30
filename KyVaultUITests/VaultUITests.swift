import XCTest

/// Walks through the app against a test server. Runs only when one is named in the environment:
/// `TEST_RUNNER_VAULT_SERVER`, `TEST_RUNNER_VAULT_EMAIL` and `TEST_RUNNER_VAULT_PASSWORD`.
@MainActor
final class VaultUITests: XCTestCase {
    private var app: XCUIApplication!
    private var environment: [String: String] { ProcessInfo.processInfo.environment }

    override func setUp() async throws {
        continueAfterFailure = false
        try XCTSkipIf(environment["VAULT_SERVER"] == nil, "No test server is named")
        app = XCUIApplication()
        app.launch()
    }

    func testVault() throws {
        signIn()
        picture("list")

        let search = app.searchFields.firstMatch
        search.tap()
        search.typeText("rail")
        XCTAssert(app.staticTexts["Harbour Rail"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["Fern Mail"].exists)
        picture("search")
        search.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 4))
        for name in ["Close", "Cancel"] where app.buttons[name].exists {
            app.buttons[name].firstMatch.tap()
            break
        }

        app.staticTexts["Fern Mail"].tap()
        XCTAssert(app.buttons["Show"].firstMatch.waitForExistence(timeout: 5))
        app.buttons["Show"].firstMatch.tap()
        picture("item")
        app.navigationBars.buttons.firstMatch.tap()

        add()
        lockAndUnlock()

        tab("Generator").tap()
        XCTAssert(app.buttons["Copy"].waitForExistence(timeout: 5))
        picture("generator")
        app.buttons["Words"].tap()
        picture("generator-words")

        tab("Settings").tap()
        picture("settings")
        app.staticTexts["Appearance"].firstMatch.tap()
        XCTAssert(app.buttons["Dark"].waitForExistence(timeout: 5))
        app.buttons["Dark"].tap()
        picture("appearance-dark")
        app.navigationBars.buttons.firstMatch.tap()
        tab("Vault").tap()
        picture("list-dark")
        app.staticTexts["Fern Mail"].tap()
        picture("item-dark")
        app.navigationBars.buttons.firstMatch.tap()

        tab("Settings").tap()
        app.staticTexts["Appearance"].firstMatch.tap()
        app.buttons["System"].tap()
        app.navigationBars.buttons.firstMatch.tap()
        app.swipeUp()
        app.buttons["Sign out"].tap()
        app.alerts.buttons["Sign out"].tap()
        XCTAssert(app.buttons["Use your own server"].waitForExistence(timeout: 5))
    }

    /// Turns AutoFill on and fills a page in Safari. "Vault Staging" is the debug build; the other one may be installed too.
    /// `VAULT_PAGE` is a page with a login form on the test server's host.
    func testAutoFill() throws {
        let page = try XCTUnwrap(environment["VAULT_PAGE"].flatMap(URL.init(string:)))
        signIn()
        tab("Settings").tap()
        app.buttons["Turn on AutoFill"].tap()
        // iOS opens its own settings here.
        let settings = XCUIApplication(bundleIdentifier: "com.apple.Preferences")
        let vault = settings.switches.matching(NSPredicate(format: "label BEGINSWITH 'Vault Staging'")).firstMatch
        XCTAssert(vault.waitForExistence(timeout: 10), settings.debugDescription)
        vault.coordinate(withNormalizedOffset: CGVector(dx: 0.9, dy: 0.5)).tap()
        Thread.sleep(forTimeInterval: 2)
        picture("ios-settings")
        XCTAssertEqual(vault.value as? String, "1", settings.debugDescription)
        // The simulator has no service for the app to ask whether AutoFill is on, or to keep suggestions in:
        // "AutoFill is on" and the names above the keyboard show on an iPhone only.

        let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
        safari.launch()
        safari.open(page)
        let field = safari.webViews.textFields.firstMatch
        XCTAssert(field.waitForExistence(timeout: 20))
        field.tap()
        Thread.sleep(forTimeInterval: 2)
        picture("safari-field")
        let passwords = safari.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS[c] 'passwords'")).firstMatch
        XCTAssert(passwords.waitForExistence(timeout: 10), safari.debugDescription)
        passwords.tap()
        Thread.sleep(forTimeInterval: 3)
        picture("safari-choice")
        let provider = safari.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH 'Vault Staging'")).firstMatch
        XCTAssert(provider.waitForExistence(timeout: 5), safari.debugDescription)
        provider.tap()
        let login = safari.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'demo'")).firstMatch
        for _ in 0..<10 where !login.exists {
            face()
            if login.waitForExistence(timeout: 1) { break }
        }
        picture("safari-vault")
        login.tap()
        for _ in 0..<10 where field.value as? String != "demo" { Thread.sleep(forTimeInterval: 0.5) }
        XCTAssertEqual(field.value as? String, "demo")
        picture("safari-filled")
    }

    /// `VAULT_CODE` is a current code of the account's authenticator app.
    func testSecondStep() throws {
        try XCTSkipIf(environment["VAULT_CODE"] == nil, "The account has no second step")
        typeCredentials()
        app.buttons["Sign in"].firstMatch.tap()
        let code = app.textFields["Code"]
        XCTAssert(code.waitForExistence(timeout: 30))
        picture("second-step")
        code.typeText(environment["VAULT_CODE"]!)
        app.buttons["Verify"].tap()
        XCTAssert(app.staticTexts["Fern Mail"].waitForExistence(timeout: 30))
    }

    /// The server ends the session: the vault stays readable, and signing in again brings the sync back.
    /// `VAULT_END` is an address on the test server's host that ends every session of the account.
    func testSignInAgain() async throws {
        let address = try XCTUnwrap(environment["VAULT_END"].flatMap(URL.init(string:)))
        signIn()
        try await endSession(address)
        tab("Vault").tap()
        XCTAssert(app.staticTexts["Fern Mail"].waitForExistence(timeout: 5))
        restartAndUnlock()

        let again = app.staticTexts["Sign in again to sync"]
        XCTAssert(again.waitForExistence(timeout: 30))
        picture("sign-in-again")
        again.tap()
        let password = app.secureTextFields["Master password"]
        XCTAssert(password.waitForExistence(timeout: 5))
        password.typeText("wrong\n")
        XCTAssert(app.alerts.firstMatch.waitForExistence(timeout: 30))
        app.alerts.buttons["OK"].tap()
        password.tap()
        password.typeText(XCUIKeyboardKey.delete.rawValue + environment["VAULT_PASSWORD"]!)
        app.buttons["Sign in"].firstMatch.tap()
        XCTAssert(password.waitForNonExistence(timeout: 30))
        XCTAssert(again.waitForNonExistence(timeout: 10))
        // The new key and the new copy are the ones on this phone now.
        restartAndUnlock()
        XCTAssertFalse(again.waitForExistence(timeout: 5))

        // From the lock screen, where the vault on this phone is opened first.
        try await endSession(address)
        app.swipeUp()
        app.buttons["Lock now"].tap()
        XCTAssert(unlockButton.waitForExistence(timeout: 5))
        picture("locked-sign-in-again")
        app.buttons["Sign in again"].tap()
        XCTAssert(password.waitForExistence(timeout: 5))
        password.typeText(environment["VAULT_PASSWORD"]!)
        app.buttons["Sign in"].firstMatch.tap()
        for _ in 0..<20 where !tab("Vault").exists {
            face()
            if tab("Vault").waitForExistence(timeout: 1) { break }
        }
        XCTAssert(password.waitForNonExistence(timeout: 10))
        tab("Vault").tap()
        XCTAssert(app.staticTexts["Fern Mail"].waitForExistence(timeout: 10))
        XCTAssertFalse(again.exists)
        restartAndUnlock()
    }

    private func endSession(_ address: URL) async throws {
        var end = URLRequest(url: address)
        end.httpMethod = "POST"
        let (_, answer) = try await URLSession.shared.data(for: end)
        XCTAssertEqual((answer as? HTTPURLResponse)?.statusCode, 200)
        tab("Settings").tap()
        app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Sync now'")).firstMatch.tap()
        XCTAssert(app.alerts.firstMatch.waitForExistence(timeout: 30))
        app.alerts.buttons.firstMatch.tap()
    }

    /// Control Center covers the app without sending it to the background. A moment is fine, a while is not.
    func testLocksBehindControlCenter() throws {
        signIn()
        tab("Settings").tap()
        app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Lock,'")).firstMatch.tap()
        app.buttons["Immediately"].tap()
        for (seconds, isLocked) in [(2.0, false), (17.0, true)] {
            let corner = app.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.005))
            corner.press(forDuration: 0.05, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.6)))
            Thread.sleep(forTimeInterval: seconds)
            let screen = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
            screen.name = "control-center-\(Int(seconds))"
            screen.lifetime = .keepAlways
            add(screen)
            XCTAssertEqual(app.state, .runningForeground)
            let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
            springboard.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.98)).tap()
            XCTAssertEqual(unlockButton.waitForExistence(timeout: 5), isLocked)
        }
    }

    /// The bar is at the bottom on iPhone and at the top on iPad.
    private func tab(_ name: String) -> XCUIElement {
        let bar = app.tabBars.buttons[name]
        return bar.exists ? bar : app.buttons[name].firstMatch
    }

    private func typeCredentials() {
        app.buttons["Use your own server"].tap()
        let server = app.textFields["server"]
        XCTAssert(server.waitForExistence(timeout: 5))
        server.typeText(environment["VAULT_SERVER"]! + "\n")
        app.textFields["Email"].typeText(environment["VAULT_EMAIL"]! + "\n")
        app.secureTextFields["Master password"].typeText(environment["VAULT_PASSWORD"]!)
    }

    private func signIn() {
        let own = app.buttons["Use your own server"]
        XCTAssert(own.waitForExistence(timeout: 15))
        picture("welcome")
        own.tap()
        let server = app.textFields["server"]
        XCTAssert(server.waitForExistence(timeout: 5))
        server.tap()
        server.typeText(environment["VAULT_SERVER"]! + "\n")
        app.textFields["Email"].typeText(environment["VAULT_EMAIL"]! + "\n")
        let password = app.secureTextFields["Master password"]
        password.typeText("wrong\n")
        XCTAssert(app.alerts.firstMatch.waitForExistence(timeout: 30))
        picture("wrong-password")
        app.alerts.buttons["OK"].tap()
        password.tap()
        password.typeText(XCUIKeyboardKey.delete.rawValue + environment["VAULT_PASSWORD"]!)
        picture("sign-in")
        app.buttons["Sign in"].firstMatch.tap()
        XCTAssert(app.staticTexts["Fern Mail"].waitForExistence(timeout: 30))
    }

    private func add() {
        let name = "Added \(Int.random(in: 1000...9999))"
        app.buttons["Add"].tap()
        app.buttons["Login"].tap()
        XCTAssert(app.textFields["Name"].waitForExistence(timeout: 5))
        app.textFields["Name"].typeText(name)
        app.textFields["Username"].tap()
        app.textFields["Username"].typeText("robin")
        app.buttons["Generate a password"].tap()
        XCTAssert(app.buttons["Use"].waitForExistence(timeout: 5))
        picture("generator-sheet")
        app.buttons["Use"].tap()
        XCTAssert(app.buttons["Save"].waitForExistence(timeout: 5))
        picture("edit")
        app.buttons["Save"].tap()
        XCTAssert(app.staticTexts[name].waitForExistence(timeout: 10))
        app.staticTexts[name].tap()
        app.buttons["More"].tap()
        app.buttons["Move to trash"].tap()
        XCTAssert(app.sheets.firstMatch.waitForExistence(timeout: 5) || app.buttons.matching(identifier: "Move to trash").count > 0)
        app.buttons.matching(identifier: "Move to trash").element(boundBy: app.buttons.matching(identifier: "Move to trash").count - 1).tap()
        XCTAssert(app.staticTexts[name].waitForNonExistence(timeout: 10))
    }

    private func lockAndUnlock() {
        tab("Settings").tap()
        app.swipeUp()
        app.buttons["Lock now"].tap()
        XCTAssert(unlockButton.waitForExistence(timeout: 5))
        restartAndUnlock()
    }

    private var unlockButton: XCUIElement {
        app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Unlock with'")).firstMatch
    }

    /// The account is still there after a cold start.
    private func restartAndUnlock() {
        app.terminate()
        app.launch()
        let unlock = unlockButton
        XCTAssert(unlock.waitForExistence(timeout: 5))
        picture("locked")
        unlock.tap()
        for _ in 0..<10 where !tab("Vault").exists {
            face()
            if tab("Vault").waitForExistence(timeout: 1) { break }
        }
        XCTAssert(app.staticTexts["Fern Mail"].waitForExistence(timeout: 10))
    }

    /// Shows the simulator the enrolled face.
    private func face() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(), .init("com.apple.BiometricKit_Sim.pearl.match" as CFString), nil, nil, true
        )
    }

    private func picture(_ name: String) {
        Thread.sleep(forTimeInterval: 0.8)
        let picture = XCTAttachment(screenshot: app.screenshot())
        picture.name = name
        picture.lifetime = .keepAlways
        add(picture)
    }
}
