# Krotri Vault for iPhone and iPad

A password manager for Krotri accounts and for your own Vaultwarden-compatible server, written in Swift from the ground up.

- Logins, cards, identities, notes and more, with search, folders, favourites, archive and trash
- One-time codes, and a generator for passwords and word phrases
- AutoFill for passwords and codes in apps and websites
- Works offline; the copy on the device is encrypted, and its key opens with Face ID, Touch ID or the passcode
- Light and dark, with the Krotri colour themes

Requires iOS 26 and a device passcode.

## Layout

| Folder | What is in it |
| --- | --- |
| `VaultKit` | Encryption, the item model, the server API and the session. A Swift package with no user interface |
| `KyVault` | The app |
| `KyVaultAutoFill` | The AutoFill extension. It reads the offline copy and never talks to a server |
| `Shared` | What the app and the extension share |

## Build and test

Open `KyVault.xcodeproj` in Xcode 27, or:

```sh
swift test --package-path VaultKit
xcodebuild -project KyVault.xcodeproj -scheme KyVault -destination 'platform=iOS Simulator,name=iPhone 18 Pro' build
```

A Debug build is an app of its own, "Vault Staging" (`org.kysecurity.vault.staging`). It signs in to Krotri's test servers
and sits beside the real app without sharing anything with it.

The user interface tests walk through the app against a test server. They are skipped unless `TEST_RUNNER_VAULT_SERVER`,
`TEST_RUNNER_VAULT_EMAIL` and `TEST_RUNNER_VAULT_PASSWORD` name one. `scripts/render-icons.swift` draws the app icons and
`scripts/theme-colorsets.py` writes the theme colours. `scripts/public-suffixes.swift` renews the list of names under which
anybody can get a site, which keeps a login from being offered to strangers.

## Not there yet

- Sign-in with a Krotri account needs a server that knows this app. A new Krotri account also has to be opened in the web
  vault once, which creates its keys. The app says so, waits, and goes on without a second sign-in
- Attachments are counted but can't be opened
- No passkeys and no Sends
- In the simulator, iOS can't say whether AutoFill is on or show names above the keyboard. The *Passwords* button there works

## Where the code comes from

The app was written from the public description of the protocol and from what the server accepts. It contains no code from
Bitwarden's apps or SDK, and changes must keep it that way.

## License

[MIT](LICENSE.txt). Parts by others keep their own licences, which the app also shows under *About*:

- Argon2: [CC0 or Apache 2.0](VaultKit/Sources/CArgon2/LICENSE)
- EFF word list: [its licence](VaultKit/Sources/VaultKit/Resources/WORDLIST-LICENSE.txt)
- Public suffix list: [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/)
- Space Grotesk font: [SIL Open Font License 1.1](Shared/Fonts/SpaceGrotesk-OFL.txt)

Krotri, built on Ky Technologies.
