import SwiftUI
import VaultKit

struct BrandMark: View {
    var size: CGFloat

    var body: some View {
        Image("BrandIcon")
            .resizable()
            .scaledToFit()
            .frame(width: size, height: size)
            .clipShape(RoundedRectangle(cornerRadius: size * 0.225, style: .continuous))
            .shadow(color: .black.opacity(0.12), radius: size * 0.08, y: size * 0.04)
            .accessibilityHidden(true)
    }
}

extension ItemKind {
    var title: String {
        switch self {
        case .login: "Login"
        case .secureNote: "Note"
        case .card: "Card"
        case .identity: "Identity"
        case .sshKey: "SSH key"
        case .bankAccount: "Bank account"
        case .driversLicense: "Driver's licence"
        case .passport: "Passport"
        }
    }

    var plural: String {
        switch self {
        case .identity: "Identities"
        case .driversLicense: "Driver's licences"
        default: title + "s"
        }
    }

    var symbol: String {
        switch self {
        case .login: "key.fill"
        case .secureNote: "note.text"
        case .card: "creditcard.fill"
        case .identity: "person.text.rectangle.fill"
        case .sshKey: "terminal.fill"
        case .bankAccount: "building.columns.fill"
        case .driversLicense: "car.fill"
        case .passport: "globe.europe.africa.fill"
        }
    }
}

/// An item's tile: the first letter of a login in a colour of its own, a symbol for the rest. No website is asked for
/// its icon, because that would tell somebody which accounts a person has.
struct ItemTile: View {
    let item: VaultItem
    var size: CGFloat = 40

    /// White on each of them reaches 4.5:1.
    private static let colors: [Color] = [
        0x5B4482, 0x2F5D8C, 0x1F6F6B, 0x4B6B37, 0x8A5A1C, 0xA04028, 0x882C5B, 0x4C42B3, 0x37617A, 0x7A4A3A,
    ].map { (hex: Int) in
        Color(red: Double(hex >> 16) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255)
    }

    private var color: Color {
        // The same colour on every start, which `Hasher` does not give.
        let sum = item.name.lowercased().unicodeScalars.reduce(UInt32(7)) { ($0 &* 31) &+ $1.value }
        return Self.colors[Int(sum % UInt32(Self.colors.count))]
    }

    var body: some View {
        RoundedRectangle(cornerRadius: size * 0.26, style: .continuous)
            .fill(color.gradient)
            .frame(width: size, height: size)
            .overlay {
                if item.content == nil {
                    Image(systemName: "questionmark").font(.system(size: size * 0.42, weight: .semibold))
                } else if item.kind == .login, let first = item.name.first(where: { $0.isLetter || $0.isNumber }) {
                    Text(String(first).uppercased()).font(.custom("SpaceGrotesk-Bold", fixedSize: size * 0.48))
                } else {
                    Image(systemName: item.kind.symbol).font(.system(size: size * 0.4, weight: .semibold))
                }
            }
            .foregroundStyle(.white)
            .accessibilityHidden(true)
    }
}

struct ItemRow: View {
    let item: VaultItem

    var body: some View {
        HStack(spacing: 14) {
            ItemTile(item: item)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.name).font(AppFont.ui(.body, weight: .medium)).lineLimit(1)
                if !item.subtitle.isEmpty, item.subtitle != item.name {
                    Text(item.subtitle).font(AppFont.ui(.subheadline)).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer(minLength: 0)
            if item.organizationID != nil {
                Image(systemName: "person.2.fill").font(.caption).foregroundStyle(.secondary)
                    .accessibilityLabel("From an organisation")
            }
            if item.isFavorite {
                Image(systemName: "star.fill").font(.caption).foregroundStyle(.themeAccent).accessibilityLabel("Favourite")
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}
