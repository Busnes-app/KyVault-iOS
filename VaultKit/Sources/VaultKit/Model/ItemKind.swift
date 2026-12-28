import Foundation

public enum ItemKind: Int, CaseIterable, Codable, Sendable, Identifiable {
    case login = 1, secureNote, card, identity, sshKey, bankAccount, driversLicense, passport

    public var id: Int { rawValue }

    /// The name of its part of an item, the same in both formats.
    var field: String {
        switch self {
        case .login: "login"
        case .secureNote: "secureNote"
        case .card: "card"
        case .identity: "identity"
        case .sshKey: "sshKey"
        case .bankAccount: "bankAccount"
        case .driversLicense: "driversLicense"
        case .passport: "passport"
        }
    }

    /// The kinds this app makes. The others are shown and can be edited when a server sends them.
    public static let creatable: [ItemKind] = [.login, .card, .identity, .secureNote, .bankAccount]

    public var fields: [ItemField] {
        switch self {
        case .login: [
            .init("username", "Username", .username), .init("password", "Password", .password),
            .init("totp", "Verification code key", .secret),
        ]
        case .secureNote: []
        case .card: [
            .init("cardholderName", "Cardholder"), .init("number", "Number", .number), .init("brand", "Brand"),
            .init("expMonth", "Expiry month", .digits), .init("expYear", "Expiry year", .digits),
            .init("code", "Security code", .secretDigits),
        ]
        case .identity: [
            .init("title", "Title"), .init("firstName", "First name"), .init("middleName", "Middle name"),
            .init("lastName", "Last name"), .init("username", "Username", .username), .init("company", "Company"),
            .init("email", "Email", .email), .init("phone", "Phone", .phone), .init("address1", "Address"),
            .init("address2", "Address line 2"), .init("address3", "Address line 3"), .init("city", "City"),
            .init("state", "State or province"), .init("postalCode", "Postal code"), .init("country", "Country"),
            .init("ssn", "National ID number", .secret), .init("passportNumber", "Passport number", .secret),
            .init("licenseNumber", "Licence number", .secret),
        ]
        case .sshKey: [
            .init("privateKey", "Private key", .secret), .init("publicKey", "Public key", .code),
            .init("fingerprint", "Fingerprint", .code),
        ]
        case .bankAccount: [
            .init("bankName", "Bank"), .init("nameOnAccount", "Name on account"), .init("accountType", "Account type"),
            .init("accountNumber", "Account number", .number), .init("routingNumber", "Routing number", .digits),
            .init("branchNumber", "Branch number", .digits), .init("pin", "PIN", .secretDigits),
            .init("swiftCode", "SWIFT code", .code), .init("iban", "IBAN", .code),
            .init("bankContactPhone", "Bank phone", .phone),
        ]
        case .driversLicense: [
            .init("firstName", "First name"), .init("middleName", "Middle name"), .init("lastName", "Last name"),
            .init("dateOfBirth", "Date of birth"), .init("licenseNumber", "Licence number", .secret),
            .init("licenseClass", "Class"), .init("issuingCountry", "Issuing country"),
            .init("issuingState", "Issuing state"), .init("issuingAuthority", "Issuing authority"),
            .init("issueDate", "Issued"), .init("expirationDate", "Expires"),
        ]
        case .passport: [
            .init("givenName", "Given names"), .init("surname", "Surname"), .init("dateOfBirth", "Date of birth"),
            .init("sex", "Sex"), .init("birthPlace", "Place of birth"), .init("nationality", "Nationality"),
            .init("passportNumber", "Passport number", .secret), .init("passportType", "Type"),
            .init("nationalIdentificationNumber", "National ID number", .secret),
            .init("issuingCountry", "Issuing country"), .init("issuingAuthority", "Issuing authority"),
            .init("issueDate", "Issued"), .init("expirationDate", "Expires"),
        ]
        }
    }
}

/// One line of an item: its name in the format and how to show it.
public struct ItemField: Identifiable, Sendable, Hashable {
    public enum Style: Sendable {
        case text, username, email, phone, digits, code
        case password, secret, secretDigits
        /// Shown masked, but without the password tools.
        case number

        public var isSecret: Bool { [.password, .secret, .secretDigits, .number].contains(self) }
    }

    public let id: String
    public let label: String
    public let style: Style

    init(_ id: String, _ label: String, _ style: Style = .text) {
        self.id = id
        self.label = label
        self.style = style
    }
}
