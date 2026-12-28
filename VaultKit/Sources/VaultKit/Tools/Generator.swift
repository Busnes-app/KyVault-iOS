import Foundation

/// What a generated password is made of. Saved in the settings, never the password itself.
public struct PasswordRecipe: Codable, Equatable, Sendable {
    public enum Style: String, Codable, Sendable, CaseIterable { case characters, words }

    public var style = Style.characters
    public var length = 20
    public var uppercase = true
    public var digits = true
    public var symbols = true
    /// Leaves out characters that look alike, such as `l` and `1`.
    public var avoidsLookalikes = true
    public var words = 5
    public var separator = "-"
    public var capitalizes = true
    public var addsNumber = true

    public static let lengths = 8...64
    public static let wordCounts = 4...10

    public init() {}

    /// The groups of characters. A password has at least one of each.
    var groups: [[Character]] {
        var groups = ["abcdefghijkmnopqrstuvwxyz" + (avoidsLookalikes ? "" : "l")]
        if uppercase { groups.append("ABCDEFGHJKLMNPQRSTUVWXYZ" + (avoidsLookalikes ? "" : "IO")) }
        if digits { groups.append("23456789" + (avoidsLookalikes ? "" : "01")) }
        if symbols { groups.append("!@#$%^&*-_=+?") }
        return groups.map(Array.init)
    }

    public func generate() -> String {
        var random = SystemRandomNumberGenerator()
        switch style {
        case .characters:
            let groups = groups, all = groups.flatMap { $0 }
            let length = min(max(length, Self.lengths.lowerBound), Self.lengths.upperBound)
            // Drawing again until every group is there keeps all allowed passwords equally likely.
            while true {
                let password = (0..<length).map { _ in all.randomElement(using: &random)! }
                if groups.allSatisfy({ group in password.contains(where: group.contains) }) { return String(password) }
            }
        case .words:
            var chosen = (0..<min(max(words, Self.wordCounts.lowerBound), Self.wordCounts.upperBound)).map { _ in
                let word = WordList.words.randomElement(using: &random)!
                return capitalizes ? word.capitalized : word
            }
            if addsNumber {
                chosen[Int.random(in: chosen.indices, using: &random)] += String(Int.random(in: 0...9, using: &random))
            }
            return chosen.joined(separator: separator)
        }
    }

    /// The bits of chance in it.
    public var strength: Double {
        switch style {
        case .characters: Double(length) * log2(Double(groups.reduce(0) { $0 + $1.count }))
        case .words: Double(words) * log2(Double(WordList.words.count)) + (addsNumber ? log2(Double(words) * 10) : 0)
        }
    }
}

enum WordList {
    static let words: [String] = {
        guard let url = Bundle.module.url(forResource: "eff-large-wordlist", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8)
        else { preconditionFailure("The word list is part of the app") }
        return text.split(separator: "\n").map(String.init)
    }()
}
