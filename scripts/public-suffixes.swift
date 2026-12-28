// Turns the public suffix list into the form the app reads: no comments, and names as they appear in addresses.
//
//     curl -fsS https://publicsuffix.org/list/public_suffix_list.dat -o list.dat
//     swift scripts/public-suffixes.swift list.dat VaultKit/Sources/VaultKit/Resources/public-suffixes.txt
import Foundation

let text = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
let version = lines.first { $0.hasPrefix("// VERSION:") }!.dropFirst("// VERSION:".count).trimmingCharacters(in: .whitespaces)

func ascii(_ rule: String) -> String {
    let mark = rule.hasPrefix("!") ? "!" : rule.hasPrefix("*.") ? "*." : ""
    let name = String(rule.dropFirst(mark.count))
    precondition(!name.contains("*"), "A wildcard this app does not read: \(rule)")
    let host = name.allSatisfy(\.isASCII) ? name : URLComponents(string: "https://" + name)?.encodedHost
    guard let host, host.allSatisfy(\.isASCII) else { fatalError("Cannot encode \(rule)") }
    return mark + host.lowercased()
}

let rules = lines.filter { !$0.isEmpty && !$0.hasPrefix("//") }.map(ascii)
precondition(rules.count > 9_000 && rules.contains("co.uk") && rules.contains("github.io"), "This is not the whole list")
let header = """
    // This Source Code Form is subject to the terms of the Mozilla Public
    // License, v. 2.0. If a copy of the MPL was not distributed with this
    // file, You can obtain one at https://mozilla.org/MPL/2.0/.
    // The public suffix list, https://publicsuffix.org/list/, version \(version).
    // Written by scripts/public-suffixes.swift: comments removed, names in ASCII form.

    """
try (header + rules.joined(separator: "\n") + "\n").write(toFile: CommandLine.arguments[2], atomically: true, encoding: .utf8)
print(rules.count, "rules")
