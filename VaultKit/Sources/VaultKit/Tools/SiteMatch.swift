import Foundation

/// Which logins belong to a website. Only the same host, or one below it, counts: a login saved for `bank.test` is
/// offered on `login.bank.test`, and one saved for `login.bank.test` is not offered on `evil.bank.test`.
public enum SiteMatch {
    /// The host of an address as people save it, with or without a scheme.
    public static func host(_ address: String) -> String? {
        let text = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URLComponents(string: text.contains("://") ? text : "https://" + text),
              url.scheme?.lowercased() == "https" || url.scheme?.lowercased() == "http",
              var host = url.encodedHost?.lowercased(), !host.isEmpty else { return nil }
        if host.hasSuffix(".") { host.removeLast() }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }

    /// `match` is how the person set the address to be compared; nil is the usual way.
    public static func matches(_ entry: LoginURI, site: String) -> Bool {
        let asked = site.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let visited = host(asked) else { return false }
        switch entry.match {
        case nil, 0, 1:
            guard let saved = host(entry.uri), port(entry.uri) == port(asked) || entry.match != 1 else { return false }
            if saved == visited { return true }
            // The host "exactly" is what match 1 means. An IP address has nothing below it, and under a public suffix
            // such as `co.za` or `github.io` strangers have their own sites.
            return entry.match != 1 && !isIP(saved) && visited.hasSuffix("." + saved)
                && saved.split(separator: ".").count > PublicSuffixes.length(of: visited)
        case 2: return asked.hasPrefix(entry.uri) && host(entry.uri) == visited
        case 3: return asked == entry.uri
        // Regular expressions come from the vault and could hang the phone; "never" means never.
        default: return false
        }
    }

    private static func port(_ address: String) -> Int? {
        URLComponents(string: address.contains("://") ? address : "https://" + address)?.port
    }

    private static func isIP(_ host: String) -> Bool {
        host.contains(":") || host.split(separator: ".").allSatisfy { UInt8($0) != nil }
    }
}

/// The public suffix list: names under which anybody can get a site. `scripts/public-suffixes.swift` renews it.
enum PublicSuffixes {
    static let rules: Set<Substring> = {
        // Part of the package. Without it no login could be offered safely, so a build that lacks it must not run.
        let url = Bundle.module.url(forResource: "public-suffixes", withExtension: "txt")!
        return Set(try! String(contentsOf: url, encoding: .utf8).split(separator: "\n").filter { !$0.hasPrefix("//") })
    }()

    /// How many labels of `host` are its public suffix. An unknown ending counts as one.
    static func length(of host: String) -> Int {
        let labels = host.split(separator: ".")
        for count in stride(from: labels.count, to: 0, by: -1) {
            let name = labels.suffix(count).joined(separator: ".")
            if rules.contains(Substring("!" + name)) { return count - 1 }
            if rules.contains(Substring(name)) { return count }
            if count > 1, rules.contains(Substring("*." + labels.suffix(count - 1).joined(separator: "."))) { return count }
        }
        return 1
    }
}
