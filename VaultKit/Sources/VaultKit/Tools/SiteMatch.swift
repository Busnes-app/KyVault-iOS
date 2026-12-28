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
            // The host "exactly" is what match 1 means. An address without a dot, or an IP, has nothing below it.
            return entry.match != 1 && saved.contains(".") && !isIP(saved) && !PublicNames.isShared(saved)
                && visited.hasSuffix("." + saved)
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

/// Names under which strangers get their own sites. A login saved for the bare name must not follow onto them.
enum PublicNames {
    private static let second: Set<String> = ["co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "go"]
    private static let hosts: Set<String> = [
        "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "web.app",
        "firebaseapp.com", "herokuapp.com", "azurewebsites.net", "cloudfront.net", "blogspot.com", "fly.dev",
        "onrender.com", "amazonaws.com", "myshopify.com", "wordpress.com", "duckdns.org", "ddns.net", "ts.net",
    ]

    static func isShared(_ host: String) -> Bool {
        let labels = host.split(separator: ".")
        return hosts.contains(host) || labels.count < 2
            || (labels.count == 2 && labels[1].count == 2 && second.contains(String(labels[0])))
    }
}
