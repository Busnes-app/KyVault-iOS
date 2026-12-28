import Foundation
import Testing
@testable import VaultKit

@Suite struct ToolTests {
    /// RFC 6238, appendix B.
    @Test(arguments: [
        ("SHA1", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", ["94287082", "07081804", "65353130"]),
        ("SHA256", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", ["46119246", "68084774", "77737706"]),
        ("SHA512", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA",
         ["90693936", "25091201", "47863826"]),
    ]) func publishedCodes(_ hash: String, _ secret: String, _ codes: [String]) throws {
        let code = try #require(OneTimeCode("otpauth://totp/a?secret=\(secret)&digits=8&algorithm=\(hash)"))
        for (time, expected) in zip([59.0, 1_111_111_109, 20_000_000_000], codes) {
            #expect(code.code(at: Date(timeIntervalSince1970: time)) == expected)
        }
    }

    @Test func readsKeysAsPeopleTypeThem() {
        #expect(OneTimeCode("jbsw y3dp-ehpk 3pxp")?.secret == Data(base32: "JBSWY3DPEHPK3PXP"))
        #expect(OneTimeCode("steam://JBSWY3DPEHPK3PXP")?.code().count == 5)
        #expect(OneTimeCode("JBSWY3DPEHPK3PXP")?.secondsLeft(at: Date(timeIntervalSince1970: 59)) == 1)
        for bad in ["", "not a key!", "otpauth://hotp/a?secret=JBSWY3DP", "otpauth://totp/a?secret=JBSWY3DP&digits=99",
                    "otpauth://totp/a?secret=JBSWY3DP&period=0", "otpauth://totp/a"] {
            #expect(OneTimeCode(bad) == nil, "\(bad)")
        }
        #expect(OneTimeCode.grouped("123456") == "123 456")
    }

    @Test func passwordsFollowTheRecipe() {
        #expect(WordList.words.count == 7776)
        var recipe = PasswordRecipe()
        for length in [8, 20, 64] {
            recipe.length = length
            let password = recipe.generate()
            #expect(password.count == length)
            #expect(recipe.groups.allSatisfy { group in password.contains(where: group.contains) })
            #expect(!password.contains(where: "lIO01".contains))
        }
        recipe.style = .words
        #expect(recipe.generate().split(separator: "-").count >= 5)
        #expect(recipe.strength > 60)
        #expect(Set((0..<100).map { _ in recipe.generate() }).count == 100)
    }

    @Test func offersLoginsOnlyWhereTheyBelong() {
        func matches(_ saved: String, _ site: String, _ match: Int? = nil) -> Bool {
            SiteMatch.matches(LoginURI(uri: saved, match: match), site: site)
        }
        #expect(matches("bank.test", "https://login.bank.test/a"))
        #expect(matches("https://www.bank.test/login", "https://bank.test"))
        #expect(matches("http://192.168.1.5", "192.168.1.5"))
        #expect(!matches("login.bank.test", "https://evil.bank.test"))
        #expect(!matches("login.bank.test", "https://bank.test"))
        #expect(!matches("bank.test", "https://notbank.test"))
        #expect(!matches("bank.test", "https://bank.test.evil.example"))
        #expect(!matches("bank.test", "https://bank.test@evil.example"))
        #expect(!matches("co.uk", "https://shop.co.uk"))
        #expect(!matches("github.io", "https://somebody.github.io"))
        #expect(matches("github.io", "https://github.io"))
        #expect(matches("somebody.github.io", "https://a.somebody.github.io"))
        #expect(!matches("co.za", "https://shop.co.za") && matches("shop.co.za", "https://www.shop.co.za"))
        // `*.ck` with the exception `www.ck`, and a name above a longer suffix.
        #expect(!matches("co.ck", "https://shop.co.ck") && matches("city.kobe.jp", "https://a.city.kobe.jp"))
        #expect(!matches("other.kobe.jp", "https://a.other.kobe.jp"))
        #expect(!matches("compute.amazonaws.com", "https://x.compute.amazonaws.com"))
        #expect(!matches("公司.cn", "https://shop.公司.cn") && matches("shop.公司.cn", "https://a.shop.xn--55qx5d.cn"))
        #expect(PublicSuffixes.rules.count > 9_000)
        #expect(!matches("test", "https://bank.test"))
        #expect(!matches("bank.test", "https://login.bank.test", 1))
        #expect(matches("https://bank.test/a", "https://bank.test/a", 3))
        #expect(!matches("https://bank.test/a", "https://bank.test/b", 3))
        #expect(!matches("https://bank.test", "https://bank.test.evil.example", 2))
        #expect(!matches("bank.test", "https://bank.test", 5))
        #expect(!matches(".*", "https://bank.test", 4))
        #expect(!matches("", "https://bank.test"))
        #expect(!matches("androidapp://com.bank", "https://bank.test"))
    }
}
