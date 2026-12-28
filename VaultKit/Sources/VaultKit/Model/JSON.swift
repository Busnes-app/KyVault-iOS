import Foundation

/// Any JSON value. Server objects stay in this form, so fields this app does not know go back unchanged.
public enum JSON: Equatable, Sendable, Codable {
    case object([String: JSON])
    case array([JSON])
    case string(String)
    case int(Int64)
    case number(Double)
    case bool(Bool)
    case null

    public init(from decoder: any Decoder) throws {
        let value = try decoder.singleValueContainer()
        if value.decodeNil() { self = .null }
        else if let bool = try? value.decode(Bool.self) { self = .bool(bool) }
        else if let int = try? value.decode(Int64.self) { self = .int(int) }
        else if let number = try? value.decode(Double.self) { self = .number(number) }
        else if let string = try? value.decode(String.self) { self = .string(string) }
        else if let array = try? value.decode([JSON].self) { self = .array(array) }
        else { self = .object(try value.decode([String: JSON].self)) }
    }

    public func encode(to encoder: any Encoder) throws {
        var value = encoder.singleValueContainer()
        switch self {
        case .object(let object): try value.encode(object)
        case .array(let array): try value.encode(array)
        case .string(let string): try value.encode(string)
        case .int(let int): try value.encode(int)
        case .number(let number): try value.encode(number)
        case .bool(let bool): try value.encode(bool)
        case .null: try value.encodeNil()
        }
    }

    init(parsing data: Data) throws {
        guard let value = try? JSONDecoder().decode(JSON.self, from: data) else { throw CryptoError.malformed }
        self = value
    }

    var data: Data { (try? JSONEncoder().encode(self)) ?? Data("null".utf8) }

    /// Servers disagree about the case of names: `Key` and `key` mean the same. The exact name wins.
    subscript(name: String) -> JSON? {
        get {
            guard case .object(let object) = self else { return nil }
            if let value = object[name] { return value }
            let other = name.prefix(1).uppercased() + name.dropFirst()
            return object[other]
        }
        set {
            guard case .object(var object) = self else { return }
            object[name] = newValue
            self = .object(object)
        }
    }

    var string: String? { if case .string(let value) = self { value } else { nil } }
    var array: [JSON]? { if case .array(let value) = self { value } else { nil } }
    var bool: Bool? { if case .bool(let value) = self { value } else { nil } }
    var isObject: Bool { if case .object = self { true } else { false } }
    var int: Int? {
        switch self {
        case .int(let value): Int(exactly: value)
        case .number(let value): Int(exactly: value)
        case .string(let value): Int(value)
        default: nil
        }
    }

    static func optional(_ value: String?) -> JSON { value.map(JSON.string) ?? .null }
}
