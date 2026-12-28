import Foundation

/// The part of CBOR (RFC 8949) the vault formats use. Maps keep their order, so an item this app does not fully
/// understand is written back the way it was read.
public indirect enum CBOR: Equatable, Sendable {
    case int(Int64)
    case bytes(Data)
    case text(String)
    case array([CBOR])
    case map([(CBOR, CBOR)])
    case tagged(UInt64, CBOR)
    case bool(Bool)
    case null
    case double(Double)

    public static func == (a: CBOR, b: CBOR) -> Bool { a.encoded == b.encoded }

    // MARK: Reading values

    subscript(key: CBOR) -> CBOR? {
        guard case .map(let pairs) = self else { return nil }
        return pairs.first { $0.0 == key }?.1
    }

    subscript(name: String) -> CBOR? { self[.text(name)] }

    var text: String? { if case .text(let value) = self { value } else { nil } }
    var bytes: Data? { if case .bytes(let value) = self { value } else { nil } }
    var int: Int64? { if case .int(let value) = self { value } else { nil } }
    var array: [CBOR]? { if case .array(let value) = self { value } else { nil } }
    var isNull: Bool { if case .null = self { true } else { false } }

    /// Replaces the value of `name` in place, or appends it.
    mutating func set(_ name: String, _ value: CBOR) {
        guard case .map(var pairs) = self else { return }
        if let index = pairs.firstIndex(where: { $0.0.text == name }) {
            pairs[index].1 = value
        } else {
            pairs.append((.text(name), value))
        }
        self = .map(pairs)
    }

    // MARK: Encoding

    var encoded: Data {
        var out = Data()
        write(to: &out)
        return out
    }

    private func write(to out: inout Data) {
        switch self {
        case .int(let value):
            value >= 0 ? Self.head(0, UInt64(value), &out) : Self.head(1, UInt64(-1 - value), &out)
        case .bytes(let value):
            Self.head(2, UInt64(value.count), &out)
            out.append(value)
        case .text(let value):
            Self.head(3, UInt64(value.utf8.count), &out)
            out.append(contentsOf: value.utf8)
        case .array(let values):
            Self.head(4, UInt64(values.count), &out)
            for value in values { value.write(to: &out) }
        case .map(let pairs):
            Self.head(5, UInt64(pairs.count), &out)
            for (key, value) in pairs { key.write(to: &out); value.write(to: &out) }
        case .tagged(let tag, let value):
            Self.head(6, tag, &out)
            value.write(to: &out)
        case .bool(let value): out.append(value ? 0xf5 : 0xf4)
        case .null: out.append(0xf6)
        case .double(let value):
            out.append(0xfb)
            out.append(contentsOf: withUnsafeBytes(of: value.bitPattern.bigEndian, Array.init))
        }
    }

    private static func head(_ major: UInt8, _ value: UInt64, _ out: inout Data) {
        let top = major << 5
        switch value {
        case 0..<24: out.append(top | UInt8(value))
        case 24...0xff: out.append(contentsOf: [top | 24, UInt8(value)])
        case 0x100...0xffff:
            out.append(top | 25)
            out.append(contentsOf: withUnsafeBytes(of: UInt16(value).bigEndian, Array.init))
        case 0x1_0000...0xffff_ffff:
            out.append(top | 26)
            out.append(contentsOf: withUnsafeBytes(of: UInt32(value).bigEndian, Array.init))
        default:
            out.append(top | 27)
            out.append(contentsOf: withUnsafeBytes(of: value.bigEndian, Array.init))
        }
    }

    // MARK: Decoding

    init(decoding data: Data) throws {
        var reader = Reader(bytes: [UInt8](data))
        self = try reader.value(depth: 0)
        guard reader.position == reader.bytes.count else { throw CryptoError.malformed }
    }

    private struct Reader {
        let bytes: [UInt8]
        var position = 0

        mutating func take(_ count: Int) throws -> ArraySlice<UInt8> {
            guard count >= 0, count <= bytes.count - position else { throw CryptoError.malformed }
            defer { position += count }
            return bytes[position..<position + count]
        }

        mutating func number(_ info: UInt8) throws -> UInt64 {
            switch info {
            case 0..<24: return UInt64(info)
            case 24...27: return try take(1 << (info - 24)).reduce(0) { $0 << 8 | UInt64($1) }
            default: throw CryptoError.unsupported // Indefinite lengths are never written.
            }
        }

        mutating func value(depth: Int) throws -> CBOR {
            guard depth < 32 else { throw CryptoError.malformed }
            let first = try take(1).first!
            let major = first >> 5, info = first & 31
            if major == 7 {
                switch info {
                case 20: return .bool(false)
                case 21: return .bool(true)
                case 22, 23: return .null
                case 26: return .double(Double(Float(bitPattern: UInt32(try number(26)))))
                case 27: return .double(Double(bitPattern: try number(27)))
                default: throw CryptoError.unsupported
                }
            }
            let count = try number(info)
            switch major {
            case 0:
                guard let value = Int64(exactly: count) else { throw CryptoError.unsupported }
                return .int(value)
            case 1:
                guard let value = Int64(exactly: count) else { throw CryptoError.unsupported }
                return .int(-1 - value)
            case 6: return .tagged(count, try value(depth: depth + 1))
            default: break
            }
            // Every element takes at least a byte, so a larger count is damage, not data to reserve memory for.
            guard let length = Int(exactly: count), length <= bytes.count - position else { throw CryptoError.malformed }
            switch major {
            case 2: return .bytes(Data(try take(length)))
            case 3:
                guard let text = String(validating: try take(length), as: UTF8.self) else { throw CryptoError.malformed }
                return .text(text)
            case 4: return .array(try (0..<length).map { _ in try value(depth: depth + 1) })
            default:
                return .map(try (0..<length).map { _ in (try value(depth: depth + 1), try value(depth: depth + 1)) })
            }
        }
    }
}
