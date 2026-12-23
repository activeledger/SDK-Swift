import XCTest
@testable import Activeledger

final class CanonicalJSONTests: XCTestCase {

    // MARK: number formatting, against the cross-language vectors

    private struct NumberCase: Codable {
        let name: String
        let value: Double
        let expected: String
    }
    private struct NumberFile: Codable { let vectors: [NumberCase] }

    func testNumberVectors() throws {
        let url = Vectors.directory.appendingPathComponent("number-vectors.json")
        let file = try JSONDecoder().decode(NumberFile.self, from: Data(contentsOf: url))
        XCTAssertFalse(file.vectors.isEmpty)
        for c in file.vectors {
            let got = try jsNumber(c.value)
            XCTAssertEqual(got, c.expected, "number vector '\(c.name)' (value \(c.value))")
        }
    }

    func testJSNumberRefusesNonFinite() {
        XCTAssertThrowsError(try jsNumber(.nan))
        XCTAssertThrowsError(try jsNumber(.infinity))
        XCTAssertThrowsError(try jsNumber(-.infinity))
    }

    // MARK: integers

    func testIntegerFormatting() throws {
        XCTAssertEqual(try jsInteger(0), "0")
        XCTAssertEqual(try jsInteger(1), "1")
        XCTAssertEqual(try jsInteger(-1), "-1")
        XCTAssertEqual(try jsInteger(9_007_199_254_740_991), "9007199254740991")
    }

    func testIntegerBeyondSafeIsRefused() {
        // 2^53 + 1 is not exactly representable as a JS number.
        XCTAssertThrowsError(try jsInteger(9_007_199_254_740_993))
    }

    // MARK: structure and escaping

    func testObjectPreservesOrder() throws {
        let v: JSONValue = .object([
            ("b", .integer(1)),
            ("a", .integer(2)),
        ])
        XCTAssertEqual(try canonicalJSON(v), #"{"b":1,"a":2}"#)
    }

    func testNestedAndTypes() throws {
        let v: JSONValue = .object([
            ("greeting", .string("hello")),
            ("n", .number(1.5)),
            ("flag", .bool(true)),
            ("nothing", .null),
            ("list", .array([.integer(1), .integer(2)])),
        ])
        XCTAssertEqual(
            try canonicalJSON(v),
            #"{"greeting":"hello","n":1.5,"flag":true,"nothing":null,"list":[1,2]}"#)
    }

    func testStringEscaping() throws {
        XCTAssertEqual(try canonicalJSON(.string("a\"b\\c")), #""a\"b\\c""#)
        XCTAssertEqual(try canonicalJSON(.string("line\ntab\t")), #""line\ntab\t""#)
        // control char below 0x20 that has no short form -> \u00XX
        XCTAssertEqual(try canonicalJSON(.string("\u{01}")), #""\u0001""#)
        // non-ASCII passes through as raw UTF-8 (byte-compatible with JS)
        XCTAssertEqual(try canonicalJSON(.string("é")), "\"é\"")
        // astral character (emoji) passes through, not escaped
        XCTAssertEqual(try canonicalJSON(.string("😀")), "\"😀\"")
    }

    func testStringEscapingKeepsSurroundingText() throws {
        // Escapes at the start, middle and end, around multi-byte text.
        XCTAssertEqual(try canonicalJSON(.string("\"é😀\\x\u{1f}ü\n")),
                       "\"\\\"é😀\\\\x\\u001fü\\n\"")
        XCTAssertEqual(try canonicalJSON(.string("")), "\"\"")
    }

    func testBytesAreUTF8() throws {
        let bytes = try canonicalJSONBytes(.object([("k", .string("v"))]))
        XCTAssertEqual(bytes, Data(#"{"k":"v"}"#.utf8))
    }

    // MARK: key order, against the cross-language vectors

    /// The vector input form: an object is {"object": [[key, value], ...]} in
    /// insertion order and an array is {"array": [...]}, so the order
    /// survives decoding.
    private struct VectorInput: Decodable {
        let json: JSONValue

        private enum Keys: String, CodingKey { case object, array }

        init(from decoder: Decoder) throws {
            if let keyed = try? decoder.container(keyedBy: Keys.self) {
                if keyed.contains(.object) {
                    let pairs = try keyed.decode([[VectorInput]].self, forKey: .object)
                    json = .object(try pairs.map { pair in
                        guard pair.count == 2, case .string(let k) = pair[0].json else {
                            throw ActiveledgerError.invalidArgument("bad pair")
                        }
                        return (k, pair[1].json)
                    })
                    return
                }
                json = .array(try keyed.decode([VectorInput].self, forKey: .array).map(\.json))
                return
            }
            let c = try decoder.singleValueContainer()
            if c.decodeNil() { json = .null }
            else if let b = try? c.decode(Bool.self) { json = .bool(b) }
            else if let d = try? c.decode(Double.self) { json = .number(d) }
            else { json = .string(try c.decode(String.self)) }
        }
    }

    private struct KeyOrderCase: Decodable {
        let name: String
        let input: VectorInput
        let expected: String
    }
    private struct KeyOrderFile: Decodable { let vectors: [KeyOrderCase] }

    func testKeyOrderVectors() throws {
        let url = Vectors.directory.appendingPathComponent("key-order-vectors.json")
        let file = try JSONDecoder().decode(KeyOrderFile.self, from: Data(contentsOf: url))
        XCTAssertFalse(file.vectors.isEmpty)
        for c in file.vectors {
            XCTAssertEqual(try canonicalJSON(c.input.json), c.expected, "key-order vector '\(c.name)'")
        }
    }

    func testDuplicateKeysAreRefused() {
        XCTAssertThrowsError(try canonicalJSON(.object([("a", 1), ("b", 2), ("a", 3)])))
        XCTAssertThrowsError(try canonicalJSON(.array([.object([("2", 1), ("2", 2)])])))
        XCTAssertNoThrow(try canonicalJSON(.object([("a", .object([("a", 1)]))])))
    }

    func testArrayIndexBoundaries() {
        XCTAssertEqual(arrayIndex("0"), 0)
        XCTAssertEqual(arrayIndex("4294967294"), 4_294_967_294)
        XCTAssertNil(arrayIndex("4294967295"))
        XCTAssertNil(arrayIndex("01"))
        XCTAssertNil(arrayIndex(""))
        XCTAssertNil(arrayIndex("\u{0663}"))
    }
}
