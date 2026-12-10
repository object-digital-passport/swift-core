import Foundation
import Testing
import ODPCore

struct ODP07HashingTests {
  private struct CanonicalCase: Decodable {
    let input: String
    let canonical: String
    let sha256: String
  }

  private struct ExpectedHashes: Decodable {
    let dataHash: String
    let anchorsHash: String
  }

  private func fixture(_ name: String) throws -> Data {
    let url = try #require(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Vectors"))
    return try Data(contentsOf: url)
  }

  @Test func canonicalVectors() throws {
    let cases = try JSONDecoder().decode([CanonicalCase].self, from: fixture("canonical-v07"))
    #expect(cases.count == 3)
    for vector in cases {
      let actual = try ODP07Hashing.canonicalJSON(Data(vector.input.utf8))
      #expect(actual == Data(vector.canonical.utf8), Comment(rawValue: vector.input))
      #expect(ODP07Hashing.sha256(actual) == vector.sha256)
    }
  }

  @Test(arguments: ["digital", "edition", "mixed", "physical", "physical-preview"])
  func passportVectors(_ name: String) throws {
    let passport = try fixture("\(name).passport")
    let canonical = try fixture("\(name).canonical")
    let anchors = try fixture("\(name).anchors.canonical")
    let expected = try JSONDecoder().decode(ExpectedHashes.self, from: fixture("\(name).expected"))

    #expect(try ODP07Hashing.canonicalJSON(passport) == canonical)
    let object = try #require(try JSONSerialization.jsonObject(with: passport) as? [String: Any])
    let anchorArray = try #require(object["anchors"] as? [Any])
    let anchorInput = try JSONSerialization.data(withJSONObject: anchorArray)
    #expect(try ODP07Hashing.canonicalJSON(anchorInput) == anchors)

    let hashes = try ODP07Hashing.passportHashes(passport)
    #expect(hashes.dataHash == expected.dataHash)
    #expect(hashes.anchorsHash == expected.anchorsHash)
  }

  @Test(arguments: [
    #"{"x":null,"x":2}"#,
    #"{"nested":{"é":1,"e\u0301":2}}"#,
    #"{"x":1,"\u0078":2}"#
  ])
  func duplicateKeys(_ input: String) {
    #expect(throws: ODP07Hashing.Failure.duplicateKey) {
      try ODP07Hashing.canonicalJSON(Data(input.utf8))
    }
  }

  @Test(arguments: [
    "", "[1,]", #"{"x":0,}"#, "01", "1.", "1e+", "+1", "NaN", "Infinity", "true false",
    #""\uD800""#, #""\uDC00""#, #""\q""#, "\"line\nbreak\"", "[1\u{00A0},2]"
  ])
  func invalidJSON(_ input: String) {
    #expect(throws: ODP07Hashing.Failure.invalidJSON) {
      try ODP07Hashing.canonicalJSON(Data(input.utf8))
    }
  }

  @Test(arguments: [[UInt8](arrayLiteral: 0xef, 0xbb, 0xbf, 0x30), [34, 0xc0, 0xaf, 34], [0x30, 0]])
  func invalidEncodingOrTrailingBytes(_ bytes: [UInt8]) {
    #expect(throws: ODP07Hashing.Failure.self) {
      try ODP07Hashing.canonicalJSON(Data(bytes))
    }
  }

  @Test func numericAndUnicodeEdges() throws {
    let input = #"{"e\u0301":[9007199254740993,-0,1e-07,1e+21,5e-324,1.7976931348623157e308,1e-999,"\uD83D\uDE00"]}"#
    let expected = #"{"é":[9007199254740992,0,1e-7,1e+21,5e-324,1.7976931348623157e+308,0,"😀"]}"#
    #expect(try ODP07Hashing.canonicalJSON(Data(input.utf8)) == Data(expected.utf8))
    #expect(throws: ODP07Hashing.Failure.nonFiniteNumber) {
      try ODP07Hashing.canonicalJSON(Data("1e309".utf8))
    }
    let deep = String(repeating: "[", count: 129) + "0" + String(repeating: "]", count: 129)
    #expect(throws: ODP07Hashing.Failure.nestingLimit) {
      try ODP07Hashing.canonicalJSON(Data(deep.utf8))
    }
  }

  @Test(arguments: [#"{"passportId":"ODP-2026-01-000000001","anchors":[]}"#,
                    #"{"anchors":[]}"#, #"{"passportId":null,"anchors":null}"#])
  func invalidPassportHashInput(_ input: String) {
    #expect(throws: ODP07Hashing.Failure.invalidPassportHashInput) {
      try ODP07Hashing.passportHashes(Data(input.utf8))
    }
  }

  @Test func originalFileHash() {
    let original = Data([0xff, 0x00, 0x0d, 0x0a, 0x80])
    #expect(ODP07Hashing.sha256(original) == "0x4d288d9d3d371ef6f5f9e09053daf6b47b9fb6ba905afcdf649a4541bba97690")
  }
}
