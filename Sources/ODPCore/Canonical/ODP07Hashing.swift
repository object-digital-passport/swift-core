import Foundation

/// Offline byte commitments for ODP v0.7, SPEC §10.
public enum ODP07Hashing {
  public enum Failure: Error, Equatable {
    case invalidUTF8, invalidJSON, duplicateKey, nonFiniteNumber, nestingLimit
    case invalidPassportHashInput
  }

  /// Canonicalizes strict UTF-8 JSON, including scalar roots.
  public static func canonicalJSON(_ bytes: Data) throws -> Data {
    try CanonicalJSON.data(from: parse(bytes), binary64: true)
  }

  /// Computes the commitments of a supplied passport and its anchors.
  /// The passport must already contain a null passportId and an anchors array.
  public static func passportHashes(_ bytes: Data) throws -> (dataHash: String, anchorsHash: String) {
    let value = try parse(bytes)
    guard let passport = value as? [String: Any],
          passport["passportId"] is NSNull,
          let anchors = passport["anchors"] as? [Any] else {
      throw Failure.invalidPassportHashInput
    }
    return (
      sha256(try CanonicalJSON.data(from: passport, binary64: true)),
      sha256(try CanonicalJSON.data(from: anchors, binary64: true))
    )
  }

  /// Hashes original file bytes without decoding or normalizing them.
  public static func sha256(_ bytes: Data) -> String {
    "0x" + ODPPassport.sha256Hex(bytes)
  }

  private static func parse(_ bytes: Data) throws -> Any {
    guard !bytes.starts(with: [0xef, 0xbb, 0xbf]),
          String(data: bytes, encoding: .utf8) != nil else { throw Failure.invalidUTF8 }
    var parser = Parser(bytes: Array(bytes))
    let value = try parser.value()
    parser.skipWhitespace()
    guard parser.current == nil else { throw Failure.invalidJSON }
    return value
  }

  private struct Parser {
    let bytes: [UInt8]
    var offset = 0
    var current: UInt8? { offset < bytes.count ? bytes[offset] : nil }

    mutating func take(_ byte: UInt8) -> Bool {
      guard current == byte else { return false }
      offset += 1
      return true
    }

    mutating func skipWhitespace() {
      while let byte = current, [9, 10, 13, 32].contains(byte) { offset += 1 }
    }

    mutating func value(depth: Int = 0) throws -> Any {
      // shortcut: bound recursive parsing to 128 levels, switch to an iterative parser if deeper documents are needed.
      guard depth <= 128 else { throw Failure.nestingLimit }
      skipWhitespace()
      switch current {
      case 34: return try string()
      case 123:
        offset += 1
        skipWhitespace()
        var object: [String: Any] = [:]
        if take(125) { return object }
        repeat {
          skipWhitespace()
          let key = try string()
          guard object[key] == nil else { throw Failure.duplicateKey }
          skipWhitespace()
          guard take(58) else { throw Failure.invalidJSON }
          object[key] = try value(depth: depth + 1)
          skipWhitespace()
        } while take(44)
        guard take(125) else { throw Failure.invalidJSON }
        return object
      case 91:
        offset += 1
        skipWhitespace()
        var array: [Any] = []
        if take(93) { return array }
        repeat {
          array.append(try value(depth: depth + 1))
          skipWhitespace()
        } while take(44)
        guard take(93) else { throw Failure.invalidJSON }
        return array
      case 116:
        try literal("true")
        return true
      case 102:
        try literal("false")
        return false
      case 110:
        try literal("null")
        return NSNull()
      default:
        return try number()
      }
    }

    mutating func literal(_ text: String) throws {
      for byte in text.utf8 {
        guard take(byte) else { throw Failure.invalidJSON }
      }
    }

    mutating func string() throws -> String {
      let start = offset
      guard take(34) else { throw Failure.invalidJSON }
      while let byte = current {
        offset += 1
        if byte == 34 {
          guard let text = try? JSONDecoder().decode(String.self, from: Data(bytes[start..<offset])) else {
            throw Failure.invalidJSON
          }
          return text.precomposedStringWithCanonicalMapping
        }
        if byte == 92, current != nil { offset += 1 }
      }
      throw Failure.invalidJSON
    }

    mutating func digits() -> Bool {
      let start = offset
      while let byte = current, (48...57).contains(byte) { offset += 1 }
      return start != offset
    }

    mutating func number() throws -> Double {
      let start = offset
      _ = take(45)
      if !take(48), !digits() { throw Failure.invalidJSON }
      if take(46), !digits() { throw Failure.invalidJSON }
      if take(101) || take(69) {
        if !take(43) { _ = take(45) }
        guard digits() else { throw Failure.invalidJSON }
      }
      guard let result = Double(String(decoding: bytes[start..<offset], as: UTF8.self)),
            result.isFinite else { throw Failure.nonFiniteNumber }
      return result
    }
  }
}
