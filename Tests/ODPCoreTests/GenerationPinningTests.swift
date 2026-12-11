import Foundation
import Testing
import ODPCore

struct GenerationPinningTests {
  private typealias Failure = ODPGeneration.Failure

  /// The approved entry of chain/generations.json (specifications fb9f6fb)
  /// as the object `generation.json` carries, i.e. without approval metadata.
  private func approvedObject() throws -> [String: Any] {
    let url = try #require(Bundle.module.url(forResource: "generations", withExtension: "json", subdirectory: "Vectors"))
    let directory = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    var entry = try #require((directory["approvedGenerations"] as? [[String: Any]])?.first)
    for key in ["approvedAt", "approvedBy", "releaseHash", "deploymentManifest"] { entry[key] = nil }
    return entry
  }

  private func json(_ object: [String: Any]) throws -> Data {
    try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
  }

  private func edited(_ change: (inout [String: Any]) -> Void) throws -> Data {
    var object = try approvedObject()
    change(&object)
    return try json(object)
  }

  private func bundle(_ files: [String: Data]) -> Data {
    ZipArchive.archive(entries: files.sorted { $0.key < $1.key }.map { ZipArchive.Entry(path: $0.key, data: $0.value) })
  }

  private func fullBundle(generation: Data) -> Data {
    bundle(["passport.json": Data("{}".utf8), "receipt.json": Data("{}".utf8),
            "manifest.json": Data("{}".utf8), "generation.json": generation])
  }

  private func refused(_ data: Data, _ expected: Failure) {
    #expect(throws: expected) { try ODPGeneration.authenticate(data) }
  }

  @Test func pinMatchesSpecificationsFile() throws {
    #expect(try ODPGeneration.authenticate(json(approvedObject())) == .approved07)
  }

  @Test func bundleWithApprovedGenerationIsAccepted() throws {
    let generation = try OdpassBundle.authenticateV07Generation(fullBundle(generation: json(approvedObject())))
    #expect(generation.chainId == "137")
  }

  @Test func slicedArchiveIsRead() throws {
    let full = fullBundle(generation: try json(approvedObject()))
    let sliced = (Data(repeating: 7, count: 5) + full + Data(repeating: 9, count: 3)).dropFirst(5).dropLast(3)
    #expect(sliced.startIndex == 5)
    #expect(try OdpassBundle.authenticateV07Generation(sliced) == .approved07)
    #expect(ZipArchive.extract(sliced) == ZipArchive.extract(full))
  }

  @Test func unsupportedGenerationIsRefused() throws {
    refused(try edited { $0["generationId"] = "odp-0.8-polygon-20270101" }, .unsupported("odp-0.8-polygon-20270101"))
    refused(try edited { $0["abiGeneration"] = "0.7-redesign-9" }, .unsupported("odp-0.7-redesign-8-polygon-20260925"))
    refused(try edited { $0["odpVersion"] = "0.8" }, .unsupported("odp-0.7-redesign-8-polygon-20260925"))
    refused(try edited { $0["format"] = "odp-bundle-generation-0.8" }, .unsupported("odp-0.7-redesign-8-polygon-20260925"))
  }

  @Test func bundleWithUnsupportedGenerationIsRefused() throws {
    let generationId = "odp-0.8-polygon-20270101"
    let generation = try edited { $0["generationId"] = generationId }
    #expect(throws: Failure.unsupported(generationId)) {
      try OdpassBundle.authenticateV07Generation(fullBundle(generation: generation))
    }
  }

  @Test func substitutedIdentityIsAMismatchNotARepair() throws {
    refused(try edited { $0["chainId"] = "80002" }, .mismatch("chainId"))
    refused(try edited { $0["registry"] = "0x012ac6393464a73ec16131d701ff2e000695b91b" }, .mismatch("registry"))
    refused(try edited { $0["registryRuntimeCodeHash"] = "0x" + String(repeating: "1", count: 64) }, .mismatch("registryRuntimeCodeHash"))
    refused(try edited { $0["registryDeploymentBlock"] = "1" }, .mismatch("registryDeploymentBlock"))
    refused(try edited {
      var sats = $0["satellites"] as! [[String: Any]]
      sats[0]["address"] = "0x" + String(repeating: "2", count: 40)
      $0["satellites"] = sats
    }, .mismatch("satellites"))
    refused(try edited { $0["satellites"] = ($0["satellites"] as! [Any]).reversed() as [Any] }, .mismatch("satellites"))
  }

  @Test func shapeViolationsAreMalformed() throws {
    refused(try edited { $0["registry"] = "0x3281492981DCD492cc2F7c17398134e1D3B5CA1F" }, .malformed("registry"))
    refused(try edited { $0["registry"] = ODPChain.zeroAddress }, .malformed("registry"))
    refused(try edited { $0["chainId"] = 137 }, .malformed("chainId"))
    refused(try edited { $0["extra"] = "x" }, .malformed("generation.json"))
    refused(try edited { $0["build"] = nil }, .malformed("generation.json"))
    refused(try edited { $0["satellites"] = Array(($0["satellites"] as! [Any]).dropFirst()) }, .malformed("satellite roles"))
    refused(try edited {
      var sats = $0["satellites"] as! [[String: Any]]
      sats[1]["role"] = sats[0]["role"]
      $0["satellites"] = sats
    }, .malformed("satellite roles"))
    refused(Data("[]".utf8), .malformed("not an object"))
  }

  @Test func invalidJSONIsRefused() throws {
    let good = String(decoding: try json(approvedObject()), as: UTF8.self)
    refused(Data("{".utf8), .invalidJSON)
    refused(Data(), .invalidJSON)
    refused(Data(("\u{FEFF}" + good).utf8), .invalidJSON)
    refused(Data(good.replacingOccurrences(of: "{", with: "{\"chainId\":\"137\",", options: [], range: good.startIndex..<good.index(after: good.startIndex)).utf8), .invalidJSON)
  }

  @Test func partialOrCorruptBundleIsRefused() throws {
    let generation = try json(approvedObject())
    let full = fullBundle(generation: generation)

    #expect(throws: Failure.notAnArchive) { try OdpassBundle.authenticateV07Generation(Data()) }
    #expect(throws: Failure.notAnArchive) { try OdpassBundle.authenticateV07Generation(Data("not a zip".utf8)) }
    #expect(throws: Failure.notAnArchive) { try OdpassBundle.authenticateV07Generation(full.prefix(full.count / 2)) }

    let rootFiles = ["passport.json": Data("{}".utf8), "receipt.json": Data("{}".utf8),
                     "manifest.json": Data("{}".utf8), "generation.json": generation]
    for (name, contents) in rootFiles.sorted(by: { $0.key < $1.key }) {
      var files = rootFiles
      files[name] = nil
      #expect(throws: Failure.missingFile(name)) { try OdpassBundle.authenticateV07Generation(bundle(files)) }
      files["nested/\(name)"] = contents
      #expect(throws: Failure.missingFile(name)) { try OdpassBundle.authenticateV07Generation(bundle(files)) }
    }

    #expect(throws: Failure.invalidJSON) {
      try OdpassBundle.authenticateV07Generation(fullBundle(generation: Data("{".utf8)))
    }
    // The same path twice must not let the later copy replace the first.
    let twice = ZipArchive.archive(entries: [
      .init(path: "generation.json", data: generation), .init(path: "generation.json", data: generation),
    ])
    #expect(throws: Failure.notAnArchive) { try OdpassBundle.authenticateV07Generation(twice) }
  }

  @Test func corruptCompressedGenerationIsNotAnArchive() throws {
    let name = "generation.json"
    let invalidDeflate = Data(repeating: 0xFF, count: 16)
    var data = fullBundle(generation: invalidDeflate)
    let central = try #require(data.range(of: Data(name.utf8), options: .backwards)).lowerBound - 46
    // Mark the stored bytes as deflated in the central directory.
    data.replaceSubrange((central + 10)..<(central + 12), with: [8, 0])
    #expect(throws: Failure.notAnArchive) { try OdpassBundle.authenticateV07Generation(data) }
  }

  @Test func payloadsAreNeverExtracted() throws {
    let name = "files/" + String(repeating: "a", count: 64)
    let marker = Data(repeating: 0xFF, count: 16) // invalid deflate block type
    var data = bundle(["passport.json": Data("{}".utf8), "receipt.json": Data("{}".utf8), "manifest.json": Data("{}".utf8),
                       "generation.json": try json(approvedObject()), name: marker])
    // Mark the payload as deflated in its central record: inflating the stored bytes fails.
    let central = try #require(data.range(of: Data(name.utf8), options: .backwards)).lowerBound - 46
    data.replaceSubrange((central + 10)..<(central + 12), with: [8, 0])
    #expect(ZipArchive.extract(data) == nil)
    #expect(try OdpassBundle.authenticateV07Generation(data) == .approved07)
  }

  @Test func truncatedSkippedEntryIsNotAnArchive() throws {
    let receipt = Data("{\"receipt\":\"RECEIPT-MARKER\"}".utf8)
    var data = bundle(["passport.json": Data("{}".utf8), "receipt.json": receipt, "manifest.json": Data("{}".utf8),
                       "generation.json": try json(approvedObject())])
    let at = try #require(data.range(of: receipt)).lowerBound - 30 - "receipt.json".utf8.count
    data.replaceSubrange(at..<(at + 4), with: [0, 0, 0, 0])
    #expect(throws: Failure.notAnArchive) { try OdpassBundle.authenticateV07Generation(data) }
  }

  @Test func legacyV06BundleIsNotReadAsV07() throws {
    let legacy = bundle(["passport.json": Data("{}".utf8),
                         "manifest.json": Data(#"{"format":"odpass-bundle","bundleVersion":"1"}"#.utf8)])
    #expect(throws: Failure.legacyV06Bundle) { try OdpassBundle.authenticateV07Generation(legacy) }
  }
}
