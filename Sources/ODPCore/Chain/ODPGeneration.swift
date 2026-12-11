import Foundation

/// A deployment generation as `generation.json` of a v0.7 .odpass describes it
/// (SPEC §7, §15.1). The bundle's copy is only a claim: it is accepted solely
/// when it equals `approved07`, the pin below. Nothing here falls back to
/// "the current default contracts" (SPEC §15.2); the v0.6 constants in
/// `ODPChain` are a separate, legacy line and are never consulted.
public struct ODPGeneration: Equatable, Sendable {
  public struct Build: Equatable, Sendable {
    public var sourceCommit, compilerVersion, buildInfoHash: String
  }

  public struct Satellite: Equatable, Sendable {
    public var role, address, abiGeneration, runtimeCodeHash, deploymentBlock: String
  }

  public var format, odpVersion, generationId, chainId, registry: String
  public var abiGeneration, registryRuntimeCodeHash, registryDeploymentBlock: String
  public var build: Build
  public var satellites: [Satellite]
  public var absentSatelliteRoles: [String]

  /// Typed refusals. None of them is a success: callers must not fall back.
  public enum Failure: Error, Equatable {
    case notAnArchive
    /// A v0.6 bundle (no generation.json). Read it with `OdpassBundle.parse`.
    case legacyV06Bundle
    case missingFile(String)
    case invalidJSON
    case malformed(String)
    /// Format, version, generation id or ABI generation is not an approved one.
    case unsupported(String)
    /// A generation we know, with a different chain, address, hash or block.
    case mismatch(String)
  }

  static let roles: Set<String> = [
    "concerns", "hosting", "profile-directory", "institutional-proofs", "author-attestation",
    "wallet-document-anchor", "relations", "edition-units", "statement-journal",
  ]

  /// Values copied from `chain/generations.json` of the specifications repository
  /// (main at fb9f6fb). A test compares them with a copy of that file.
  public static let approved07 = ODPGeneration(
    format: "odp-bundle-generation-0.7",
    odpVersion: "0.7",
    generationId: "odp-0.7-redesign-8-polygon-20260925",
    chainId: "137",
    registry: "0x3281492981dcd492cc2f7c17398134e1d3b5ca1f",
    abiGeneration: "0.7-redesign-8",
    registryRuntimeCodeHash: "0x9da6429fcf47e638377081bab80189877574ef33a6d1468dd4ac466bbc5ea7ec",
    registryDeploymentBlock: "94434863",
    build: Build(
      sourceCommit: "feb674362c538ec083fcfa66a84f76bf03dbdeb3",
      compilerVersion: "0.8.20+commit.a1b79de6",
      buildInfoHash: "sha256:5c196725347d176f2ba68c297f0832d937546cb2043c56eb389971c135216577"
    ),
    satellites: [
      .init(role: "edition-units", address: "0x3dbf163b8ec7c251565e4acd7b4f6b310b60d0fe", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0x4e7ac33b4c47fab6bed608685bb45ee04c97c8ced6f29bd9da817f0d9e65552b", deploymentBlock: "94434870"),
      .init(role: "author-attestation", address: "0x7973d5894f45755d87166518304654bfd56ffdd9", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0x0c654feb83c86e96d68a47db951cbec31a18a6fb9ade4fa3727aac846aa57041", deploymentBlock: "94434876"),
      .init(role: "concerns", address: "0xdda4740c9dfae9b827b1ca500533a555b0578c27", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0x66e2d9d42283a1cba7f500a0406c477bc53dc4c7bd0bcdd37ab2abec0a289d23", deploymentBlock: "94434881"),
      .init(role: "hosting", address: "0x7cfb16693ffd0e26fc6380fd7503b360ba02fcc3", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0x5ddf7544a8a61d7105da871eb5aac35a999629af421142f5ed8581ceb842941a", deploymentBlock: "94434888"),
      .init(role: "profile-directory", address: "0x5aa960c6608052b2249f47f5184fe7f8a4996a72", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0x6b2c84508075a9e11aa51be0b5c725df7ae5947f7b7e33fa6da93835f09c7ca2", deploymentBlock: "94434895"),
      .init(role: "relations", address: "0x9f27bcc97edd3a8700991a6827a14bd9e53201f7", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0xf53b1edce37f0cf5b711ff221cf63b24155c802977fcb5603feab7de8ad259c9", deploymentBlock: "94434900"),
      .init(role: "institutional-proofs", address: "0x49472aaa75a667198c4ff86f8fe7b359f417ea22", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0xa7c905a22d46158a64c2f37f36e4dc063a084c4fb2e645a25021c4635d4adffe", deploymentBlock: "94434906"),
      .init(role: "wallet-document-anchor", address: "0x6bc2fc372e38f03f9e2aaa53206bcd49b78a9cde", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0x0067288b1d59ecbc580708d430872e16ed6d0166241cf09a59bf8ed5b8b3d974", deploymentBlock: "94434912"),
      .init(role: "statement-journal", address: "0xcf6375b52c5888e51ee20b1b61c623d08604859c", abiGeneration: "0.7-redesign-8",
            runtimeCodeHash: "0x5b55bd197741e83a7f4b4d7b739b0c0b10702aa0499b546168628617cf0b0385", deploymentBlock: "94434917"),
    ],
    absentSatelliteRoles: []
  )

  /// Reads `generation.json` and returns the pin it equals, or throws.
  @discardableResult
  public static func authenticate(_ data: Data) throws -> ODPGeneration {
    let claimed = try parse(data)
    let pin = approved07
    guard claimed.format == pin.format, claimed.odpVersion == pin.odpVersion,
          claimed.generationId == pin.generationId, claimed.abiGeneration == pin.abiGeneration
    else { throw Failure.unsupported(claimed.generationId) }

    func check(_ name: String, _ same: Bool) throws { if !same { throw Failure.mismatch(name) } }
    try check("chainId", claimed.chainId == pin.chainId)
    try check("registry", claimed.registry == pin.registry)
    try check("registryRuntimeCodeHash", claimed.registryRuntimeCodeHash == pin.registryRuntimeCodeHash)
    try check("registryDeploymentBlock", claimed.registryDeploymentBlock == pin.registryDeploymentBlock)
    try check("build", claimed.build == pin.build)
    try check("absentSatelliteRoles", claimed.absentSatelliteRoles.sorted() == pin.absentSatelliteRoles.sorted())
    // Order is not compared: SPEC does not say it matters (see PR notes).
    for satellite in pin.satellites {
      try check("satellite \(satellite.role)", claimed.satellites.first { $0.role == satellite.role } == satellite)
    }
    return pin
  }

  /// Strict shape check against schema/bundle-0.7/generation.schema.json, plus
  /// the README rule that each of the nine roles appears exactly once.
  static func parse(_ data: Data) throws -> ODPGeneration {
    do { _ = try ODP07Hashing.canonicalJSON(data) } catch { throw Failure.invalidJSON }
    guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { throw Failure.malformed("not an object") }

    func fields(_ value: Any?, _ keys: [String], _ at: String) throws -> [String: Any] {
      guard let dict = value as? [String: Any], Set(dict.keys) == Set(keys)
      else { throw Failure.malformed(at) }
      return dict
    }
    func text(_ dict: [String: Any], _ key: String, _ valid: (String) -> Bool = { !$0.isEmpty }) throws -> String {
      guard let value = dict[key] as? String, valid(value) else { throw Failure.malformed(key) }
      return value
    }
    func hex(_ s: String, _ count: Int) -> Bool {
      s.utf8.count == count && s.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    let address = { (s: String) in s.hasPrefix("0x") && hex(String(s.dropFirst(2)), 40) && s.dropFirst(2).contains { $0 != "0" } }
    let hash32 = { (s: String) in s.hasPrefix("0x") && hex(String(s.dropFirst(2)), 64) }
    let block = { (s: String) in s == "0" || (s.first != "0" && !s.isEmpty && s.allSatisfy(\.isASCII) && s.allSatisfy(\.isNumber)) }
    let chain = { (s: String) in s != "0" && block(s) }

    let top = try fields(object, [
      "format", "odpVersion", "generationId", "chainId", "registry", "abiGeneration",
      "registryRuntimeCodeHash", "registryDeploymentBlock", "build", "satellites", "absentSatelliteRoles",
    ], "generation.json")
    let build = try fields(top["build"], ["sourceCommit", "compilerVersion", "buildInfoHash"], "build")
    guard let rawSatellites = top["satellites"] as? [Any], rawSatellites.count <= 9,
          let absent = top["absentSatelliteRoles"] as? [String]
    else { throw Failure.malformed("satellites") }

    let satellites = try rawSatellites.map { raw -> Satellite in
      let item = try fields(raw, ["role", "address", "abiGeneration", "runtimeCodeHash", "deploymentBlock"], "satellite")
      return Satellite(
        role: try text(item, "role") { roles.contains($0) },
        address: try text(item, "address", address),
        abiGeneration: try text(item, "abiGeneration"),
        runtimeCodeHash: try text(item, "runtimeCodeHash", hash32),
        deploymentBlock: try text(item, "deploymentBlock", block)
      )
    }
    let declared = satellites.map(\.role) + absent
    guard Set(absent).count == absent.count, Set(declared) == roles, declared.count == roles.count
    else { throw Failure.malformed("satellite roles") }

    return ODPGeneration(
      format: try text(top, "format"),
      odpVersion: try text(top, "odpVersion"),
      generationId: try text(top, "generationId"),
      chainId: try text(top, "chainId", chain),
      registry: try text(top, "registry", address),
      abiGeneration: try text(top, "abiGeneration"),
      registryRuntimeCodeHash: try text(top, "registryRuntimeCodeHash", hash32),
      registryDeploymentBlock: try text(top, "registryDeploymentBlock", block),
      build: Build(
        sourceCommit: try text(build, "sourceCommit") { hex($0, 40) },
        compilerVersion: try text(build, "compilerVersion"),
        buildInfoHash: try text(build, "buildInfoHash") { $0.hasPrefix("sha256:") && hex(String($0.dropFirst(7)), 64) }
      ),
      satellites: satellites,
      absentSatelliteRoles: absent
    )
  }
}
