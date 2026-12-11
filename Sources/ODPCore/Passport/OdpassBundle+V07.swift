import Foundation

extension OdpassBundle {
  /// Generation check for a v0.7 .odpass (SPEC §15). It answers one question,
  /// which deployment the bundle claims and whether that is the pinned one;
  /// passport, receipt and manifest contents are not validated here.
  ///
  /// Only entry names and `generation.json` are read: payloads under `files/`
  /// are never inflated. v0.6 bundles are a different format and are read only
  /// through `parse`; this refuses them with `.legacyV06Bundle`.
  @discardableResult
  public static func authenticateV07Generation(_ data: Data) throws -> ODPGeneration {
    guard let scan = ZipArchive.scan(data, wanted: { $0 == "generation.json" })
    else { throw ODPGeneration.Failure.notAnArchive }
    if !scan.names.contains("generation.json"),
       let manifest = ZipArchive.scan(data, wanted: { $0 == "manifest.json" })?.entries["manifest.json"],
       let object = try? JSONSerialization.jsonObject(with: manifest) as? [String: Any],
       object["format"] as? String == "odpass-bundle" {
      throw ODPGeneration.Failure.legacyV06Bundle
    }
    for name in ["passport.json", "generation.json", "receipt.json", "manifest.json"]
    where !scan.names.contains(name) {
      throw ODPGeneration.Failure.missingFile(name)
    }
    return try ODPGeneration.authenticate(scan.entries["generation.json"]!)
  }
}
