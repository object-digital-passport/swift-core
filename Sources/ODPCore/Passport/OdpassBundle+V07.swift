import Foundation

extension OdpassBundle {
  /// Generation check for a v0.7 .odpass (SPEC §15). It answers one question,
  /// which deployment the bundle claims and whether that is the pinned one;
  /// passport, receipt and manifest contents are not validated here.
  ///
  /// v0.6 bundles are a different format and are read only through `parse`;
  /// this refuses them with `.legacyV06Bundle` instead of guessing.
  @discardableResult
  public static func authenticateV07Generation(_ data: Data) throws -> ODPGeneration {
    guard let entries = ZipArchive.extract(data) else { throw ODPGeneration.Failure.notAnArchive }
    if entries["generation.json"] == nil,
       let manifest = entries["manifest.json"],
       let object = try? JSONSerialization.jsonObject(with: manifest) as? [String: Any],
       object["format"] as? String == "odpass-bundle" {
      throw ODPGeneration.Failure.legacyV06Bundle
    }
    for name in ["passport.json", "generation.json", "receipt.json", "manifest.json"]
    where entries[name] == nil {
      throw ODPGeneration.Failure.missingFile(name)
    }
    return try ODPGeneration.authenticate(entries["generation.json"]!)
  }
}
