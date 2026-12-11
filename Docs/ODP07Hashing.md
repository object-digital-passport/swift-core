# ODP v0.7 byte commitments

`ODP07Hashing` provides offline hashing for the v0.7 format.

| API | Input and output |
| --- | --- |
| `canonicalJSON(_:)` | Strict UTF-8 JSON bytes to compact canonical UTF-8 bytes |
| `passportHashes(_:)` | Passport JSON with an explicit null `passportId` and an `anchors` array to a pair of lowercase, 0x-prefixed SHA-256 commitments |
| `sha256(_:)` | Original file bytes to lowercase, 0x-prefixed SHA-256 |

Parsing rejects invalid UTF-8, a BOM, duplicate or NFC-colliding keys, unpaired surrogates, malformed JSON and number overflow. The Swift parser allows up to 128 nested containers. An assigned passport ID must be handled by the caller before requesting the pre-mint commitment.

Schema checks, bundle handling, generation selection and registry verification are outside this API. Existing `ODPPassport`, `CanonicalJSON` and registry APIs retain their legacy behavior.

Run `swift test` on macOS 15 or later with Swift 6. SwiftPM also runs this suite on GitHub Actions. The files in `Tests/ODPCoreTests/Vectors` are unmodified hashing fixtures from [specifications at e1153de](https://github.com/object-digital-passport/specifications/tree/e1153de26d8d1b15835eb22538471e362deaa5b7/schema/vectors). They cover the canonical JSON and five passport sets. The original-file SHA-256 test uses independent binary input. See [SPEC §10](https://github.com/object-digital-passport/specifications/blob/e1153de26d8d1b15835eb22538471e362deaa5b7/SPEC.md#10-hashing-normative) and the [reference canonicalizer](https://github.com/object-digital-passport/specifications/blob/e1153de26d8d1b15835eb22538471e362deaa5b7/chain/tools/canonical.mjs).

## Generation pinning

`ODPGeneration.approved07` pins chain, registry, ABI generation, runtime-code hashes and deployment blocks of the one approved v0.7 generation, from `chain/generations.json` (specifications `fb9f6fb`; a test compares the pin with a copy of that file). `OdpassBundle.authenticateV07Generation(_:)` reads `generation.json` from a v0.7 `.odpass` and returns the pin or throws `ODPGeneration.Failure`: not an archive, v0.6 bundle, missing root file, invalid JSON, malformed shape, unsupported generation, or a mismatch of any pinned value. It does not validate the passport, receipt or manifest, and it does not compare runtime hashes with chain state. v0.6 bundles and the `ODPChain` v0.6 constants stay a separate legacy path.
