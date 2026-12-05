# swift-core

<p align="center"><img src="https://raw.githubusercontent.com/object-digital-passport/design-kit/a72e506b0c89c1cbc6474db59439c172b122c91d/brand/odp-mark-black.png" width="180" alt="ODP — original white mark on black"></p>

[Use the library](#use-it) · [Specification](https://github.com/object-digital-passport/specifications/blob/main/SPEC.md) · [ODP overview](https://github.com/object-digital-passport)

**Early Swift library extracted from the Apple client.** The public package currently targets the v0.6 registry and bundle format. It includes canonicalization, hashing, registry and wallet utilities. v0.7 conformance and live NFC seal verification remain open.

## What is here

| Module | Contents |
| --- | --- |
| `ODPCore` | `dataHash` / `anchorsHash`, v0.6 registry access, BIP-39, HD derivation, Keccak-256, RLP and transaction signing |

The manifest targets iOS 18 and macOS 15 (Swift 6). No live NTAG 424 verification module is shipped. Seal-key helpers are not a live authentication implementation.

## Use it

Inspect this untagged historical revision:

```swift
.package(url: "https://github.com/object-digital-passport/swift-core", revision: "7589bc8b59ac0817c26f2b701d7ba8fb257b20bf")
```

This revision is not a conforming v0.7 verifier. Do not use it to issue or verify v0.7 passports.

## The normative text is elsewhere

[Current English SPEC.md](https://github.com/object-digital-passport/specifications/blob/main/SPEC.md) defines v0.7. [Conformance vectors](https://github.com/object-digital-passport/specifications/tree/main/schema/vectors) are a starting point for the outstanding compatibility work. This library does not define the protocol.

[MIT license](LICENSE)
