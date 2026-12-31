# ietf-rfc-8032

An independent implementation of IETF RFC 8032. Not affiliated with, endorsed by or certified by the IETF.

Ed25519 signing and verification, RFC 8032

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Besides its own tests, this package is covered by the public test data of ACVP and Wycheproof.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-8032", branch: "main")`
- `.product(name: "IETF RFC 8032", package: "ietf-rfc-8032")`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 8032` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_8032

- `IETF.RFC.8032` (enum)
- `IETF.RFC.8032.Ed25519` (enum)
- `IETF.RFC.8032.Ed25519.Error` (enum)
- `IETF.RFC.8032.Ed25519.PrivateKey` (struct)
- `IETF.RFC.8032.Ed25519.PublicKey` (struct)
- `IETF.RFC.8032.Ed25519.Signature` (struct)
