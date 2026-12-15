# ietf-rfc-8032

Use this package to sign and verify with Ed25519 (RFC 8032, section 5.1), such as the signature of a licence key or of an EdDSA JSON Web Signature. Make an `IETF.RFC.`8032`.Ed25519.PrivateKey` from its 32-byte seed and call `signature(for:)` with the message. Make an `IETF.RFC.`8032`.Ed25519.PublicKey` from its 32 bytes and call `isValidSignature(_:for:)` with the 64-byte signature and the message.

## Laws

- Keys, public keys and signatures agree with the test vectors of RFC 8032, section 7.1: TEST 1, 2, 3, 1024 and SHA(abc).
- A private key is the 32-byte seed, and a public key the 32-byte encoding of the point A; `rawRepresentation` gives back the bytes a key was made from. A signature is 64 bytes, R then S. Another length throws.
- A public key is refused unless its y is below p and it decodes to a point, as section 5.1.3 says.
- Verification is cofactorless: it checks [S]B = R + [k]A by comparing encodings, and S must be below L. A signature of the wrong length, or whose R is not a canonical encoding, never verifies.
- Signing is deterministic, and it runs in constant time over the private key: the scalar multiplications use a Montgomery ladder that swaps with a mask, and no branch or memory index of the field and scalar arithmetic depends on a secret.
- SHA-512 comes from fips-180-4. Ed25519ctx, Ed25519ph and Ed448 are not supported yet.
