#if os(Linux)
    import Byte
    import Cardinal
    import Foundation
    import IETF_RFC_8032
    import Test_Differential
    import Testing

    @Suite
    struct `IETF.RFC.8032 Differential Tests` {
        static let count = ProcessInfo.processInfo.environment["DIFFERENTIAL_INPUTS"].flatMap(UInt.init) ?? 10_000

        static let seed =
            ProcessInfo.processInfo.environment["DIFFERENTIAL_SEED"].flatMap(UInt64.init)
            ?? .random(in: .min ... .max)

        enum Difference: Swift.Error {
            case publicKey(mine: [Byte], reference: [Byte])
            case bytes(mine: [Byte], reference: [Byte])
            case ourSignature
            case theirSignature
            case changed(signature: [Byte], mine: Bool, reference: Bool)
        }

        static func raw(_ bytes: [Byte]) -> [UInt8] { bytes.map(\.bitPattern) }

        static func bytes(_ raw: [UInt8]) -> [Byte] { raw.map { Byte(bitPattern: $0) } }

        @Test
        func `Ed25519 signs and verifies as libcrypto does`() throws {
            let wide = try Test::Test.Differential.Libcrypto(.sha512)
            let ed25519 = try Test::Test.Differential.Libcrypto.Ed25519()
            print("Ed25519: \(Self.count) inputs, seed \(Self.seed)")
            try Test::Test.Property(count: Cardinal(Self.count), seed: Self.seed).check(
                Test::Test.Differential.inputs(block: 128)
            ) { (input: [Byte]) in
                let secretKey = Array(try wide(input + [Byte(bitPattern: 1)]).prefix(32))
                let mutation = try wide(input + [Byte(bitPattern: 2)])
                let mine = try IETF.RFC.`8032`.Ed25519.PrivateKey(rawRepresentation: Self.raw(secretKey))
                let publicKey = Self.bytes(mine.publicKey.rawRepresentation)
                let expected = try ed25519.`public`(of: secretKey)
                guard publicKey == expected else { throw Difference.publicKey(mine: publicKey, reference: expected) }

                // Signing is deterministic, so that equal bytes make each side verify what the other signs.
                let signature = mine.signature(for: Self.raw(input))
                let reference = try ed25519.signature(of: input, secretKey: secretKey)
                guard Self.bytes(signature.rawRepresentation) == reference else {
                    throw Difference.bytes(mine: Self.bytes(signature.rawRepresentation), reference: reference)
                }
                guard try ed25519.verifies(reference, of: input, publicKey: publicKey) else {
                    throw Difference.ourSignature
                }
                guard mine.publicKey.isValidSignature(Self.raw(reference), for: Self.raw(input)) else {
                    throw Difference.theirSignature
                }

                var changed = reference
                let position = Int(mutation[0].bitPattern) % changed.count
                changed[position] = Byte(bitPattern: changed[position].bitPattern ^ max(1, mutation[1].bitPattern))
                let verdict = mine.publicKey.isValidSignature(Self.raw(changed), for: Self.raw(input))
                let other = try ed25519.verifies(changed, of: input, publicKey: publicKey)
                guard verdict == other else {
                    throw Difference.changed(signature: changed, mine: verdict, reference: other)
                }
            }
        }

        /// Where the two differ on purpose: a public key of small order, under which one signature verifies many
        /// messages. RFC 8032 lets a verifier take it; this package refuses the key and libcrypto does not.
        static let smallOrder: [(key: [UInt8], reason: Swift.String)] = [
            ([0x01] + [UInt8](repeating: 0, count: 31), "order 1: the neutral element"),
            ([0xec] + [UInt8](repeating: 0xff, count: 30) + [0x7f], "order 2"),
            ([UInt8](repeating: 0, count: 32), "order 4"),
            ([UInt8](repeating: 0, count: 31) + [0x80], "order 4, the other sign"),
        ]

        @Test(arguments: smallOrder.indices)
        func `a public key of small order is refused here and taken by libcrypto`(_ index: Int) throws {
            let listed = Self.smallOrder[index]
            let ed25519 = try Test::Test.Differential.Libcrypto.Ed25519()
            // The neutral element as R and zero as S verify under the neutral element for every message.
            let signature = [Byte(bitPattern: 1)] + [Byte](repeating: Byte(bitPattern: 0), count: 63)

            #expect(throws: IETF.RFC.`8032`.Ed25519.Error.smallOrder, "\(listed.reason)") {
                try IETF.RFC.`8032`.Ed25519.PublicKey(rawRepresentation: listed.key)
            }
            if index == 0 {
                #expect(try ed25519.verifies(signature, of: [], publicKey: Self.bytes(listed.key)))
            }
        }
    }
#endif
