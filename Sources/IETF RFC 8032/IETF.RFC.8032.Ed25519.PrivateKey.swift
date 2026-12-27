internal import CPU

extension IETF.RFC.`8032`.Ed25519 {

    public struct PrivateKey: Sendable {

        private let held: CPU.Secret.Held<Key>

        public let publicKey: PublicKey

        public init(rawRepresentation seed: [UInt8]) throws(IETF.RFC.`8032`.Ed25519.Error) {
            guard seed.count == 32 else { throw .keyLength(seed.count) }
            CPU.Secret.mark(seed.span.bytes)
            var h = IETF.RFC.`8032`.Ed25519.hash(seed.span.bytes)
            var key = Key(
                seed: InlineArray { seed[$0] },
                scalar: InlineArray { h[$0] },
                prefix: InlineArray { h[32 + $0] }
            )
            defer {
                CPU.Secret.wipe(&h)
                CPU.Secret.wipe(&key)
            }
            key.scalar[0] &= 248
            key.scalar[31] &= 127
            key.scalar[31] |= 64
            let publicKey = PublicKey(point: Point.base.multiplied(by: key.scalar))
            CPU.Secret.release(publicKey.encoded.span.bytes)
            self.publicKey = publicKey
            self.held = CPU.Secret.Held(key)
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.PrivateKey {

    public var rawRepresentation: [UInt8] {
        let seed = held.value.seed
        return (0..<32).map { seed[$0] }
    }

    public func signature(for message: [UInt8]) -> IETF.RFC.`8032`.Ed25519.Signature {
        var key = held.value
        CPU.Secret.mark(key.prefix.span.bytes)
        CPU.Secret.mark(key.scalar.span.bytes)
        var r = IETF.RFC.`8032`.Ed25519.Scalar(reducing: IETF.RFC.`8032`.Ed25519.hash(key.prefix.span.bytes, message.span.bytes))
        defer {
            CPU.Secret.wipe(&key)
            CPU.Secret.wipe(&r)
        }
        let encodedR = IETF.RFC.`8032`.Ed25519.Point.base.multiplied(by: r.bytes).encoded
        CPU.Secret.release(encodedR.span.bytes)
        let k = IETF.RFC.`8032`.Ed25519.Scalar(
            reducing: IETF.RFC.`8032`.Ed25519.hash(encodedR.span.bytes, publicKey.encoded.span.bytes, message.span.bytes)
        )
        let s = IETF.RFC.`8032`.Ed25519.Scalar(r, plus: k, times: key.scalar).bytes
        CPU.Secret.release(s.span.bytes)
        return IETF.RFC.`8032`.Ed25519.Signature(r: encodedR, s: s)
    }
}
