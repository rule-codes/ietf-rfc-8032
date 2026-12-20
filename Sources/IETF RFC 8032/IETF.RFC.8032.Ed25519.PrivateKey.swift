extension IETF.RFC.`8032`.Ed25519 {

    @frozen public struct PrivateKey: Sendable {

        public let rawRepresentation: [UInt8]

        public let publicKey: PublicKey

        let scalar: InlineArray<32, UInt8>

        let prefix: InlineArray<32, UInt8>

        public init(rawRepresentation seed: [UInt8]) throws(IETF.RFC.`8032`.Ed25519.Error) {
            guard seed.count == 32 else { throw .keyLength(seed.count) }
            let h = IETF.RFC.`8032`.Ed25519.hash(seed.span.bytes)
            var scalar = InlineArray<32, UInt8>(repeating: 0)
            var prefix = InlineArray<32, UInt8>(repeating: 0)
            for index in 0..<32 {
                scalar[index] = h[index]
                prefix[index] = h[32 + index]
            }
            scalar[0] &= 248
            scalar[31] &= 127
            scalar[31] |= 64
            self.rawRepresentation = seed
            self.scalar = scalar
            self.prefix = prefix
            self.publicKey = PublicKey(point: Point.base.multiplied(by: scalar))
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.PrivateKey {

    public func signature(for message: [UInt8]) -> IETF.RFC.`8032`.Ed25519.Signature {
        let r = IETF.RFC.`8032`.Ed25519.Scalar(reducing: IETF.RFC.`8032`.Ed25519.hash(prefix.span.bytes, message.span.bytes))
        let encodedR = IETF.RFC.`8032`.Ed25519.Point.base.multiplied(by: r.bytes).encoded
        let k = IETF.RFC.`8032`.Ed25519.Scalar(
            reducing: IETF.RFC.`8032`.Ed25519.hash(encodedR.span.bytes, publicKey.encoded.span.bytes, message.span.bytes)
        )
        let s = IETF.RFC.`8032`.Ed25519.Scalar(r, plus: k, times: scalar)
        return IETF.RFC.`8032`.Ed25519.Signature(r: encodedR, s: s.bytes)
    }
}
