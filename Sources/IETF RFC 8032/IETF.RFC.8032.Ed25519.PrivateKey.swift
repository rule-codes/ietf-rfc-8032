extension IETF.RFC.`8032`.Ed25519 {

    @frozen public struct PrivateKey: Sendable {

        public let rawRepresentation: [UInt8]

        public let publicKey: PublicKey

        let scalar: [UInt8]

        let prefix: [UInt8]

        public init(rawRepresentation seed: [UInt8]) throws(IETF.RFC.`8032`.Ed25519.Error) {
            guard seed.count == 32 else { throw .keyLength(seed.count) }
            let h = IETF.RFC.`8032`.Ed25519.hash(seed)
            var scalar = Array(h[0..<32])
            scalar[0] &= 248
            scalar[31] &= 127
            scalar[31] |= 64
            self.rawRepresentation = seed
            self.scalar = scalar
            self.prefix = Array(h[32..<64])
            self.publicKey = PublicKey(point: Point.base.multiplied(by: scalar))
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.PrivateKey {

    public func signature(for message: [UInt8]) -> IETF.RFC.`8032`.Ed25519.Signature {
        let r = IETF.RFC.`8032`.Ed25519.Scalar(reducing: IETF.RFC.`8032`.Ed25519.hash(prefix, message))
        let encodedR = IETF.RFC.`8032`.Ed25519.Point.base.multiplied(by: r.bytes).encoded
        let k = IETF.RFC.`8032`.Ed25519.Scalar(
            reducing: IETF.RFC.`8032`.Ed25519.hash(encodedR, publicKey.rawRepresentation, message)
        )
        let s = IETF.RFC.`8032`.Ed25519.Scalar(r, plus: k, times: scalar)
        do throws(IETF.RFC.`8032`.Ed25519.Error) {
            return try IETF.RFC.`8032`.Ed25519.Signature(rawRepresentation: encodedR + s.bytes)
        } catch {
            preconditionFailure("R and S are 32 bytes each")
        }
    }
}
