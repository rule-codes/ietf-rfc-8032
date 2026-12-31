extension IETF.RFC.`8032`.Ed25519 {

    @frozen public struct PublicKey {

        let encoded: InlineArray<32, UInt8>

        let point: Point

        public init(rawRepresentation bytes: [UInt8]) throws(IETF.RFC.`8032`.Ed25519.Error) {
            guard let encoded: InlineArray<32, UInt8> = IETF.RFC.`8032`.Ed25519.bytes(bytes) else { throw .keyLength(bytes.count) }
            guard let point = Point(decoding: encoded) else { throw .encoding }
            guard !point.hasSmallOrder else { throw .smallOrder }
            self.encoded = encoded
            self.point = point
        }

        init(encoded: InlineArray<32, UInt8>, point: Point) {
            self.encoded = encoded
            self.point = point
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.PublicKey {

    public var rawRepresentation: [UInt8] { IETF.RFC.`8032`.Ed25519.array(encoded) }
}

extension IETF.RFC.`8032`.Ed25519.PublicKey: Hashable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        IETF.RFC.`8032`.Ed25519.equal(lhs.encoded, rhs.encoded)
    }

    public func hash(into hasher: inout Hasher) {
        for index in 0..<32 {
            hasher.combine(encoded[index])
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.PublicKey {

    public func isValidSignature(_ signature: IETF.RFC.`8032`.Ed25519.Signature, for message: [UInt8]) -> Bool {
        let r = signature.half(from: 0)
        let s = signature.half(from: 32)
        guard IETF.RFC.`8032`.Ed25519.Scalar.isCanonical(s) else { return false }
        let k = IETF.RFC.`8032`.Ed25519.Scalar(
            reducing: IETF.RFC.`8032`.Ed25519.hash(r.span.bytes, encoded.span.bytes, message.span.bytes)
        )
        let sb = IETF.RFC.`8032`.Ed25519.Point.base.multiplied(by: s)
        let ka = point.negated.multiplied(by: k.bytes)
        return IETF.RFC.`8032`.Ed25519.equal(sb.adding(ka).encoded, r)
    }

    public func isValidSignature(_ signature: [UInt8], for message: [UInt8]) -> Bool {
        do throws(IETF.RFC.`8032`.Ed25519.Error) {
            return isValidSignature(try IETF.RFC.`8032`.Ed25519.Signature(rawRepresentation: signature), for: message)
        } catch {
            return false
        }
    }
}
