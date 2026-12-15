extension IETF.RFC.`8032`.Ed25519 {

    @frozen public struct PublicKey: Sendable {

        public let rawRepresentation: [UInt8]

        let point: Point

        public init(rawRepresentation bytes: [UInt8]) throws(IETF.RFC.`8032`.Ed25519.Error) {
            guard bytes.count == 32 else { throw .keyLength(bytes.count) }
            guard let point = Point(decoding: bytes) else { throw .encoding }
            self.rawRepresentation = bytes
            self.point = point
        }

        init(point: Point) {
            self.rawRepresentation = point.encoded
            self.point = point
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.PublicKey: Hashable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.rawRepresentation == rhs.rawRepresentation
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(rawRepresentation)
    }
}

extension IETF.RFC.`8032`.Ed25519.PublicKey {

    public func isValidSignature(_ signature: IETF.RFC.`8032`.Ed25519.Signature, for message: [UInt8]) -> Bool {
        let r = signature.r
        let s = signature.s
        guard IETF.RFC.`8032`.Ed25519.Scalar.isCanonical(s) else { return false }
        let k = IETF.RFC.`8032`.Ed25519.Scalar(reducing: IETF.RFC.`8032`.Ed25519.hash(r, rawRepresentation, message))
        let sb = IETF.RFC.`8032`.Ed25519.Point.base.multiplied(by: s)
        let ka = point.negated.multiplied(by: k.bytes)
        return sb.adding(ka).encoded == r
    }

    public func isValidSignature(_ signature: [UInt8], for message: [UInt8]) -> Bool {
        do throws(IETF.RFC.`8032`.Ed25519.Error) {
            return isValidSignature(try IETF.RFC.`8032`.Ed25519.Signature(rawRepresentation: signature), for: message)
        } catch {
            return false
        }
    }
}
