extension IETF.RFC.`8032`.Ed25519 {

    @frozen public struct Signature: Sendable, Hashable {

        public let rawRepresentation: [UInt8]

        public init(rawRepresentation bytes: [UInt8]) throws(IETF.RFC.`8032`.Ed25519.Error) {
            guard bytes.count == 64 else { throw .signatureLength(bytes.count) }
            self.rawRepresentation = bytes
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.Signature {

    public var r: [UInt8] { Array(rawRepresentation[0..<32]) }

    public var s: [UInt8] { Array(rawRepresentation[32..<64]) }
}
