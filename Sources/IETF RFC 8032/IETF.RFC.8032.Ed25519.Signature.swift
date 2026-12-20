extension IETF.RFC.`8032`.Ed25519 {

    @frozen public struct Signature: Sendable {

        let bytes: InlineArray<64, UInt8>

        public init(rawRepresentation bytes: [UInt8]) throws(IETF.RFC.`8032`.Ed25519.Error) {
            guard bytes.count == 64 else { throw .signatureLength(bytes.count) }
            self.bytes = IETF.RFC.`8032`.Ed25519.bytes(bytes)
        }

        init(r: InlineArray<32, UInt8>, s: InlineArray<32, UInt8>) {
            var bytes = InlineArray<64, UInt8>(repeating: 0)
            for index in 0..<32 {
                bytes[index] = r[index]
                bytes[32 + index] = s[index]
            }
            self.bytes = bytes
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.Signature {

    public var rawRepresentation: [UInt8] { IETF.RFC.`8032`.Ed25519.array(bytes) }

    public var r: [UInt8] { IETF.RFC.`8032`.Ed25519.array(bytes, to: 32) }

    public var s: [UInt8] { IETF.RFC.`8032`.Ed25519.array(bytes, from: 32) }

    func half(from start: Int) -> InlineArray<32, UInt8> {
        var half = InlineArray<32, UInt8>(repeating: 0)
        for index in 0..<32 {
            half[index] = bytes[start + index]
        }
        return half
    }
}

extension IETF.RFC.`8032`.Ed25519.Signature: Hashable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        IETF.RFC.`8032`.Ed25519.equal(lhs.bytes, rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        for index in 0..<64 {
            hasher.combine(bytes[index])
        }
    }
}
