extension IETF.RFC.`8032`.Ed25519 {

    @frozen public struct Signature {

        let bytes: InlineArray<64, UInt8>

        public init(rawRepresentation signature: [UInt8]) throws(IETF.RFC.`8032`.Ed25519.Error) {
            guard let bytes: InlineArray<64, UInt8> = IETF.RFC.`8032`.Ed25519.bytes(signature) else {
                throw .signatureLength(signature.count)
            }
            self.bytes = bytes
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

    public var r: [UInt8] { IETF.RFC.`8032`.Ed25519.array(half(from: 0)) }

    public var s: [UInt8] { IETF.RFC.`8032`.Ed25519.array(half(from: 32)) }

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
