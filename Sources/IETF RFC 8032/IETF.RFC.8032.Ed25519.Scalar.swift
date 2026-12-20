extension IETF.RFC.`8032`.Ed25519 {

    @usableFromInline struct Scalar: Sendable {
        let bytes: InlineArray<32, UInt8>

        init(reducing wide: InlineArray<64, UInt8>) {
            var limbs = InlineArray<64, Int64>(repeating: 0)
            for index in 0..<64 {
                limbs[index] = Int64(wide[index])
            }
            self.bytes = Self.reduce(&limbs)
        }

        init(_ r: Self, plus k: Self, times s: InlineArray<32, UInt8>) {
            var limbs = InlineArray<64, Int64>(repeating: 0)
            for index in 0..<32 {
                limbs[index] = Int64(r.bytes[index])
            }
            for i in 0..<32 {
                for j in 0..<32 {
                    limbs[i + j] &+= Int64(k.bytes[i]) &* Int64(s[j])
                }
            }
            self.bytes = Self.reduce(&limbs)
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.Scalar {

    static let order: InlineArray<32, Int64> = [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ]

    static func isCanonical(_ bytes: InlineArray<32, UInt8>) -> Bool {
        for index in stride(from: 31, through: 0, by: -1) where Int64(bytes[index]) != order[index] {
            return Int64(bytes[index]) < order[index]
        }
        return false
    }

    static func reduce(_ x: inout InlineArray<64, Int64>) -> InlineArray<32, UInt8> {
        for i in stride(from: 63, through: 32, by: -1) {
            var carry: Int64 = 0
            var j = i - 32
            while j < i - 12 {
                x[j] &+= carry &- 16 &* x[i] &* order[j - (i - 32)]
                carry = (x[j] &+ 128) >> 8
                x[j] &-= carry &* 256
                j += 1
            }
            x[j] &+= carry
            x[i] = 0
        }
        var carry: Int64 = 0
        for j in 0..<32 {
            x[j] &+= carry &- (x[31] >> 4) &* order[j]
            carry = x[j] >> 8
            x[j] &= 255
        }
        for j in 0..<32 {
            x[j] &-= carry &* order[j]
        }
        var bytes = InlineArray<32, UInt8>(repeating: 0)
        for i in 0..<32 {
            x[i + 1] &+= x[i] >> 8
            bytes[i] = UInt8(truncatingIfNeeded: x[i] & 255)
        }
        return bytes
    }
}
