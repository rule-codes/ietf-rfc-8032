extension IETF.RFC.`8032`.Ed25519 {

    @usableFromInline struct Field: Sendable {
        var l0: UInt64
        var l1: UInt64
        var l2: UInt64
        var l3: UInt64
        var l4: UInt64

        init(_ l0: UInt64, _ l1: UInt64, _ l2: UInt64, _ l3: UInt64, _ l4: UInt64) {
            self.l0 = l0
            self.l1 = l1
            self.l2 = l2
            self.l3 = l3
            self.l4 = l4
        }

        init(littleEndian bytes: InlineArray<32, UInt8>) {
            func word(_ index: Int) -> UInt64 {
                var word: UInt64 = 0
                for offset in stride(from: 8 * index + 7, through: 8 * index, by: -1) {
                    word = word << 8 | UInt64(bytes[offset])
                }
                return word
            }
            let w0 = word(0)
            let w1 = word(1)
            let w2 = word(2)
            let w3 = word(3)
            self.init(
                w0 & Self.mask,
                (w0 >> 51 | w1 << 13) & Self.mask,
                (w1 >> 38 | w2 << 26) & Self.mask,
                (w2 >> 25 | w3 << 39) & Self.mask,
                (w3 >> 12) & Self.mask
            )
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.Field {

    static let mask: UInt64 = (1 << 51) - 1

    static let zero = Self(0, 0, 0, 0, 0)

    static let one = Self(1, 0, 0, 0, 0)

    static let d = zero - Self(121_665, 0, 0, 0, 0) * Self(121_666, 0, 0, 0, 0).inverse

    static let d2 = d + d

    static let sqrtM1 = Self(2, 0, 0, 0, 0).power(ones: 253, zeros: 1 << 2)

    var carried: Self {
        var h = self
        h.l1 &+= h.l0 >> 51
        h.l0 &= Self.mask
        h.l2 &+= h.l1 >> 51
        h.l1 &= Self.mask
        h.l3 &+= h.l2 >> 51
        h.l2 &= Self.mask
        h.l4 &+= h.l3 >> 51
        h.l3 &= Self.mask
        h.l0 &+= 19 &* (h.l4 >> 51)
        h.l4 &= Self.mask
        return h
    }

    var bytes: InlineArray<32, UInt8> {
        var h = carried.carried
        var q = (h.l0 &+ 19) >> 51
        q = (h.l1 &+ q) >> 51
        q = (h.l2 &+ q) >> 51
        q = (h.l3 &+ q) >> 51
        q = (h.l4 &+ q) >> 51
        h.l0 &+= 19 &* q
        h.l1 &+= h.l0 >> 51
        h.l0 &= Self.mask
        h.l2 &+= h.l1 >> 51
        h.l1 &= Self.mask
        h.l3 &+= h.l2 >> 51
        h.l2 &= Self.mask
        h.l4 &+= h.l3 >> 51
        h.l3 &= Self.mask
        h.l4 &= Self.mask
        let words: InlineArray<4, UInt64> = [
            h.l0 | h.l1 << 51,
            h.l1 >> 13 | h.l2 << 38,
            h.l2 >> 26 | h.l3 << 25,
            h.l3 >> 39 | h.l4 << 12,
        ]
        var bytes = InlineArray<32, UInt8>(repeating: 0)
        for index in 0..<32 {
            bytes[index] = UInt8(truncatingIfNeeded: words[index >> 3] >> UInt64(8 * (index & 7)))
        }
        return bytes
    }

    var isNegative: Bool { bytes[0] & 1 == 1 }

    var isZero: Bool { IETF.RFC.`8032`.Ed25519.equal(bytes, Self.zero.bytes) }

    func equals(_ other: Self) -> Bool { IETF.RFC.`8032`.Ed25519.equal(bytes, other.bytes) }

    static func + (lhs: Self, rhs: Self) -> Self {
        Self(lhs.l0 &+ rhs.l0, lhs.l1 &+ rhs.l1, lhs.l2 &+ rhs.l2, lhs.l3 &+ rhs.l3, lhs.l4 &+ rhs.l4).carried
    }

    static func - (lhs: Self, rhs: Self) -> Self {
        Self(
            (lhs.l0 &+ 0xF_FFFF_FFFF_FFDA) &- rhs.l0,
            (lhs.l1 &+ 0xF_FFFF_FFFF_FFFE) &- rhs.l1,
            (lhs.l2 &+ 0xF_FFFF_FFFF_FFFE) &- rhs.l2,
            (lhs.l3 &+ 0xF_FFFF_FFFF_FFFE) &- rhs.l3,
            (lhs.l4 &+ 0xF_FFFF_FFFF_FFFE) &- rhs.l4
        ).carried
    }

    static prefix func - (value: Self) -> Self { zero - value }

    static func * (a: Self, b: Self) -> Self {
        func m(_ x: UInt64, _ y: UInt64) -> UInt128 { UInt128(x) &* UInt128(y) }
        let b1 = b.l1 &* 19
        let b2 = b.l2 &* 19
        let b3 = b.l3 &* 19
        let b4 = b.l4 &* 19
        let r0 = m(a.l0, b.l0) &+ m(a.l1, b4) &+ m(a.l2, b3) &+ m(a.l3, b2) &+ m(a.l4, b1)
        var r1 = m(a.l0, b.l1) &+ m(a.l1, b.l0) &+ m(a.l2, b4) &+ m(a.l3, b3) &+ m(a.l4, b2)
        var r2 = m(a.l0, b.l2) &+ m(a.l1, b.l1) &+ m(a.l2, b.l0) &+ m(a.l3, b4) &+ m(a.l4, b3)
        var r3 = m(a.l0, b.l3) &+ m(a.l1, b.l2) &+ m(a.l2, b.l1) &+ m(a.l3, b.l0) &+ m(a.l4, b4)
        var r4 = m(a.l0, b.l4) &+ m(a.l1, b.l3) &+ m(a.l2, b.l2) &+ m(a.l3, b.l1) &+ m(a.l4, b.l0)
        let mask = UInt128(Self.mask)
        r1 &+= r0 >> 51
        r2 &+= r1 >> 51
        r3 &+= r2 >> 51
        r4 &+= r3 >> 51
        let low = (r0 & mask) &+ (r4 >> 51) &* 19
        return Self(
            UInt64(truncatingIfNeeded: low & mask),
            UInt64(truncatingIfNeeded: (r1 & mask) &+ (low >> 51)),
            UInt64(truncatingIfNeeded: r2 & mask),
            UInt64(truncatingIfNeeded: r3 & mask),
            UInt64(truncatingIfNeeded: r4 & mask)
        )
    }

    static func *= (lhs: inout Self, rhs: Self) {
        lhs = lhs * rhs
    }

    var squared: Self { self * self }

    func power(ones: Int, zeros: UInt64) -> Self {
        var result = Self.one
        for index in stride(from: ones - 1, through: 0, by: -1) {
            result = result.squared
            if index >= 64 || zeros >> UInt64(index) & 1 == 0 {
                result *= self
            }
        }
        return result
    }

    var inverse: Self { power(ones: 255, zeros: 1 << 2 | 1 << 4) }

    var root: Self { power(ones: 252, zeros: 1 << 1) }

    static func swap(_ a: inout Self, _ b: inout Self, _ bit: UInt64) {
        let mask = 0 &- bit
        var t = mask & (a.l0 ^ b.l0)
        a.l0 ^= t
        b.l0 ^= t
        t = mask & (a.l1 ^ b.l1)
        a.l1 ^= t
        b.l1 ^= t
        t = mask & (a.l2 ^ b.l2)
        a.l2 ^= t
        b.l2 ^= t
        t = mask & (a.l3 ^ b.l3)
        a.l3 ^= t
        b.l3 ^= t
        t = mask & (a.l4 ^ b.l4)
        a.l4 ^= t
        b.l4 ^= t
    }
}
