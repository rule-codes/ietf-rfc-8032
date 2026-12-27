import IETF_RFC_7748

extension IETF.RFC.`8032`.Ed25519 {

    @usableFromInline struct Point: Sendable {
        var x: Field
        var y: Field
        var z: Field
        var t: Field

        init(x: Field, y: Field, z: Field, t: Field) {
            self.x = x
            self.y = y
            self.z = z
            self.t = t
        }

        init?(decoding bytes: InlineArray<32, UInt8>) {
            let sign = bytes[31] >> 7
            var cleared = bytes
            cleared[31] &= 0x7F
            let y = Field(littleEndian: cleared)
            guard IETF.RFC.`8032`.Ed25519.equal(y.bytes, cleared) else { return nil }
            let yy = y.squared
            let u = yy - .one
            let v = Field.d * yy + .one
            let v3 = v.squared * v
            let v7 = v3.squared * v
            var x = u * v3 * (u * v7).root
            let vxx = v * x.squared
            if vxx == u {
            } else if vxx == -u {
                x *= .sqrtM1
            } else {
                return nil
            }
            if x == .zero && sign == 1 { return nil }
            if x.isNegative != (sign == 1) { x = -x }
            self.init(x: x, y: y, z: .one, t: x * y)
        }
    }
}

extension IETF.RFC.`8032`.Ed25519.Point {

    typealias Field = IETF.RFC.`7748`.Curve25519.Field

    static let identity = Self(x: .zero, y: .one, z: .one, t: .zero)

    static let base: Self = {
        let x = Field(littleEndian: [
            0x1A, 0xD5, 0x25, 0x8F, 0x60, 0x2D, 0x56, 0xC9, 0xB2, 0xA7, 0x25, 0x95, 0x60, 0xC7, 0x2C, 0x69,
            0x5C, 0xDC, 0xD6, 0xFD, 0x31, 0xE2, 0xA4, 0xC0, 0xFE, 0x53, 0x6E, 0xCD, 0xD3, 0x36, 0x69, 0x21,
        ])
        let y = Field(littleEndian: [
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        ])
        return Self(x: x, y: y, z: .one, t: x * y)
    }()

    var encoded: InlineArray<32, UInt8> {
        let inverse = z.inverse
        let sign = (x * inverse).bytes[0] & 1
        var bytes = (y * inverse).bytes
        bytes[31] |= sign << 7
        return bytes
    }

    var hasSmallOrder: Bool {
        let double = adding(self)
        let quadruple = double.adding(double)
        let octuple = quadruple.adding(quadruple)
        return octuple.x == .zero && octuple.y == octuple.z
    }

    var negated: Self { Self(x: -x, y: y, z: z, t: -t) }

    func adding(_ other: Self) -> Self {
        let a = (y - x) * (other.y - other.x)
        let b = (y + x) * (other.y + other.x)
        let c = t * .d2 * other.t
        let d = (z + z) * other.z
        let e = b - a
        let f = d - c
        let g = d + c
        let h = b + a
        return Self(x: e * f, y: g * h, z: f * g, t: e * h)
    }

    func multiplied(by scalar: InlineArray<32, UInt8>) -> Self {
        var r0 = Self.identity
        var r1 = self
        for step in 0..<256 {
            let index = 255 - step
            let bit = UInt64(scalar[index >> 3] >> UInt8(index & 7) & 1)
            Self.swap(&r0, &r1, bit)
            r1 = r0.adding(r1)
            r0 = r0.adding(r0)
            Self.swap(&r0, &r1, bit)
        }
        return r0
    }

    static func swap(_ a: inout Self, _ b: inout Self, _ bit: UInt64) {
        Field.swap(&a.x, &b.x, if: bit)
        Field.swap(&a.y, &b.y, if: bit)
        Field.swap(&a.z, &b.z, if: bit)
        Field.swap(&a.t, &b.t, if: bit)
    }
}
