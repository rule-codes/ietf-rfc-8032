extension IETF.RFC.`8032` {

    public enum Ed25519 {}
}

extension IETF.RFC.`8032`.Ed25519 {

    static func equal<let count: Int>(_ lhs: InlineArray<count, UInt8>, _ rhs: InlineArray<count, UInt8>) -> Bool {
        var difference: UInt8 = 0
        for index in lhs.indices {
            difference |= lhs[index] ^ rhs[index]
        }
        return difference == 0
    }

    static func bytes<let count: Int>(_ bytes: [UInt8]) -> InlineArray<count, UInt8>? {
        guard bytes.count == count else { return nil }
        var result = InlineArray<count, UInt8>(repeating: 0)
        for index in result.indices {
            result[index] = bytes[index]
        }
        return result
    }

    static func array<let count: Int>(_ bytes: InlineArray<count, UInt8>) -> [UInt8] {
        var result: [UInt8] = []
        result.reserveCapacity(count)
        for index in bytes.indices {
            result.append(bytes[index])
        }
        return result
    }
}
