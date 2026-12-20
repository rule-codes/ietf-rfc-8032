extension IETF.RFC.`8032` {

    @frozen public enum Ed25519 {}
}

extension IETF.RFC.`8032`.Ed25519 {

    static func equal<let count: Int>(_ lhs: InlineArray<count, UInt8>, _ rhs: InlineArray<count, UInt8>) -> Bool {
        var difference: UInt8 = 0
        for index in 0..<count {
            difference |= lhs[index] ^ rhs[index]
        }
        return difference == 0
    }

    static func bytes<let count: Int>(_ bytes: [UInt8]) -> InlineArray<count, UInt8> {
        precondition(bytes.count == count)
        var result = InlineArray<count, UInt8>(repeating: 0)
        for index in 0..<count {
            result[index] = bytes[index]
        }
        return result
    }

    static func array<let count: Int>(_ bytes: InlineArray<count, UInt8>, from start: Int = 0, to end: Int = count) -> [UInt8] {
        var result: [UInt8] = []
        result.reserveCapacity(end - start)
        for index in start..<end {
            result.append(bytes[index])
        }
        return result
    }
}
