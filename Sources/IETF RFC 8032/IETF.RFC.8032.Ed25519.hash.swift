internal import NIST_FIPS_180

extension IETF.RFC.`8032`.Ed25519 {

    static func hash(_ first: borrowing RawSpan) -> InlineArray<64, UInt8> {
        var hasher = NIST.FIPS.`180`.SHA512.Hasher()
        hasher.update(first)
        return hasher.finalize(as: UInt8.self)
    }

    static func hash(_ first: borrowing RawSpan, _ second: borrowing RawSpan) -> InlineArray<64, UInt8> {
        var hasher = NIST.FIPS.`180`.SHA512.Hasher()
        hasher.update(first)
        hasher.update(second)
        return hasher.finalize(as: UInt8.self)
    }

    static func hash(_ first: borrowing RawSpan, _ second: borrowing RawSpan, _ third: borrowing RawSpan) -> InlineArray<64, UInt8> {
        var hasher = NIST.FIPS.`180`.SHA512.Hasher()
        hasher.update(first)
        hasher.update(second)
        hasher.update(third)
        return hasher.finalize(as: UInt8.self)
    }
}
