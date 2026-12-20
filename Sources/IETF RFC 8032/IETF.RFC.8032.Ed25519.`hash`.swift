internal import Byte
internal import NIST_FIPS_180_4

extension IETF.RFC.`8032`.Ed25519 {

    static func hash(_ first: borrowing RawSpan) -> InlineArray<64, UInt8> {
        var hasher = NIST.FIPS.`180`.`4`.SHA512.Hasher()
        hasher.update(first)
        return digest(hasher)
    }

    static func hash(_ first: borrowing RawSpan, _ second: borrowing RawSpan) -> InlineArray<64, UInt8> {
        var hasher = NIST.FIPS.`180`.`4`.SHA512.Hasher()
        hasher.update(first)
        hasher.update(second)
        return digest(hasher)
    }

    static func hash(_ first: borrowing RawSpan, _ second: borrowing RawSpan, _ third: borrowing RawSpan) -> InlineArray<64, UInt8> {
        var hasher = NIST.FIPS.`180`.`4`.SHA512.Hasher()
        hasher.update(first)
        hasher.update(second)
        hasher.update(third)
        return digest(hasher)
    }

    private static func digest(_ hasher: NIST.FIPS.`180`.`4`.SHA512.Hasher) -> InlineArray<64, UInt8> {
        let digest = hasher.finalize()
        let span = digest.span
        var bytes = InlineArray<64, UInt8>(repeating: 0)
        for index in 0..<64 {
            bytes[index] = span[index].bitPattern
        }
        return bytes
    }
}
