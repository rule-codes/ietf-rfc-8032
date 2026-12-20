internal import Byte
internal import NIST_FIPS_180_4

extension IETF.RFC.`8032`.Ed25519 {

    static func hash(_ parts: [UInt8]...) -> [UInt8] {
        var input: [Byte] = []
        input.reserveCapacity(parts.reduce(0) { $0 + $1.count })
        for part in parts {
            input.append(contentsOf: part.map(Byte.init(_:)))
        }
        return NIST.FIPS.`180`.`4`.SHA512.digest(input).bytes.map(\.underlying)
    }
}
