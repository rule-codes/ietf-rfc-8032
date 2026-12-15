extension IETF.RFC.`8032`.Ed25519 {

    @frozen public enum Error: Swift.Error, Sendable, Equatable {

        case keyLength(Int)

        case encoding

        case signatureLength(Int)
    }
}
