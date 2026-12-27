extension IETF.RFC.`8032`.Ed25519 {

    @frozen public enum Error: Swift.Error, Equatable {

        case keyLength(Int)

        case encoding

        case signatureLength(Int)

        case smallOrder
    }
}

extension IETF.RFC.`8032`.Ed25519.Error: Swift.Hashable {}
