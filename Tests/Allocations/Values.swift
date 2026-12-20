import IETF_RFC_8032

enum Values {
    static let privateKey: IETF.RFC.`8032`.Ed25519.PrivateKey = try! .init(rawRepresentation: [UInt8](repeating: 1, count: 32))
    static let publicKey: IETF.RFC.`8032`.Ed25519.PublicKey =
        try! IETF.RFC.`8032`.Ed25519.PrivateKey(rawRepresentation: [UInt8](repeating: 1, count: 32)).publicKey
    static let signature: IETF.RFC.`8032`.Ed25519.Signature =
        try! IETF.RFC.`8032`.Ed25519.PrivateKey(rawRepresentation: [UInt8](repeating: 1, count: 32)).signature(for: [1, 2, 3])
}
