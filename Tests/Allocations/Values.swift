import IETF_RFC_8032

enum Values {
    static let privateKey: IETF.RFC.`8032`.Ed25519.PrivateKey = {
        do {
            return try .init(rawRepresentation: [UInt8](repeating: 1, count: 32))
        } catch {
            preconditionFailure("32 bytes are a private key")
        }
    }()
    static let publicKey: IETF.RFC.`8032`.Ed25519.PublicKey = {
        do {
            return try IETF.RFC.`8032`.Ed25519.PrivateKey(rawRepresentation: [UInt8](repeating: 1, count: 32)).publicKey
        } catch {
            preconditionFailure("32 bytes are a private key")
        }
    }()
    static let signature: IETF.RFC.`8032`.Ed25519.Signature = {
        do {
            return try IETF.RFC.`8032`.Ed25519.PrivateKey(rawRepresentation: [UInt8](repeating: 1, count: 32))
                .signature(for: [1, 2, 3])
        } catch {
            preconditionFailure("32 bytes are a private key")
        }
    }()
}
