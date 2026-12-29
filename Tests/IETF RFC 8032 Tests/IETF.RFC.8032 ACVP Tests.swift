import IETF_RFC_8032
import Testing

@Suite
struct `IETF.RFC.8032 ACVP Tests` {

    typealias Ed25519 = IETF.RFC.`8032`.Ed25519

    @Test(arguments: ACVP.Signature.verification)
    func `a signature is accepted exactly when NIST states that it passes`(test: ACVP.Verification) throws {
        let key = try Ed25519.PublicKey(rawRepresentation: hex(test.publicKey))
        #expect(key.isValidSignature(hex(test.signature), for: hex(test.message)) == test.valid)
    }

    @Test(arguments: ACVP.Signature.generation)
    func `a private key gives NIST's signature`(test: ACVP.Signing) throws {
        let key = try Ed25519.PrivateKey(rawRepresentation: hex(test.seed))
        #expect(key.publicKey.rawRepresentation == hex(test.publicKey))
        #expect(key.signature(for: hex(test.message)).rawRepresentation == hex(test.signature))
    }

    @Test(arguments: ACVP.Key.checks)
    func `a public key is accepted exactly when NIST states that it passes`(test: ACVP.KeyCheck) {
        var accepted = true
        do throws(Ed25519.Error) {
            _ = try Ed25519.PublicKey(rawRepresentation: hex(test.publicKey))
        } catch {
            accepted = false
        }
        #expect(accepted == test.valid)
    }

    @Test(arguments: ACVP.Key.pairs)
    func `a private key has the public key NIST states`(test: ACVP.KeyPair) throws {
        let key = try Ed25519.PrivateKey(rawRepresentation: hex(test.seed))
        #expect(key.publicKey.rawRepresentation == hex(test.publicKey))
    }
}
