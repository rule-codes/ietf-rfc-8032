import Testing

enum ACVP {

    static let repository = "https://github.com/usnistgov/ACVP-Server"
    static let commit = "3adf0837732eab0f801b387692b2db2166687208"
    static let licence = "the notice of NIST, the source, with a copy in Fixtures/ACVP LICENSE"

    struct Verification: Sendable, CustomTestStringConvertible {
        let id: Int
        let reason: String
        let message: String
        let publicKey: String
        let signature: String
        let valid: Bool

        var testDescription: String { "\(id): \(reason)" }
    }

    struct Signing: Sendable, CustomTestStringConvertible {
        let id: Int
        let message: String
        let seed: String
        let publicKey: String
        let signature: String

        var testDescription: String { "\(id)" }
    }

    struct KeyCheck: Sendable, CustomTestStringConvertible {
        let id: Int
        let reason: String
        let publicKey: String
        let valid: Bool

        var testDescription: String { "\(id): \(reason)" }
    }

    struct KeyPair: Sendable, CustomTestStringConvertible {
        let id: Int
        let seed: String
        let publicKey: String

        var testDescription: String { "\(id)" }
    }

    enum Signature {}

    enum Key {}
}
