extension IETF.RFC.`8032`.Ed25519.PrivateKey {

    struct Key: Sendable, BitwiseCopyable {
        var seed: InlineArray<32, UInt8>
        var scalar: InlineArray<32, UInt8>
        var prefix: InlineArray<32, UInt8>
    }
}
