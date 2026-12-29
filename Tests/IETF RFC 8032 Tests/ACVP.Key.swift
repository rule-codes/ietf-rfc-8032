extension ACVP.Key {

    static let checks: [ACVP.KeyCheck] = [
        ACVP.KeyCheck(
            id: 1,
            reason: "point not on curve",
            publicKey: "5BC0D8831F8D7FB200E32DAF36C54BF2808E69D40BD48BD915DF585B2696C166",
            valid: false
        ),
        ACVP.KeyCheck(
            id: 2,
            reason: "none",
            publicKey: "CF1BD87814E4113E9CAB4D5B95A4F85EA04BAC9EB70053023B1D201A85225072",
            valid: true
        ),
        ACVP.KeyCheck(
            id: 3,
            reason: "none",
            publicKey: "EB0E59A5D0EC784B3EFC7E5A86DFBD244789E5B384A652A43DC0968974E83571",
            valid: true
        ),
        ACVP.KeyCheck(
            id: 4,
            reason: "point not on curve",
            publicKey: "FBB4F7945F521A5CB169883477E9DFAFA14767FD4D973D8FD3667C46253F5943",
            valid: false
        ),
    ]

    static let pairs: [ACVP.KeyPair] = [
        ACVP.KeyPair(
            id: 1,
            seed: "19165F660A63D78678924F2685FC0E868CFF1C8969A1889E30705A425D7D9869",
            publicKey: "1B2D8A0851500FBEF13B18AE3E0A418D45BB803B1635012C906DDC96519C83F4"
        ),
        ACVP.KeyPair(
            id: 2,
            seed: "640CA510093F24625B8E43289D35B6DF0E7B34365344796EDD08AFB3D08CB874",
            publicKey: "9929129EF72FE01841D2DF2B75C80E8A5095EFD5758CAC6352731282832A5B7D"
        ),
        ACVP.KeyPair(
            id: 3,
            seed: "76564304E0BC04E32F65568894D01662C5FCB3AFCD77705A6447C767BBB5DEEA",
            publicKey: "EDEE7099AE2C4476CF78C9728E7A23E20DA651FEB2F2AF9734096A4DC7AB4CBF"
        ),
    ]
}
