import IETF_RFC_7748

extension IETF.RFC.`7748`.Curve25519.Field {

    static let d = -Self(121_665) * Self(121_666).inverse

    static let d2 = d + d

    static let sqrtM1 = Self(2).root.squared * Self(2)
}
