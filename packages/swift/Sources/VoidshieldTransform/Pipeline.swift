public struct TransformPipeline {
    public var arithmeticObfuscation: Bool
    public var constantBlinding: Bool
    public var controlFlowDiversify: Bool
    public var deadCodeInsert: Bool
    public var stringEncrypt: Bool
    public var antiDebug: Bool
    public var nopPadding: Bool
    public var keyRotation: Bool
    public var tripwire: Bool
    public var variantSelection: Bool
    public var integrityCheck: Bool

    public static let `default` = TransformPipeline(
        arithmeticObfuscation: true,
        constantBlinding: true,
        controlFlowDiversify: true,
        deadCodeInsert: true,
        stringEncrypt: true,
        antiDebug: true,
        nopPadding: true,
        keyRotation: true,
        tripwire: true,
        variantSelection: true,
        integrityCheck: true
    )

    public init(
        arithmeticObfuscation: Bool = true,
        constantBlinding: Bool = true,
        controlFlowDiversify: Bool = true,
        deadCodeInsert: Bool = true,
        stringEncrypt: Bool = true,
        antiDebug: Bool = true,
        nopPadding: Bool = true,
        keyRotation: Bool = true,
        tripwire: Bool = true,
        variantSelection: Bool = true,
        integrityCheck: Bool = true
    ) {
        self.arithmeticObfuscation = arithmeticObfuscation
        self.constantBlinding = constantBlinding
        self.controlFlowDiversify = controlFlowDiversify
        self.deadCodeInsert = deadCodeInsert
        self.stringEncrypt = stringEncrypt
        self.antiDebug = antiDebug
        self.nopPadding = nopPadding
        self.keyRotation = keyRotation
        self.tripwire = tripwire
        self.variantSelection = variantSelection
        self.integrityCheck = integrityCheck
    }
}
