public struct TransformPipeline {
    public var arithmeticObfuscation: Bool
    public var constantBlinding: Bool
    public var controlFlowDiversify: Bool
    public var deadCodeInsert: Bool
    public var stringEncrypt: Bool
    public var antiDebug: Bool

    public static let `default` = TransformPipeline(
        arithmeticObfuscation: true,
        constantBlinding: true,
        controlFlowDiversify: true,
        deadCodeInsert: true,
        stringEncrypt: true,
        antiDebug: true
    )

    public init(
        arithmeticObfuscation: Bool = true,
        constantBlinding: Bool = true,
        controlFlowDiversify: Bool = true,
        deadCodeInsert: Bool = true,
        stringEncrypt: Bool = true,
        antiDebug: Bool = true
    ) {
        self.arithmeticObfuscation = arithmeticObfuscation
        self.constantBlinding = constantBlinding
        self.controlFlowDiversify = controlFlowDiversify
        self.deadCodeInsert = deadCodeInsert
        self.stringEncrypt = stringEncrypt
        self.antiDebug = antiDebug
    }
}
