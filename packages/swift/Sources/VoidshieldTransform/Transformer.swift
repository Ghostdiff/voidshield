import Foundation

public struct Transformer {
    public let seed: String
    public let pipeline: TransformPipeline

    public init(seed: String, pipeline: TransformPipeline = .default) {
        self.seed = seed
        self.pipeline = pipeline
    }

    public func transform(source: String, filename: String) -> String {
        let fileSeed = seed + ":" + filename
        var rng = SeededRng(seed: fileSeed)
        var result = source

        if pipeline.constantBlinding {
            result = blindConstants(result, rng: &rng)
        }
        if pipeline.stringEncrypt {
            result = encryptStrings(result, rng: &rng)
        }
        if pipeline.arithmeticObfuscation {
            result = obfuscateArithmetic(result, rng: &rng)
        }
        if pipeline.deadCodeInsert {
            result = insertDeadCode(result, rng: &rng)
        }
        if pipeline.controlFlowDiversify {
            result = diversifyControlFlow(result, rng: &rng)
        }
        if pipeline.antiDebug {
            result = injectAntiDebug(result, rng: &rng)
        }
        if pipeline.nopPadding {
            result = insertNopPadding(result, rng: &rng)
        }

        return result
    }
}

// MARK: - Constant Blinding

func blindConstants(_ source: String, rng: inout SeededRng) -> String {
    // Match standalone integer literals (not in strings, not hex/binary)
    // Pattern: word boundary, digits, word boundary — but not part of identifiers
    let pattern = #"(?<=[\s=\(,+\-*/\[:{])(\d+)(?=[\s\),;+\-*/\]}\n:])"#
    guard let regex = try? NSRegularExpression(pattern: pattern) else { return source }

    var result = source
    let nsSource = source as NSString
    let matches = regex.matches(in: source, range: NSRange(location: 0, length: nsSource.length))

    // Process in reverse to preserve offsets
    for match in matches.reversed() {
        let range = match.range(at: 1)
        let valueStr = nsSource.substring(with: range)
        guard let value = Int(valueStr), abs(value) > 1, abs(value) < 1_000_000 else { continue }
        guard rng.chance(0.5) else { continue }

        // Skip if inside a string literal
        let prefix = nsSource.substring(to: range.location)
        let quoteCount = prefix.filter { $0 == "\"" }.count
        if quoteCount % 2 != 0 { continue }

        let mask = rng.nextInt(254) + 1
        let blinded = value ^ mask
        let replacement = "(\(blinded) ^ \(mask))"

        let swiftRange = Range(range, in: result)!
        result.replaceSubrange(swiftRange, with: replacement)
    }

    return result
}

// MARK: - String Encryption

func encryptStrings(_ source: String, rng: inout SeededRng) -> String {
    let pattern = #""([^"\\]*(?:\\.[^"\\]*)*)""#
    guard let regex = try? NSRegularExpression(pattern: pattern) else { return source }

    var result = source
    let nsSource = source as NSString
    let matches = regex.matches(in: source, range: NSRange(location: 0, length: nsSource.length))

    for match in matches.reversed() {
        let fullRange = match.range(at: 0)
        let contentRange = match.range(at: 1)
        let content = nsSource.substring(with: contentRange)

        guard !content.isEmpty, content.count < 200 else { continue }
        guard !content.contains("\\(") else { continue } // skip interpolated strings
        guard rng.chance(0.4) else { continue }

        let key = UInt8(rng.nextInt(254) + 1)
        let bytes = Array(content.utf8)
        let encrypted = bytes.map { $0 ^ key }
        let byteList = encrypted.map { String($0) }.joined(separator: ",")

        let replacement = "String(bytes: [\(byteList)].map { $0 ^ \(key) }, encoding: .utf8)!"

        let swiftRange = Range(fullRange, in: result)!
        result.replaceSubrange(swiftRange, with: replacement)
    }

    return result
}

// MARK: - Arithmetic Obfuscation

func obfuscateArithmetic(_ source: String, rng: inout SeededRng) -> String {
    var result = source

    // x * 2 → x << 1, x * 4 → x << 2, x * 8 → x << 3
    let mulPattern = #"(\w+)\s*\*\s*(2|4|8|16|32|64)\b"#
    if let regex = try? NSRegularExpression(pattern: mulPattern) {
        let nsResult = result as NSString
        let matches = regex.matches(in: result, range: NSRange(location: 0, length: nsResult.length))

        for match in matches.reversed() {
            guard rng.chance(0.5) else { continue }
            let varName = nsResult.substring(with: match.range(at: 1))
            let mulStr = nsResult.substring(with: match.range(at: 2))
            guard let mulVal = Int(mulStr) else { continue }
            let shift = mulVal.trailingZeroBitCount
            let replacement = "\(varName) << \(shift)"
            let swiftRange = Range(match.range(at: 0), in: result)!
            result.replaceSubrange(swiftRange, with: replacement)
        }
    }

    // x / 2 → x >> 1 (integer division)
    let divPattern = #"(\w+)\s*/\s*(2|4|8|16|32|64)\b"#
    if let regex = try? NSRegularExpression(pattern: divPattern) {
        let nsResult = result as NSString
        let matches = regex.matches(in: result, range: NSRange(location: 0, length: nsResult.length))

        for match in matches.reversed() {
            guard rng.chance(0.3) else { continue }
            let varName = nsResult.substring(with: match.range(at: 1))
            let divStr = nsResult.substring(with: match.range(at: 2))
            guard let divVal = Int(divStr) else { continue }
            let shift = divVal.trailingZeroBitCount
            let replacement = "\(varName) >> \(shift)"
            let swiftRange = Range(match.range(at: 0), in: result)!
            result.replaceSubrange(swiftRange, with: replacement)
        }
    }

    return result
}

// MARK: - Dead Code Insertion

func insertDeadCode(_ source: String, rng: inout SeededRng) -> String {
    // Insert junk variables after function opening braces
    let pattern = #"(func\s+\w+[^{]*\{)"#
    guard let regex = try? NSRegularExpression(pattern: pattern) else { return source }

    var result = source
    let nsSource = result as NSString
    let matches = regex.matches(in: result, range: NSRange(location: 0, length: nsSource.length))

    for match in matches.reversed() {
        guard rng.chance(0.4) else { continue }
        let range = match.range(at: 0)
        let funcHeader = nsSource.substring(with: range)
        let varName = "_vs\(abs(rng.nextInt(99999)))"
        let value = rng.nextInt(1000)
        let junk = "\n        let \(varName) = \(value); _ = \(varName)"
        let replacement = funcHeader + junk
        let swiftRange = Range(range, in: result)!
        result.replaceSubrange(swiftRange, with: replacement)
    }

    return result
}

// MARK: - Control Flow Diversification

func diversifyControlFlow(_ source: String, rng: inout SeededRng) -> String {
    var result = source

    // Replace `if condition {` with `if !(!(condition)) {`
    let pattern = #"if\s+([^{]+)\{"#
    if let regex = try? NSRegularExpression(pattern: pattern) {
        let nsResult = result as NSString
        let matches = regex.matches(in: result, range: NSRange(location: 0, length: nsResult.length))

        for match in matches.reversed() {
            guard rng.chance(0.3) else { continue }
            let condRange = match.range(at: 1)
            let condition = nsResult.substring(with: condRange).trimmingCharacters(in: .whitespaces)

            // Skip complex conditions (let bindings, multiple conditions)
            guard !condition.contains("let "), !condition.contains(",") else { continue }

            let obfuscated = "!(!((\(condition)))) "
            let swiftRange = Range(condRange, in: result)!
            result.replaceSubrange(swiftRange, with: obfuscated)
        }
    }

    return result
}

// MARK: - Anti-Debug Injection

func injectAntiDebug(_ source: String, rng: inout SeededRng) -> String {
    // Add anti-debug check at the top of files that contain class/struct definitions
    guard source.contains("class ") || source.contains("struct ") else { return source }
    guard rng.chance(0.3) else { return source }

    let antiDebug = """

    #if !DEBUG
    private enum _VoidshieldCheck {
        static let _: Void = {
            var info = kinfo_proc()
            var size = MemoryLayout<kinfo_proc>.size
            var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
            sysctl(&mib, 4, &info, &size, nil, 0)
            if (info.kp_proc.p_flag & P_TRACED) != 0 {
                fatalError()
            }
        }()
    }
    #endif

    """

    // Insert after import statements
    if let lastImportRange = source.range(of: #"import \w+\n"#, options: .regularExpression, range: source.startIndex..<source.endIndex) {
        var result = source
        result.insert(contentsOf: antiDebug, at: lastImportRange.upperBound)
        return result
    }

    return source
}

// MARK: - NOP Padding

func insertNopPadding(_ source: String, rng: inout SeededRng) -> String {
    let lines = source.components(separatedBy: "\n")
    var result: [String] = []

    for line in lines {
        result.append(line)
        if line.hasSuffix(";") || line.hasSuffix("{") || line.hasSuffix("}") {
            if rng.chance(0.12) {
                let varName = "_nop\(abs(rng.nextInt(99999)))"
                result.append("        let \(varName): Void = ()")
            }
        }
    }

    return result.joined(separator: "\n")
}
