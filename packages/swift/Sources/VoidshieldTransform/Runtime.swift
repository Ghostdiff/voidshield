import Foundation
#if canImport(CommonCrypto)
import CommonCrypto
#endif

// MARK: - VoidshieldRuntime

public class VoidshieldRuntime {
    private var keyChain: KeyChain
    private var tripwire: TripwireMonitor
    private var selector: VariantSelector
    public var onThreat: ((ThreatLevel, [String]) -> Void)?

    public init(masterSecret: Data, onThreat: ((ThreatLevel, [String]) -> Void)? = nil) {
        self.keyChain = KeyChain(masterSecret: masterSecret)
        self.tripwire = TripwireMonitor()
        self.selector = VariantSelector()
        self.onThreat = onThreat
    }

    public func check() -> ThreatReport {
        let report = tripwire.check()
        if report.level != .none {
            onThreat?(report.level, report.signals)
            if tripwire.shouldRotate() {
                keyChain.rotate()
                tripwire.reset()
            }
        }
        if keyChain.shouldRotate() {
            keyChain.rotate()
        }
        return report
    }

    public func currentKey() -> Data {
        return keyChain.currentKey()
    }

    public func selectVariant<T>(from variants: [T]) -> T {
        return selector.select(from: variants)
    }

    public func computeHash(_ data: Data) -> Data {
        return IntegrityChecker.hash(data)
    }

    public func verifyIntegrity(_ data: Data, expected: Data) -> Bool {
        return IntegrityChecker.verify(data, expected: expected)
    }
}

// MARK: - KeyChain

class KeyChain {
    private var masterSecret: Data
    private var slot: Int = 0
    private var key: Data

    init(masterSecret: Data) {
        self.masterSecret = masterSecret
        self.key = KeyChain.derive(master: masterSecret, slot: 0)
    }

    func currentKey() -> Data {
        return key
    }

    func rotate() {
        slot += 1
        key = KeyChain.derive(master: masterSecret, slot: slot)
    }

    func shouldRotate() -> Bool {
        if slot == 0 { return true }
        let minutes = Int(Date().timeIntervalSince1970 / 60)
        return minutes % 5 == 0
    }

    private static func derive(master: Data, slot: Int) -> Data {
        var input = master
        input.append("voidshield:slot:\(slot)".data(using: .utf8)!)
        return sha256(input)
    }

    private static func sha256(_ data: Data) -> Data {
        #if canImport(CommonCrypto)
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { buffer in
            _ = CC_SHA256(buffer.baseAddress, CC_LONG(data.count), &hash)
        }
        return Data(hash)
        #else
        // Fallback: simple hash
        var h: UInt64 = 0xcbf29ce484222325
        for byte in data {
            h ^= UInt64(byte)
            h = h &* 0x100000001b3
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        for i in 0..<8 { bytes[i] = UInt8((h >> (i * 8)) & 0xff) }
        return Data(bytes)
        #endif
    }
}

// MARK: - Threat Detection

public enum ThreatLevel: String {
    case none, low, medium, high
}

public struct ThreatReport {
    public let level: ThreatLevel
    public let signals: [String]
    public let timestamp: Date
}

class TripwireMonitor {
    private var escalationCount = 0

    func check() -> ThreatReport {
        var signals: [String] = []

        if detectTiming() { signals.append("timing_anomaly") }
        if detectDebugger() { signals.append("debugger_attached") }
        if detectJailbreak() { signals.append("jailbreak_detected") }
        if detectIntegrity() { signals.append("integrity_violation") }

        let level: ThreatLevel
        switch signals.count {
        case 0: level = .none
        case 1: level = .low
        case 2: level = .medium
        default: level = .high
        }

        if level != .none { escalationCount += 1 }

        return ThreatReport(level: level, signals: signals, timestamp: Date())
    }

    func shouldRotate() -> Bool { escalationCount >= 3 }
    func reset() { escalationCount = 0 }

    private func detectTiming() -> Bool {
        let start = CFAbsoluteTimeGetCurrent()
        var dummy: UInt64 = 0
        for i in 0..<1000 { dummy = dummy &+ UInt64(i) }
        _ = dummy
        let elapsed = (CFAbsoluteTimeGetCurrent() - start) * 1000
        return elapsed > 50
    }

    private func detectDebugger() -> Bool {
        #if os(macOS) || os(iOS)
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        let ret = sysctl(&mib, 4, &info, &size, nil, 0)
        if ret == 0 {
            return (info.kp_proc.p_flag & P_TRACED) != 0
        }
        #endif
        return false
    }

    private func detectJailbreak() -> Bool {
        #if os(iOS)
        let paths = ["/Applications/Cydia.app", "/usr/sbin/sshd", "/bin/bash", "/private/var/lib/apt"]
        return paths.contains { FileManager.default.fileExists(atPath: $0) }
        #else
        return false
        #endif
    }

    private func detectIntegrity() -> Bool {
        #if os(iOS) || os(macOS)
        if let handle = dlopen(nil, RTLD_NOW) {
            let sym = dlsym(handle, "frida_agent_main")
            dlclose(handle)
            return sym != nil
        }
        #endif
        return false
    }
}

// MARK: - Variant Selection

class VariantSelector {
    private var lastIndex: Int = -1
    private var useCounts: [Int: Int] = [:]

    func select<T>(from variants: [T]) -> T {
        precondition(!variants.isEmpty, "no variants available")
        if variants.count == 1 { return variants[0] }

        let candidates = (0..<variants.count).filter { $0 != lastIndex }
        let pool = candidates.isEmpty ? Array(0..<variants.count) : candidates

        let minUse = pool.map { useCounts[$0, default: 0] }.min() ?? 0
        let leastUsed = pool.filter { useCounts[$0, default: 0] == minUse }

        let chosen = leastUsed[Int.random(in: 0..<leastUsed.count)]
        lastIndex = chosen
        useCounts[chosen, default: 0] += 1

        return variants[chosen]
    }
}

// MARK: - Integrity

public enum IntegrityChecker {
    public static func hash(_ data: Data) -> Data {
        #if canImport(CommonCrypto)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { buffer in
            _ = CC_SHA256(buffer.baseAddress, CC_LONG(data.count), &digest)
        }
        return Data(digest)
        #else
        var h: UInt64 = 0xcbf29ce484222325
        for byte in data {
            h ^= UInt64(byte)
            h = h &* 0x100000001b3
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        for i in 0..<8 { bytes[i] = UInt8((h >> (i * 8)) & 0xff) }
        return Data(bytes)
        #endif
    }

    public static func verify(_ data: Data, expected: Data) -> Bool {
        let actual = hash(data)
        guard actual.count == expected.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<actual.count {
            diff |= actual[i] ^ expected[i]
        }
        return diff == 0
    }
}
