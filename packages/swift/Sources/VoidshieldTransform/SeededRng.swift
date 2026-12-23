import Foundation

public struct SeededRng {
    private var state: UInt64

    public init(seed: Data) {
        var s: UInt64 = 0
        for i in 0..<min(seed.count, 8) {
            s |= UInt64(seed[i]) << (i * 8)
        }
        if s == 0 { s = 0x12345678ABCDEF01 }
        self.state = s
    }

    public init(seed: String) {
        let data = SHA256.hash(seed)
        self.init(seed: data)
    }

    public mutating func next() -> Double {
        state ^= state << 13
        state ^= state >> 7
        state ^= state << 17
        return Double(state) / Double(UInt64.max)
    }

    public mutating func nextInt(_ bound: Int) -> Int {
        return Int(next() * Double(bound)) % bound
    }

    public mutating func chance(_ probability: Double) -> Bool {
        return next() < probability
    }
}

enum SHA256 {
    static func hash(_ string: String) -> Data {
        let data = Data(string.utf8)
        return hash(data)
    }

    static func hash(_ data: Data) -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        // Simple hash for seeding — not cryptographic, just deterministic
        var h: UInt64 = 0xcbf29ce484222325
        for byte in data {
            h ^= UInt64(byte)
            h &*= 0x100000001b3
        }
        for i in 0..<4 {
            bytes[i] = UInt8((h >> (i * 8)) & 0xFF)
        }
        h ^= h >> 33
        h &*= 0xff51afd7ed558ccd
        for i in 4..<8 {
            bytes[i] = UInt8((h >> ((i - 4) * 8)) & 0xFF)
        }
        h ^= h >> 33
        h &*= 0xc4ceb9fe1a85ec53
        for i in 8..<16 {
            bytes[i] = UInt8((h >> ((i - 8) * 8)) & 0xFF)
        }
        h ^= h >> 33
        for i in 16..<24 {
            bytes[i] = UInt8((h >> ((i - 16) * 8)) & 0xFF)
        }
        for i in 24..<32 {
            bytes[i] = bytes[i - 24] ^ bytes[i - 16]
        }
        return Data(bytes)
    }
}
