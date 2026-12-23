import XCTest
@testable import VoidshieldTransform

final class TransformTests: XCTestCase {

    func testTransformProducesOutput() {
        let transformer = Transformer(seed: "test-seed")
        let source = """
        func add(_ a: Int, _ b: Int) -> Int {
            return a + b
        }
        """
        let result = transformer.transform(source: source, filename: "test.swift")
        XCTAssertFalse(result.isEmpty)
        XCTAssertTrue(result.contains("func"))
    }

    func testSameSeedSameOutput() {
        let t1 = Transformer(seed: "fixed-seed")
        let t2 = Transformer(seed: "fixed-seed")
        let source = """
        func multiply(_ x: Int) -> Int {
            let factor = 42
            return factor * x
        }
        """
        let r1 = t1.transform(source: source, filename: "test.swift")
        let r2 = t2.transform(source: source, filename: "test.swift")
        XCTAssertEqual(r1, r2)
    }

    func testDifferentSeedsDifferentOutput() {
        let t1 = Transformer(seed: "seed-alpha")
        let t2 = Transformer(seed: "seed-beta")
        let source = """
        func calculate(_ x: Int) -> Int {
            let base = 100
            let factor = 42
            return base + factor
        }
        """
        let r1 = t1.transform(source: source, filename: "test.swift")
        let r2 = t2.transform(source: source, filename: "test.swift")
        XCTAssertNotEqual(r1, r2)
    }

    func testConstantBlinding() {
        let pipeline = TransformPipeline(
            arithmeticObfuscation: false,
            constantBlinding: true,
            controlFlowDiversify: false,
            deadCodeInsert: false,
            stringEncrypt: false,
            antiDebug: false
        )
        var foundXor = false
        for i in 0..<10 {
            let transformer = Transformer(seed: "blind-\(i)", pipeline: pipeline)
            let source = """
            func getValue() -> Int {
                let x = 42
                return x
            }
            """
            let result = transformer.transform(source: source, filename: "test.swift")
            if result.contains("^") {
                foundXor = true
                break
            }
        }
        XCTAssertTrue(foundXor, "Should contain XOR for constant blinding")
    }

    func testStringEncryption() {
        let pipeline = TransformPipeline(
            arithmeticObfuscation: false,
            constantBlinding: false,
            controlFlowDiversify: false,
            deadCodeInsert: false,
            stringEncrypt: true,
            antiDebug: false
        )
        var foundEncrypted = false
        for i in 0..<10 {
            let transformer = Transformer(seed: "str-\(i)", pipeline: pipeline)
            let source = """
            func greet() -> String {
                return "hello world"
            }
            """
            let result = transformer.transform(source: source, filename: "test.swift")
            if result.contains("bytes:") && result.contains(".map") {
                foundEncrypted = true
                break
            }
        }
        XCTAssertTrue(foundEncrypted, "Should encrypt string literals")
    }

    func testDeadCodeInsertion() {
        let pipeline = TransformPipeline(
            arithmeticObfuscation: false,
            constantBlinding: false,
            controlFlowDiversify: false,
            deadCodeInsert: true,
            stringEncrypt: false,
            antiDebug: false
        )
        var found = false
        for i in 0..<10 {
            let transformer = Transformer(seed: "dead-\(i)", pipeline: pipeline)
            let source = """
            func doWork() -> Int {
                return 1
            }
            """
            let result = transformer.transform(source: source, filename: "test.swift")
            if result.contains("_vs") {
                found = true
                break
            }
        }
        XCTAssertTrue(found, "Should insert dead code variables")
    }

    func testArithmeticObfuscation() {
        let pipeline = TransformPipeline(
            arithmeticObfuscation: true,
            constantBlinding: false,
            controlFlowDiversify: false,
            deadCodeInsert: false,
            stringEncrypt: false,
            antiDebug: false
        )
        var foundShift = false
        for i in 0..<10 {
            let transformer = Transformer(seed: "arith-\(i)", pipeline: pipeline)
            let source = """
            func double(_ x: Int) -> Int {
                return x * 2
            }
            """
            let result = transformer.transform(source: source, filename: "test.swift")
            if result.contains("<<") {
                foundShift = true
                break
            }
        }
        XCTAssertTrue(foundShift, "Should replace * 2 with << 1")
    }

    func testControlFlowDiversification() {
        let pipeline = TransformPipeline(
            arithmeticObfuscation: false,
            constantBlinding: false,
            controlFlowDiversify: true,
            deadCodeInsert: false,
            stringEncrypt: false,
            antiDebug: false
        )
        var found = false
        for i in 0..<20 {
            let transformer = Transformer(seed: "cf-\(i)", pipeline: pipeline)
            let source = """
            func check(_ x: Int) -> Bool {
                if x > 0 {
                    return true
                }
                return false
            }
            """
            let result = transformer.transform(source: source, filename: "test.swift")
            if result.contains("!(") {
                found = true
                break
            }
        }
        XCTAssertTrue(found, "Should use double negation for control flow")
    }

    func testAntiDebugInjection() {
        let pipeline = TransformPipeline(
            arithmeticObfuscation: false,
            constantBlinding: false,
            controlFlowDiversify: false,
            deadCodeInsert: false,
            stringEncrypt: false,
            antiDebug: true
        )
        var found = false
        for i in 0..<10 {
            let transformer = Transformer(seed: "debug-\(i)", pipeline: pipeline)
            let source = """
            import Foundation

            class MyApp {
                func start() {}
            }
            """
            let result = transformer.transform(source: source, filename: "test.swift")
            if result.contains("P_TRACED") || result.contains("_VoidshieldCheck") {
                found = true
                break
            }
        }
        XCTAssertTrue(found, "Should inject anti-debug check")
    }

    func testPreservesStructure() {
        let transformer = Transformer(seed: "structure")
        let source = """
        import Foundation

        class MyClass {
            var value: Int = 0

            func increment() {
                value += 1
            }

            func getValue() -> Int {
                return value
            }
        }
        """
        let result = transformer.transform(source: source, filename: "test.swift")
        XCTAssertTrue(result.contains("class MyClass"))
        XCTAssertTrue(result.contains("func increment"))
        XCTAssertTrue(result.contains("func getValue"))
        XCTAssertTrue(result.contains("var value"))
    }

    // MARK: - SeededRng Tests

    func testRngDeterministic() {
        var rng1 = SeededRng(seed: "test")
        var rng2 = SeededRng(seed: "test")
        for _ in 0..<100 {
            XCTAssertEqual(rng1.next(), rng2.next())
        }
    }

    func testRngBounds() {
        var rng = SeededRng(seed: "bounds")
        for _ in 0..<1000 {
            let v = rng.nextInt(10)
            XCTAssertTrue(v >= 0 && v < 10, "Value \(v) out of bounds")
        }
    }

    func testRngDifferentSeeds() {
        var rng1 = SeededRng(seed: "seed-a")
        var rng2 = SeededRng(seed: "seed-b")
        var diffs = 0
        for _ in 0..<20 {
            if rng1.next() != rng2.next() { diffs += 1 }
        }
        XCTAssertGreaterThan(diffs, 10)
    }
}
