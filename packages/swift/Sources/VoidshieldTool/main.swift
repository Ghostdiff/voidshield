import Foundation
import VoidshieldTransform

let args = CommandLine.arguments

guard args.count >= 3 else {
    print("Usage: voidshield-tool <input-dir> <output-dir> [--seed <seed>]")
    exit(1)
}

let inputDir = args[1]
let outputDir = args[2]

var seed = String(ProcessInfo.processInfo.processIdentifier) + String(Date().timeIntervalSince1970)
if let seedIdx = args.firstIndex(of: "--seed"), seedIdx + 1 < args.count {
    seed = args[seedIdx + 1]
}

let fm = FileManager.default
let transformer = Transformer(seed: seed)

func findSwiftFiles(in dir: String) -> [String] {
    guard let enumerator = fm.enumerator(atPath: dir) else { return [] }
    var files: [String] = []
    while let path = enumerator.nextObject() as? String {
        if path.hasSuffix(".swift") && !path.contains(".build/") && !path.contains("Tests/") {
            files.append(path)
        }
    }
    return files
}

let files = findSwiftFiles(in: inputDir)

for file in files {
    let inputPath = (inputDir as NSString).appendingPathComponent(file)
    let outputPath = (outputDir as NSString).appendingPathComponent(file)

    let outputParent = (outputPath as NSString).deletingLastPathComponent
    try fm.createDirectory(atPath: outputParent, withIntermediateDirectories: true)

    let source = try String(contentsOfFile: inputPath, encoding: .utf8)
    let transformed = transformer.transform(source: source, filename: file)
    try transformed.write(toFile: outputPath, atomically: true, encoding: .utf8)
}

print("Voidshield: protected \(files.count) Swift files")
