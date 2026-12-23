import PackagePlugin
import Foundation

@main
struct VoidshieldBuildPlugin: BuildToolPlugin {
    func createBuildCommands(context: PluginContext, target: Target) throws -> [Command] {
        guard target is SourceModuleTarget else { return [] }

        let tool = try context.tool(named: "VoidshieldTool")
        let inputDir = target.directory.string
        let outputDir = context.pluginWorkDirectory.appending("VoidshieldOutput").string

        return [
            .prebuildCommand(
                displayName: "Voidshield: protecting \(target.name)",
                executable: tool.path,
                arguments: [inputDir, outputDir],
                outputFilesDirectory: context.pluginWorkDirectory.appending("VoidshieldOutput")
            )
        ]
    }
}
