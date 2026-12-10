import Foundation

/// Apps launched from Finder or at login get a minimal `PATH`
/// (`/usr/bin:/bin:/usr/sbin:/sbin`), so CLIs installed with Homebrew, mise,
/// the Google Cloud SDK installer, etc. are not found. Ask the user's login
/// shell for its `PATH` once at startup, and add common install locations as a
/// fallback (ADR 0004).
enum ShellPath {
    /// Directories to append to `PATH` when looking up CLIs.
    static func resolve() -> [String] {
        var dirs = loginShellPath() ?? []
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let fallback = [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "\(home)/.local/bin",
            "\(home)/.local/share/mise/shims",
            "\(home)/google-cloud-sdk/bin",
            "\(home)/.cargo/bin",
        ]
        for dir in fallback where !dirs.contains(dir) {
            dirs.append(dir)
        }
        return dirs
    }

    private static let marker = "__AUTHMAN_PATH__"

    /// Runs `$SHELL -ilc` (interactive, so tools activated in `.zshrc` such as
    /// mise are included) and extracts `PATH` between markers, ignoring any
    /// other output from shell startup files. Gives up after 5 seconds.
    private static func loginShellPath() -> [String]? {
        let shell = ProcessInfo.processInfo.environment["SHELL"].flatMap { $0.isEmpty ? nil : $0 } ?? "/bin/zsh"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: shell)
        process.arguments = ["-ilc", "printf '\(marker)%s\(marker)' \"$PATH\""]
        process.currentDirectoryURL = FileManager.default.homeDirectoryForCurrentUser
        let stdout = Pipe()
        process.standardOutput = stdout
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            return nil
        }
        let deadline = Date().addingTimeInterval(5)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if process.isRunning {
            process.terminate()
            return nil
        }
        let data = stdout.fileHandleForReading.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return nil }
        let parts = text.components(separatedBy: marker)
        guard parts.count >= 3 else { return nil }
        return parts[1].split(separator: ":").map(String.init).filter { !$0.isEmpty }
    }
}
