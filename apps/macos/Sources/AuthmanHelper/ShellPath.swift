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
    /// other output from shell startup files.
    ///
    /// Stdout is read while the shell runs, and reading stops as soon as the
    /// closing marker arrives or 5 seconds pass. It never waits for EOF: a
    /// background process started by a startup file can inherit stdout and
    /// keep the pipe open long after the shell exits.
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

        let collector = MarkerCollector(marker: marker)
        let reader = stdout.fileHandleForReading
        reader.readabilityHandler = { handle in
            let chunk = handle.availableData
            collector.append(chunk)  // empty chunk = EOF, also signals
        }
        defer {
            reader.readabilityHandler = nil
            try? reader.close()
            if process.isRunning { process.terminate() }
        }

        do {
            try process.run()
        } catch {
            return nil
        }
        guard collector.wait(timeout: 5), let path = collector.result else { return nil }
        return path.split(separator: ":").map(String.init).filter { !$0.isEmpty }
    }
}

/// Accumulates output until the text between two markers is complete (or
/// EOF), and wakes the waiting thread.
private final class MarkerCollector: @unchecked Sendable {
    private let marker: Data
    private let lock = NSLock()
    private let done = DispatchSemaphore(value: 0)
    private var buffer = Data()
    private var finished = false
    private var found: String?

    var result: String? {
        lock.lock()
        defer { lock.unlock() }
        return found
    }

    /// Shell startup output is not expected to be large; beyond this, give up.
    private static let limit = 1 << 20

    init(marker: String) {
        self.marker = Data(marker.utf8)
    }

    func append(_ chunk: Data) {
        lock.lock()
        defer { lock.unlock() }
        guard !finished else { return }
        buffer.append(chunk)
        if let start = buffer.range(of: marker),
           let end = buffer.range(of: marker, in: start.upperBound..<buffer.endIndex)
        {
            found = String(data: buffer[start.upperBound..<end.lowerBound], encoding: .utf8)
            finish()
        } else if chunk.isEmpty || buffer.count > Self.limit {
            finish()
        }
    }

    /// True if the collector finished (marker found or EOF) within `timeout`.
    func wait(timeout: TimeInterval) -> Bool {
        done.wait(timeout: .now() + timeout) == .success
    }

    private func finish() {
        finished = true
        buffer = Data()
        done.signal()
    }
}
