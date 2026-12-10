import AppKit

/// Terminal apps a login can be opened in (ADR 0005). Logins prompt for input
/// or show a device code, so they run in a terminal window the user can see,
/// never in the background.
enum TerminalApp: String, CaseIterable, Identifiable {
    case iTerm2 = "com.googlecode.iterm2"
    case terminal = "com.apple.Terminal"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .iTerm2: "iTerm2"
        case .terminal: "Terminal"
        }
    }

    var isInstalled: Bool {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: rawValue) != nil
    }

    private static let defaultsKey = "terminalApp"

    /// The user's choice, or iTerm2 when installed, or Terminal.
    static var preferred: TerminalApp {
        get {
            if let raw = UserDefaults.standard.string(forKey: defaultsKey),
               let app = TerminalApp(rawValue: raw), app.isInstalled {
                return app
            }
            return TerminalApp.iTerm2.isInstalled ? .iTerm2 : .terminal
        }
        set { UserDefaults.standard.set(newValue.rawValue, forKey: defaultsKey) }
    }

    /// Open a new window and type `command` into the user's shell there, so it
    /// runs with the user's own PATH. The shell exits when the command
    /// succeeds, which closes the window; on failure it stays open to show
    /// the error. `command` must come from authman-core's `loginCommand`,
    /// which quotes its arguments and accepts only remembered, validated targets.
    func open(command: String) throws {
        var error: NSDictionary?
        guard let script = NSAppleScript(source: source(for: Self.closingOnSuccess(command))) else {
            throw LaunchError(message: "Could not prepare the script for \(label).")
        }
        script.executeAndReturnError(&error)
        if let error {
            let number = error[NSAppleScript.errorNumber] as? Int
            if number == -1743 {
                throw LaunchError(message: "authman is not allowed to control \(label). Allow it in System Settings › Privacy & Security › Automation.")
            }
            let message = error[NSAppleScript.errorMessage] as? String ?? "unknown error"
            throw LaunchError(message: "Could not open \(label): \(message)")
        }
    }

    func source(for command: String) -> String {
        let quoted = Self.appleScriptString(command)
        switch self {
        case .iTerm2:
            return """
            tell application id "\(rawValue)"
                activate
                set w to (create window with default profile)
                tell current session of w to write text \(quoted)
            end tell
            """
        case .terminal:
            return """
            tell application id "\(rawValue)"
                activate
                do script \(quoted)
            end tell
            """
        }
    }

    static func closingOnSuccess(_ command: String) -> String {
        "\(command) && exit"
    }

    /// An AppleScript string literal. Line breaks are rejected upstream (the
    /// command is one line), and are escaped here as well.
    static func appleScriptString(_ s: String) -> String {
        let escaped = s
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "\\r")
        return "\"\(escaped)\""
    }
}

struct LaunchError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}
