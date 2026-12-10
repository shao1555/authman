import AppKit
import SwiftUI

extension Status {
    var label: String {
        switch self {
        case .active: "Active"
        case .expired: "Expired"
        case .loggedOut: "Logged out"
        case .notInstalled: "Not installed"
        case .unknown: "Unknown"
        }
    }

    /// An active session is what this app warns about, so it is the loud color.
    var color: Color {
        switch self {
        case .active: .orange
        case .expired: .yellow
        case .loggedOut, .notInstalled: .secondary
        case .unknown: .red
        }
    }
}

extension LogoutPlan {
    /// Something can run now, or with `--force-local` (files are listed only
    /// while a session remains).
    var isActionable: Bool {
        blocked == nil ? !commands.isEmpty : !localFiles.isEmpty
    }
}

extension Session {
    /// "alice@example.com · Prod", or whichever parts exist.
    var summary: String {
        [account, scope].compactMap { $0 }.joined(separator: " · ")
    }
}

@MainActor
enum Format {
    private static let relative: RelativeDateTimeFormatter = {
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .short
        return f
    }()

    static func relative(_ date: Date, to now: Date = Date()) -> String {
        relative.localizedString(for: date, relativeTo: now)
    }
}

/// Confirmation dialogs. NSAlert rather than SwiftUI dialogs, which do not
/// attach reliably to a MenuBarExtra window.
@MainActor
enum Confirm {
    /// Lists the official commands that will run (the same plan as
    /// `authman logout --dry-run`), and, separately, each displayed provider
    /// authman cannot act on with its reason.
    static func logout(plans: [LogoutPlan], notHandled: [LogoutPlan]) -> Bool {
        let runnable = plans.filter(\.isActionable)
        let alert = NSAlert()
        alert.messageText = runnable.count == 1
            ? "Log out of \(runnable[0].name)?" : "Log out of \(runnable.count) providers?"
        var text = ""
        let commands = runnable.filter { $0.blocked == nil }.flatMap(\.commands).map { "$ \($0.display)" }
        if !commands.isEmpty {
            text += "These commands will run:\n\n" + commands.joined(separator: "\n")
        }
        let blocked = runnable.filter { $0.blocked != nil }
        if !blocked.isEmpty {
            text += (text.isEmpty ? "" : "\n\n") + "Nothing will run for these yet:\n\n" + reasons(blocked)
        }
        let skipped = plans.filter { !$0.isActionable } + notHandled
        if !skipped.isEmpty {
            text += "\n\nauthman cannot log out of these:\n\n" + reasons(skipped)
        }
        alert.informativeText = text
        alert.addButton(withTitle: "Log Out")
        alert.addButton(withTitle: "Cancel")
        return run(alert) == .alertFirstButtonReturn
    }

    /// Offered when a session remains after the official command. The
    /// official commands run once more before the files are deleted.
    static func forceLocal(plans: [LogoutPlan]) -> Bool {
        let files = plans.flatMap(\.localFiles)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "A session remains. Delete its token files?"
        guard !files.isEmpty else {
            alert.informativeText = "There are no token files authman can delete for these providers."
            alert.addButton(withTitle: "OK")
            _ = run(alert)
            return false
        }
        let commands = plans.filter { $0.blocked == nil }.flatMap(\.commands).map { "$ \($0.display)" }
        var text = ""
        if !commands.isEmpty {
            text += "These commands will run again:\n\n" + commands.joined(separator: "\n") + "\n\n"
        }
        text += "Then, if a session still remains, these files will be deleted "
            + "(configuration files are never touched):\n\n" + files.joined(separator: "\n")
        alert.informativeText = text
        alert.addButton(withTitle: "Delete Token Files")
        alert.addButton(withTitle: "Cancel")
        return run(alert) == .alertFirstButtonReturn
    }

    /// Nothing authman can run or delete. Shows each provider's actual
    /// reason from authman-core: no session in local files (e.g. a login only
    /// Verify sees, from an environment variable), the CLI missing from PATH,
    /// or a status that could not be determined.
    static func nothingToDo(plans: [LogoutPlan]) {
        let alert = NSAlert()
        alert.messageText = plans.count == 1
            ? "authman cannot log out of \(plans[0].name)" : "authman cannot log out of these providers"
        alert.informativeText = reasons(plans)
        alert.addButton(withTitle: "OK")
        _ = run(alert)
    }

    /// "Name: reason" per plan.
    private static func reasons(_ plans: [LogoutPlan]) -> String {
        plans.map { "\($0.name): \($0.blocked ?? "nothing to run")" }.joined(separator: "\n\n")
    }

    private static func run(_ alert: NSAlert) -> NSApplication.ModalResponse {
        NSApp.activate()
        return alert.runModal()
    }
}
