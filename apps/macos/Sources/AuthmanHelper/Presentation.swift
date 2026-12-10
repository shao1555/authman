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
    /// `authman logout --dry-run`).
    static func logout(plans: [LogoutPlan]) -> Bool {
        let alert = NSAlert()
        alert.messageText = plans.count == 1 ? "Log out of \(plans[0].name)?" : "Log out of \(plans.count) providers?"
        var lines: [String] = []
        for plan in plans {
            if let blocked = plan.blocked {
                lines.append("\(plan.id): \(blocked)")
            } else {
                lines.append(contentsOf: plan.commands.map { "$ \($0.display)" })
            }
        }
        alert.informativeText = "These commands will run:\n\n" + lines.joined(separator: "\n")
        alert.addButton(withTitle: "Log Out")
        alert.addButton(withTitle: "Cancel")
        return run(alert) == .alertFirstButtonReturn
    }

    /// Offered when a session remains after the official command.
    static func forceLocal(plans: [LogoutPlan]) -> Bool {
        let files = plans.flatMap(\.localFiles)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "A session remains. Delete its token files?"
        alert.informativeText = files.isEmpty
            ? "There are no token files authman can delete for these providers."
            : "These files will be deleted (configuration files are never touched):\n\n" + files.joined(separator: "\n")
        if !files.isEmpty {
            alert.addButton(withTitle: "Delete Token Files")
        }
        alert.addButton(withTitle: "Cancel")
        return !files.isEmpty && run(alert) == .alertFirstButtonReturn
    }

    private static func run(_ alert: NSAlert) -> NSApplication.ModalResponse {
        NSApp.activate()
        return alert.runModal()
    }
}
