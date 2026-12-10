import Foundation
import Observation
import ServiceManagement

/// State of the menu bar app. All calls into authman-core block, so they run
/// off the main actor.
@MainActor
@Observable
final class AppModel {
    private(set) var reports: [ProviderReport] = []
    private(set) var lastUpdated: Date?
    private(set) var busyMessage: String?
    private(set) var lastResults: [LogoutResult] = []
    private(set) var errorMessage: String?
    /// Providers authman has seen logged in (ADR 0005).
    private(set) var knownLogins: [KnownLogin] = []
    /// Why that list could not be read or updated. Shown in the menu, so a
    /// login is never silently left unremembered.
    private(set) var historyError: String?
    var terminal: TerminalApp = TerminalApp.preferred {
        didSet { TerminalApp.preferred = terminal }
    }

    private var client: AuthmanClient?
    private var timer: Timer?

    /// Passive detection only reads local files, so refreshing often is cheap.
    static let refreshInterval: TimeInterval = 60

    init() {
        Task { await start() }
    }

    // MARK: - Derived state

    /// Providers with something to log out of, shown at the top.
    var withSessions: [ProviderReport] {
        reports.filter { $0.status == .active || $0.status == .expired || $0.status == .unknown }
    }

    /// Seen before, installed, and not active now: offered for login again.
    var loginCandidates: [KnownLogin] {
        knownLogins.filter { known in
            guard let report = reports.first(where: { $0.id == known.id }) else { return false }
            return report.installed && report.status != .active && report.status != .unknown
        }
    }

    /// Logged out and never seen logged in, so no login is offered.
    var loggedOut: [ProviderReport] {
        let offered = Set(loginCandidates.map(\.id))
        return reports.filter { $0.status == .loggedOut && !offered.contains($0.id) }
    }

    var activeCount: Int {
        reports.filter { $0.status == .active }.count
    }

    var isBusy: Bool { busyMessage != nil }

    // MARK: - Actions

    private func start() async {
        busyMessage = "Starting…"
        let extraPath = await Task.detached { ShellPath.resolve() }.value
        client = await Task.detached { AuthmanClient(extraPath: extraPath) }.value
        busyMessage = nil
        await refresh()
        timer = Timer.scheduledTimer(withTimeInterval: Self.refreshInterval, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, !self.isBusy else { return }
                await self.refresh()
            }
        }
    }

    /// Passive detection, or the official status commands with `verify`.
    func refresh(verify: Bool = false) async {
        guard let client else { return }
        if verify { busyMessage = "Verifying with each CLI…" }
        // `status` also records the logins it sees and returns the list.
        let snapshot = await Task.detached { client.status(verify: verify) }.value
        reports = snapshot.reports
        knownLogins = snapshot.knownLogins
        historyError = snapshot.historyError
        lastUpdated = Date()
        if verify { busyMessage = nil }
    }

    /// Plan a logout. The returned request holds the plan inside Rust; show
    /// its `plans()` to the user and pass the same request to `execute`, so
    /// exactly what was confirmed runs.
    func prepare(ids: [String]) async -> LogoutRequest? {
        guard let client else { return nil }
        do {
            return try await Task.detached { try client.prepareLogout(ids: ids) }.value
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    func execute(_ request: LogoutRequest, forceLocal: Bool) async {
        guard let client else { return }
        busyMessage = "Logging out…"
        errorMessage = nil
        lastResults = await Task.detached { client.executeLogout(request: request, forceLocal: forceLocal) }.value
        busyMessage = nil
        await refresh()
    }

    // MARK: - Login (ADR 0005)

    /// Open the official login command in the chosen terminal. authman-core
    /// builds the command and accepts only remembered targets.
    func login(id: String, target: String?) async {
        guard let client else { return }
        errorMessage = nil
        do {
            let command = try await Task.detached { try client.loginCommand(id: id, target: target) }.value
            try terminal.open(command: command)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Remove a target, or the whole provider when `target` is nil, from the list.
    func forget(id: String, target: String?) async {
        guard let client else { return }
        do {
            try await Task.detached { try client.forgetLogin(id: id, target: target) }.value
        } catch {
            errorMessage = error.localizedDescription
        }
        await refresh()
    }

    func clearResults() {
        lastResults = []
        errorMessage = nil
    }

    // MARK: - Launch at login

    private(set) var launchAtLogin = SMAppService.mainApp.status == .enabled

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            errorMessage = "Launch at login: \(error.localizedDescription)"
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }
}
