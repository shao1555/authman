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

    var loggedOut: [ProviderReport] {
        reports.filter { $0.status == .loggedOut }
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
        let reports = await Task.detached { client.status(verify: verify) }.value
        self.reports = reports
        lastUpdated = Date()
        if verify { busyMessage = nil }
    }

    /// The commands and files a logout would touch, for the confirmation.
    func plan(ids: [String]) async -> [LogoutPlan] {
        guard let client else { return [] }
        do {
            return try await Task.detached { try client.planLogout(ids: ids) }.value
        } catch {
            errorMessage = error.localizedDescription
            return []
        }
    }

    func logout(ids: [String], forceLocal: Bool) async {
        guard let client else { return }
        busyMessage = "Logging out…"
        errorMessage = nil
        do {
            lastResults = try await Task.detached { try client.logout(ids: ids, forceLocal: forceLocal) }.value
        } catch {
            errorMessage = error.localizedDescription
        }
        busyMessage = nil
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
