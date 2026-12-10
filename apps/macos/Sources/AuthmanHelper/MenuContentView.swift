import AppKit
import SwiftUI

struct MenuContentView: View {
    @Bindable var model: AppModel
    @State private var showLoggedOut = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            header
            Divider()
            if model.reports.isEmpty {
                Text(model.busyMessage ?? "Loading…")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 12)
            } else {
                sessions
                loggedOutSection
            }
            results
            Divider()
            footer
        }
        .padding(12)
        .frame(width: 380)
        .task { await model.refresh() }
    }

    private var header: some View {
        HStack {
            Text("authman").font(.headline)
            Spacer()
            if let busy = model.busyMessage {
                ProgressView().controlSize(.small)
                Text(busy).font(.caption).foregroundStyle(.secondary)
            } else if let updated = model.lastUpdated {
                Text("Updated \(Format.relative(updated))").font(.caption).foregroundStyle(.secondary)
            }
            Button {
                Task { await model.refresh() }
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.borderless)
            .help("Refresh (reads local files only)")
            .disabled(model.isBusy)
        }
    }

    @ViewBuilder
    private var sessions: some View {
        if model.withSessions.isEmpty {
            Label("No login sessions", systemImage: "checkmark.seal")
                .foregroundStyle(.secondary)
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(model.withSessions, id: \.id) { report in
                        ProviderRow(report: report, disabled: model.isBusy) {
                            logout([report.id])
                        }
                    }
                }
            }
            .frame(maxHeight: 360)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private var loggedOutSection: some View {
        if let historyError = model.historyError {
            Label("Logins are not being remembered: \(historyError)", systemImage: "exclamationmark.triangle")
                .font(.caption)
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
        }
        if !model.loginCandidates.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("Log in again").font(.caption.bold()).foregroundStyle(.secondary)
                ForEach(model.loginCandidates, id: \.id) { known in
                    LoginRow(known: known, disabled: model.isBusy) { target in
                        Task { await model.login(id: known.id, target: target) }
                    } onForget: { target in
                        Task { await model.forget(id: known.id, target: target) }
                    }
                }
            }
        }
        if !model.loggedOut.isEmpty {
            DisclosureGroup(isExpanded: $showLoggedOut) {
                Text(model.loggedOut.map(\.id).joined(separator: ", "))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } label: {
                Text("Logged out (\(model.loggedOut.count))").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var results: some View {
        if let error = model.errorMessage {
            Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.red).font(.caption)
        }
        if !model.lastResults.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text("Last logout").font(.caption.bold())
                    Spacer()
                    Button("Clear") { model.clearResults() }.buttonStyle(.borderless).font(.caption)
                }
                ForEach(model.lastResults, id: \.id) { r in
                    HStack(spacing: 4) {
                        Image(systemName: r.success ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                            .foregroundStyle(r.success ? .green : .orange)
                        Text("\(r.id) → \(r.remaining.label)")
                        if let skipped = r.skipped {
                            Text("nothing done").foregroundStyle(.secondary).help(skipped)
                        } else if let failed = r.steps.first(where: { !$0.success }) {
                            Text(failed.error ?? failed.exitCode.map { "exit \($0)" } ?? "failed")
                                .foregroundStyle(.secondary)
                        }
                    }
                    .font(.caption)
                }
            }
        }
    }

    private var footer: some View {
        HStack {
            Button("Log Out All…") {
                logout([])
            }
            .disabled(model.isBusy || model.withSessions.isEmpty)
            Button("Verify") {
                Task { await model.refresh(verify: true) }
            }
            .help("Run each CLI's official status command (slower, uses the network)")
            .disabled(model.isBusy)
            Spacer()
            Menu {
                Picker("Open Logins In", selection: $model.terminal) {
                    ForEach(TerminalApp.allCases.filter(\.isInstalled)) { app in
                        Text(app.label).tag(app)
                    }
                }
                Toggle("Launch at Login", isOn: Binding(
                    get: { model.launchAtLogin },
                    set: { model.setLaunchAtLogin($0) }
                ))
                Divider()
                Button("Quit authman") { NSApp.terminate(nil) }
            } label: {
                Image(systemName: "gearshape")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
        }
    }

    /// Confirm with the planned commands, log out, and offer `--force-local`
    /// if a session remains. `ids` empty means every provider with a session.
    /// Each confirmation shows a plan held in a `LogoutRequest`, and exactly
    /// that request runs: nothing signed in after the dialog opened is added.
    private func logout(_ ids: [String]) {
        Task {
            guard let request = await model.prepare(ids: ids) else { return }
            let plans = request.plans()
            // Bulk planning covers only sessions in local files. Providers shown
            // in the menu but missing from the plan (e.g. a login only Verify
            // sees) are planned by id just to get authman-core's reason; that
            // request is never executed.
            let planned = Set(plans.map(\.id))
            let missing = ids.isEmpty ? model.withSessions.map(\.id).filter { !planned.contains($0) } : []
            let notHandled = missing.isEmpty ? [] : (await model.prepare(ids: missing)?.plans() ?? [])

            guard plans.contains(where: \.isActionable) else {
                if !plans.isEmpty || !notHandled.isEmpty {
                    Confirm.nothingToDo(plans: plans + notHandled)
                }
                return
            }
            guard Confirm.logout(plans: plans, notHandled: notHandled) else { return }
            await model.execute(request, forceLocal: false)

            let remaining = model.lastResults.filter { $0.remaining == .active || $0.remaining == .expired }.map(\.id)
            guard !remaining.isEmpty, let retry = await model.prepare(ids: remaining) else { return }
            if Confirm.forceLocal(plans: retry.plans()) {
                await model.execute(retry, forceLocal: true)
            }
        }
    }
}

struct ProviderRow: View {
    let report: ProviderReport
    let disabled: Bool
    let onLogout: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Circle().fill(report.status.color).frame(width: 8, height: 8).padding(.top, 5)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(report.name).font(.body.weight(.medium))
                    Text(report.status.label).font(.caption).foregroundStyle(report.status.color)
                    if let verified = report.verified {
                        Image(systemName: verified ? "checkmark.seal.fill" : "xmark.seal")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .help(verified ? "Confirmed by the CLI" : "The CLI reports no valid login")
                    }
                }
                ForEach(Array(report.sessions.enumerated()), id: \.offset) { _, session in
                    HStack(spacing: 4) {
                        Text(session.summary.isEmpty ? "session" : session.summary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        if let expires = session.expiresAt {
                            Text(session.expired ? "expired \(Format.relative(expires))" : "expires \(Format.relative(expires))")
                                .foregroundStyle(session.expired ? .secondary : .primary)
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(session.expired ? .secondary : .primary)
                }
                if let reason = report.reason {
                    Text(reason).font(.caption).foregroundStyle(.red)
                }
                ForEach(report.notes, id: \.self) { note in
                    Text(note).font(.caption2).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 4)
            if report.status != .unknown {
                Button("Log Out", action: onLogout)
                    .controlSize(.small)
                    .disabled(disabled)
            }
        }
    }
}

/// A provider seen logged in before. "Log In" opens the official login
/// command in a terminal; with targets (AWS profiles, gh hosts, ...) it is a
/// menu of them.
struct LoginRow: View {
    let known: KnownLogin
    let disabled: Bool
    let onLogin: (String?) -> Void
    let onForget: (String?) -> Void

    /// Targets still logged in according to the local files would be
    /// remembered again at the next refresh, so Forget is not offered for
    /// them, nor for the whole provider while it is logged in (ADR 0005).
    /// When the files cannot be read (`signedIn == nil`), nothing is offered.
    private var forgettable: [String] {
        guard known.signedIn != nil else { return [] }
        return known.targets.filter { !known.signedInTargets.contains($0) }
    }

    /// The whole provider can be forgotten: confirmed logged out.
    private var forgettableAll: Bool { known.signedIn == false }

    var body: some View {
        HStack(spacing: 8) {
            Circle().fill(Color.secondary).frame(width: 8, height: 8)
            Text(known.name)
            Spacer(minLength: 4)
            if known.targets.isEmpty {
                if !forgettableAll {
                    Button("Log In") { onLogin(nil) }
                        .controlSize(.small)
                        .fixedSize()
                        .disabled(disabled)
                } else {
                    Menu {
                        Button("Forget \(known.name)") { onForget(nil) }
                    } label: {
                        Text("Log In")
                    } primaryAction: {
                        onLogin(nil)
                    }
                    .controlSize(.small)
                    .fixedSize()
                    .disabled(disabled)
                }
            } else {
                Menu("Log In") {
                    ForEach(known.targets, id: \.self) { target in
                        Button("\(known.targetKind): \(target)") { onLogin(target) }
                    }
                    if !forgettable.isEmpty || forgettableAll {
                        Divider()
                        Menu("Forget") {
                            ForEach(forgettable, id: \.self) { target in
                                Button("\(known.targetKind): \(target)") { onForget(target) }
                            }
                            if forgettableAll {
                                if !forgettable.isEmpty { Divider() }
                                Button("All of \(known.name)") { onForget(nil) }
                            }
                        }
                    }
                }
                .controlSize(.small)
                .fixedSize()
                .disabled(disabled)
            }
        }
        .help("Opens the CLI's own login command in \(TerminalApp.preferred.label)")
    }
}
