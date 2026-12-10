import SwiftUI

@main
struct AuthmanHelperApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuContentView(model: model)
        } label: {
            MenuBarLabel(count: model.activeCount)
        }
        .menuBarExtraStyle(.window)
    }
}

/// Key icon, with the number of providers that still have an active session.
struct MenuBarLabel: View {
    let count: Int

    var body: some View {
        if count > 0 {
            Image(systemName: "key.fill")
            Text("\(count)")
        } else {
            Image(systemName: "key")
        }
    }
}
