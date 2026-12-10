//! The Keychain audit against the real keychains of the machine running the
//! tests (ADR 0009). It reads access control only.

#[cfg(target_os = "macos")]
#[test]
fn audit_lists_items_without_reading_values() {
    let audit = authman_core::keychain::audit().expect("audit");
    assert!(audit.exposed.len() <= audit.items);
    for item in &audit.exposed {
        assert!(!item.keychain.is_empty(), "{item:?}");
        let json = serde_json::to_value(item).unwrap();
        let keys: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["account", "class", "exposure", "keychain", "service", "through"], "no value field");
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn audit_is_macos_only() {
    assert!(authman_core::keychain::audit().is_err());
}
