//! Keychain items that other programs can read without a prompt (ADR 0009).
//!
//! Only each item's access control is read: who may decrypt it, and its
//! partitions. Values are never read (ADR 0003).

use serde::Serialize;

/// Why an item can be read without the user being asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Exposure {
    /// Trusted applications include a general-purpose tool (`security`, an
    /// interpreter, a shell), which any process can run.
    GeneralTool,
    /// Any application may decrypt it, and no partition keeps others out.
    AnyApp,
    /// A credential helper may decrypt it, and hands it to any process that
    /// asks (`git credential fill`, `docker-credential-* get`).
    CredentialHelper,
}

/// A Keychain password item that can be read without a prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeychainItem {
    /// Path of the keychain file.
    pub keychain: String,
    /// `generic` or `internet` password.
    pub class: &'static str,
    /// Service (generic) or server (internet).
    pub service: String,
    pub account: Option<String>,
    pub exposure: Exposure,
    /// The trusted applications that make it readable. Empty for `AnyApp`.
    pub through: Vec<String>,
}

/// Result of `audit`.
#[derive(Debug, Clone, Serialize)]
pub struct KeychainAudit {
    /// Password items examined.
    pub items: usize,
    /// Those that can be read without a prompt.
    pub exposed: Vec<KeychainItem>,
}

/// One access-control entry of an item.
#[derive(Debug, Clone, Default)]
pub struct AclEntry {
    /// Authorization tags, e.g. `ACLAuthorizationDecrypt`.
    pub authorizations: Vec<String>,
    /// Trusted applications (paths, or group names). `None`: any application.
    pub applications: Option<Vec<String>>,
}

const DECRYPT: &str = "ACLAuthorizationDecrypt";
const ANY: &str = "ACLAuthorizationAny";

/// Executables any process can use to run arbitrary code or read an item:
/// matched by file name, or by app bundle name for `Python.app`.
fn is_general_tool(path: &str) -> bool {
    if path == "/usr/bin/security" {
        return true;
    }
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or(path);
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(
        base,
        "python"
            | "Python"
            | "Python.app"
            | "pwsh"
            | "node"
            | "bun"
            | "deno"
            | "ruby"
            | "perl"
            | "php"
            | "osascript"
            | "bash"
            | "zsh"
            | "sh"
            | "java"
            | "dotnet"
    )
}

fn is_credential_helper(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("git-credential-") || name.starts_with("docker-credential-")
}

/// Decide whether an item with these entries and partitions can be read
/// without a prompt, and through what.
pub fn classify(entries: &[AclEntry], partitions: &[String]) -> Option<(Exposure, Vec<String>)> {
    let decrypt: Vec<&AclEntry> =
        entries.iter().filter(|e| e.authorizations.iter().any(|a| a == DECRYPT || a == ANY)).collect();

    // "Any application" is limited by the partition list when there is one:
    // `teamid:`/`cdhash:`/`apple:` keep other programs out, `apple-tool:`
    // lets `security` in.
    if decrypt.iter().any(|e| e.applications.is_none()) {
        let open = partitions.is_empty() || partitions.iter().any(|p| p == "apple-tool:");
        if open {
            return Some((Exposure::AnyApp, Vec::new()));
        }
    }
    let apps: Vec<&String> = decrypt.iter().filter_map(|e| e.applications.as_ref()).flatten().collect();
    let tools: Vec<String> = apps.iter().filter(|a| is_general_tool(a)).map(|a| a.to_string()).collect();
    if !tools.is_empty() {
        return Some((Exposure::GeneralTool, tools));
    }
    let helpers: Vec<String> = apps.iter().filter(|a| is_credential_helper(a)).map(|a| a.to_string()).collect();
    if !helpers.is_empty() {
        return Some((Exposure::CredentialHelper, helpers));
    }
    None
}

/// Partitions from a partition entry's description: a hex-encoded XML
/// property list with a `Partitions` array of strings.
pub fn partitions_from_description(desc: &str) -> Vec<String> {
    let bytes: Option<Vec<u8>> =
        (0..desc.len()).step_by(2).map(|i| desc.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect();
    let Some(bytes) = bytes else { return Vec::new() };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(start) = rest.find("<string>") {
        rest = &rest[start + "<string>".len()..];
        let Some(end) = rest.find("</string>") else { break };
        out.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    out
}

/// Examine every generic and internet password item in the keychain search
/// list (login, System, ...). Data-protection items (iCloud Keychain) are not
/// included; they are bound to their apps.
pub fn audit() -> Result<KeychainAudit, String> {
    #[cfg(target_os = "macos")]
    {
        macos::audit()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("the Keychain audit is available on macOS only".into())
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{c_char, c_void};

    use core_foundation::array::{CFArray, CFArrayRef};
    use core_foundation::base::{CFType, CFTypeRef, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::{CFData, CFDataRef};
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::string::{CFString, CFStringRef};

    use super::{AclEntry, KeychainAudit, KeychainItem, classify, partitions_from_description};

    const ERR_ITEM_NOT_FOUND: i32 = -25300;
    const PARTITION_ID: &str = "ACLAuthorizationPartitionID";

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: CFStringRef;
        static kSecClassGenericPassword: CFStringRef;
        static kSecClassInternetPassword: CFStringRef;
        static kSecMatchLimit: CFStringRef;
        static kSecMatchLimitAll: CFStringRef;
        static kSecReturnRef: CFStringRef;
        static kSecReturnAttributes: CFStringRef;
        static kSecUseDataProtectionKeychain: CFStringRef;
        static kSecValueRef: CFStringRef;
        static kSecAttrService: CFStringRef;
        static kSecAttrServer: CFStringRef;
        static kSecAttrAccount: CFStringRef;

        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
        fn SecKeychainItemCopyAccess(item: CFTypeRef, access: *mut CFTypeRef) -> i32;
        fn SecKeychainItemCopyKeychain(item: CFTypeRef, keychain: *mut CFTypeRef) -> i32;
        fn SecKeychainGetPath(keychain: CFTypeRef, len: *mut u32, path: *mut c_char) -> i32;
        fn SecAccessCopyACLList(access: CFTypeRef, list: *mut CFArrayRef) -> i32;
        fn SecACLCopyAuthorizations(acl: CFTypeRef) -> CFArrayRef;
        fn SecACLCopyContents(
            acl: CFTypeRef,
            apps: *mut CFArrayRef,
            description: *mut CFStringRef,
            prompt: *mut u16,
        ) -> i32;
        fn SecTrustedApplicationCopyData(app: CFTypeRef, data: *mut CFDataRef) -> i32;
    }

    fn key(k: CFStringRef) -> CFType {
        // SAFETY: Security framework constants are valid for the process lifetime.
        unsafe { CFString::wrap_under_get_rule(k) }.as_CFType()
    }

    /// Owned CF object from a "Copy"/"Create" function, or None for NULL.
    fn owned(r: CFTypeRef) -> Option<CFType> {
        // SAFETY: `r` was returned +1 by a Copy function; CFType releases it.
        (!r.is_null()).then(|| unsafe { CFType::wrap_under_create_rule(r) })
    }

    fn text(v: &CFType) -> Option<String> {
        if let Some(s) = v.downcast::<CFString>() {
            return Some(s.to_string());
        }
        v.downcast::<CFData>().map(|d| String::from_utf8_lossy(d.bytes()).into_owned())
    }

    /// The elements of an untyped array, retained.
    fn elements(a: &CFArray) -> Vec<CFType> {
        // SAFETY: elements of a live array, retained by the get rule.
        a.iter().map(|v| unsafe { CFType::wrap_under_get_rule(*v as CFTypeRef) }).collect()
    }

    fn strings(array: CFArrayRef) -> Vec<String> {
        owned(array as CFTypeRef)
            .and_then(|a| a.downcast::<CFArray>().map(|a| elements(&a)))
            .map(|a| a.iter().filter_map(text).collect())
            .unwrap_or_default()
    }

    fn keychain_path(item: CFTypeRef) -> String {
        let mut kc: CFTypeRef = std::ptr::null();
        // SAFETY: `item` is a live keychain item; out-pointer is valid.
        if unsafe { SecKeychainItemCopyKeychain(item, &mut kc) } != 0 {
            return String::new();
        }
        let Some(kc) = owned(kc) else { return String::new() };
        let mut buf = vec![0 as c_char; 2048];
        let mut len = buf.len() as u32;
        // SAFETY: buffer and length describe valid writable memory.
        if unsafe { SecKeychainGetPath(kc.as_CFTypeRef(), &mut len, buf.as_mut_ptr()) } != 0 {
            return String::new();
        }
        let bytes: Vec<u8> = buf[..len as usize].iter().map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The item's ACL entries and partitions.
    fn access(item: CFTypeRef) -> Option<(Vec<AclEntry>, Vec<String>)> {
        let mut access: CFTypeRef = std::ptr::null();
        // SAFETY: `item` is a live keychain item; out-pointer is valid.
        if unsafe { SecKeychainItemCopyAccess(item, &mut access) } != 0 {
            return None;
        }
        let access = owned(access)?;
        let mut list: CFArrayRef = std::ptr::null();
        // SAFETY: `access` is a live SecAccess; out-pointer is valid.
        if unsafe { SecAccessCopyACLList(access.as_CFTypeRef(), &mut list) } != 0 {
            return None;
        }
        let list = owned(list as CFTypeRef)?.downcast::<CFArray>().map(|a| elements(&a))?;
        let mut entries = Vec::new();
        let mut partitions = Vec::new();
        for acl in &list {
            let acl = acl.as_CFTypeRef();
            // SAFETY: `acl` is a live SecACL from the list above.
            let authorizations = strings(unsafe { SecACLCopyAuthorizations(acl) });
            let mut apps: CFArrayRef = std::ptr::null();
            let mut desc: CFStringRef = std::ptr::null();
            let mut prompt: u16 = 0;
            // SAFETY: out-pointers are valid; results are released by `owned`.
            if unsafe { SecACLCopyContents(acl, &mut apps, &mut desc, &mut prompt) } != 0 {
                continue;
            }
            let desc = owned(desc as CFTypeRef).and_then(|d| text(&d)).unwrap_or_default();
            if authorizations.iter().any(|a| a == PARTITION_ID) {
                partitions.extend(partitions_from_description(&desc));
            }
            let applications =
                owned(apps as CFTypeRef).and_then(|a| a.downcast::<CFArray>().map(|a| elements(&a))).map(|apps| {
                    apps.iter()
                        .filter_map(|app: &CFType| {
                            let mut data: CFDataRef = std::ptr::null();
                            // SAFETY: `app` is a live SecTrustedApplication.
                            if unsafe { SecTrustedApplicationCopyData(app.as_CFTypeRef(), &mut data) } != 0 {
                                return None;
                            }
                            let data = owned(data as CFTypeRef)?.downcast::<CFData>()?;
                            let bytes = data.bytes();
                            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                            Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
                        })
                        .collect()
                });
            entries.push(AclEntry { authorizations, applications });
        }
        Some((entries, partitions))
    }

    pub fn audit() -> Result<KeychainAudit, String> {
        let mut items = 0;
        let mut exposed = Vec::new();
        // SAFETY: reading Security framework constants.
        let classes = unsafe { [(kSecClassGenericPassword, "generic"), (kSecClassInternetPassword, "internet")] };
        for (class, name) in classes {
            // SAFETY: reading Security framework constants.
            let query = unsafe {
                CFDictionary::from_CFType_pairs(&[
                    (key(kSecClass), key(class)),
                    (key(kSecMatchLimit), key(kSecMatchLimitAll)),
                    (key(kSecReturnRef), CFBoolean::true_value().as_CFType()),
                    (key(kSecReturnAttributes), CFBoolean::true_value().as_CFType()),
                    (key(kSecUseDataProtectionKeychain), CFBoolean::false_value().as_CFType()),
                ])
            };
            let mut result: CFTypeRef = std::ptr::null();
            // SAFETY: query is a valid dictionary; out-pointer is valid.
            let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
            if status == ERR_ITEM_NOT_FOUND {
                continue;
            }
            if status != 0 {
                return Err(format!("cannot list Keychain items (OSStatus {status})"));
            }
            let Some(rows) = owned(result).and_then(|r| r.downcast::<CFArray>().map(|a| elements(&a))) else {
                continue;
            };
            for row in &rows {
                let Some(row) = row.downcast::<CFDictionary>() else { continue };
                items += 1;
                // SAFETY: reading Security framework constants.
                let (value_ref, service_key, account_key) = unsafe {
                    (kSecValueRef, if name == "generic" { kSecAttrService } else { kSecAttrServer }, kSecAttrAccount)
                };
                let get = |k: CFStringRef| -> Option<CFType> {
                    // SAFETY: values of a live dictionary, retained by get rule.
                    row.find(k as *const c_void).map(|v| unsafe { CFType::wrap_under_get_rule(*v as CFTypeRef) })
                };
                let Some(item) = get(value_ref) else { continue };
                let Some((entries, partitions)) = access(item.as_CFTypeRef()) else { continue };
                let Some((exposure, through)) = classify(&entries, &partitions) else { continue };
                exposed.push(KeychainItem {
                    keychain: keychain_path(item.as_CFTypeRef()),
                    class: name,
                    service: get(service_key).and_then(|v| text(&v)).unwrap_or_default(),
                    account: get(account_key).and_then(|v| text(&v)).filter(|a| !a.is_empty()),
                    exposure,
                    through,
                });
            }
        }
        exposed.sort_by(|a, b| {
            (a.exposure as u8, &a.service, &a.account).cmp(&(b.exposure as u8, &b.service, &b.account))
        });
        Ok(KeychainAudit { items, exposed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(auth: &[&str], apps: Option<&[&str]>) -> AclEntry {
        AclEntry {
            authorizations: auth.iter().map(|s| s.to_string()).collect(),
            applications: apps.map(|a| a.iter().map(|s| s.to_string()).collect()),
        }
    }

    fn parts(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn security_and_interpreters_are_general_tools() {
        let e = [entry(&[DECRYPT], Some(&["/usr/bin/security"])), entry(&["ACLAuthorizationEncrypt"], None)];
        assert_eq!(
            classify(&e, &parts(&["apple-tool:"])),
            Some((Exposure::GeneralTool, vec!["/usr/bin/security".into()]))
        );
        for tool in [
            "/opt/homebrew/Cellar/python@3.10/3.10.22_1/Frameworks/Python.framework/Versions/3.10/Resources/Python.app",
            "/usr/local/microsoft/powershell/7/pwsh",
            "/opt/homebrew/Cellar/node@16/16.18.1/bin/node",
            "/usr/bin/python3",
        ] {
            let e = [entry(&[DECRYPT], Some(&[tool]))];
            assert_eq!(classify(&e, &parts(&["cdhash:ab"])).map(|c| c.0), Some(Exposure::GeneralTool), "{tool}");
        }
    }

    #[test]
    fn apps_and_encrypt_only_entries_are_not_exposed() {
        let e = [entry(&[DECRYPT], Some(&["/Applications/Slack.app"])), entry(&["ACLAuthorizationEncrypt"], None)];
        assert_eq!(classify(&e, &parts(&["teamid:ABCDE12345"])), None);
        let e = [entry(&[DECRYPT], Some(&[]))];
        assert_eq!(classify(&e, &[]), None, "no trusted app: always prompts");
        // An app whose name merely contains a tool name.
        let e = [entry(&[DECRYPT], Some(&["/Applications/Node Manager.app", "/usr/local/bin/pythonista-sync"]))];
        assert_eq!(classify(&e, &[]), None);
    }

    #[test]
    fn any_app_is_exposed_only_without_a_closed_partition() {
        let e = [entry(&[DECRYPT], None)];
        assert_eq!(classify(&e, &[]).map(|c| c.0), Some(Exposure::AnyApp));
        assert_eq!(classify(&e, &parts(&["apple-tool:"])).map(|c| c.0), Some(Exposure::AnyApp));
        assert_eq!(classify(&e, &parts(&["teamid:ABCDE12345"])), None);
        assert_eq!(classify(&e, &parts(&["apple:"])), None);
        let e = [entry(&[ANY], None)];
        assert_eq!(classify(&e, &[]).map(|c| c.0), Some(Exposure::AnyApp));
    }

    #[test]
    fn credential_helpers_hand_items_out() {
        let e = [entry(&[DECRYPT], Some(&["/usr/local/share/gcm-core/git-credential-manager"]))];
        assert_eq!(classify(&e, &[]).map(|c| c.0), Some(Exposure::CredentialHelper));
        let e = [entry(&[DECRYPT], Some(&["/usr/local/bin/docker-credential-osxkeychain"]))];
        assert_eq!(classify(&e, &[]).map(|c| c.0), Some(Exposure::CredentialHelper));
    }

    #[test]
    fn partitions_are_read_from_the_hex_plist() {
        let xml = "<?xml version=\"1.0\"?><plist><dict><key>Partitions</key><array>\
                   <string>apple-tool:</string><string>teamid:ABCDE12345</string></array></dict></plist>";
        let hex: String = xml.bytes().map(|b| format!("{b:02x}")).collect();
        assert_eq!(partitions_from_description(&hex), ["apple-tool:", "teamid:ABCDE12345"]);
        assert!(partitions_from_description("not hex").is_empty());
    }
}
