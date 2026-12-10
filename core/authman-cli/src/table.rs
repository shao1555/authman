//! Plain-text status table.

use authman_core::{ProviderReport, Status};
use chrono::{DateTime, Local, Utc};
use unicode_width::UnicodeWidthStr;

pub fn status_table(reports: &[&ProviderReport]) -> String {
    let mut rows: Vec<[String; 5]> = vec![["PROVIDER", "STATUS", "ACCOUNT", "SCOPE", "EXPIRES"].map(String::from)];
    let mut notes: Vec<String> = Vec::new();

    for r in reports {
        let status = match r.verified {
            Some(true) => format!("{} ✓", r.status),
            Some(false) => format!("{} ✗", r.status),
            None => r.status.to_string(),
        };
        if r.sessions.is_empty() || !r.status.has_session() && r.status != Status::Unknown {
            rows.push([r.id.clone(), status, "-".into(), "-".into(), "-".into()]);
        } else {
            for (i, s) in r.sessions.iter().enumerate() {
                let expires = match (s.expires_at, s.expired) {
                    (Some(t), _) => fmt_time(t),
                    (None, true) => "expired".into(),
                    (None, false) => "-".into(),
                };
                rows.push([
                    if i == 0 { r.id.clone() } else { String::new() },
                    if i == 0 { status.clone() } else { String::new() },
                    s.account.clone().unwrap_or_else(|| "-".into()),
                    s.scope.clone().unwrap_or_else(|| "-".into()),
                    expires,
                ]);
            }
        }
        if let Some(reason) = &r.reason {
            notes.push(format!("{}: {reason}", r.id));
        }
        notes.extend(r.notes.iter().map(|n| format!("{}: {n}", r.id)));
    }

    let widths: Vec<usize> = (0..5).map(|c| rows.iter().map(|r| r[c].width()).max().unwrap_or(0)).collect();
    let mut out = String::new();
    for row in &rows {
        let line: Vec<String> =
            row.iter().zip(&widths).map(|(cell, w)| format!("{cell}{}", " ".repeat(w - cell.width()))).collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    if !notes.is_empty() {
        out.push('\n');
        for n in notes {
            out.push_str(&format!("note: {n}\n"));
        }
    }
    out
}

fn fmt_time(t: DateTime<Utc>) -> String {
    let local = t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string();
    let delta = t - Utc::now();
    let mins = delta.num_minutes();
    let rel = if mins.abs() < 60 {
        format!("{}m", mins.abs())
    } else if mins.abs() < 60 * 48 {
        format!("{}h", mins.abs() / 60)
    } else {
        format!("{}d", mins.abs() / (60 * 24))
    };
    if mins >= 0 { format!("{local} (in {rel})") } else { format!("{local} ({rel} ago)") }
}
