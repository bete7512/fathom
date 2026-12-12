//! The findings of a scan as a script to read: every command is commented out,
//! so running the file as it is does nothing.

use crate::model::{Safety, Snapshot};
use crate::util::human;

/// Comment out every line, whatever the text contains.
fn note(out: &mut String, text: &str) {
    for l in text.split(['\n', '\r']) {
        out.push_str("# ");
        out.push_str(l);
        out.push('\n');
    }
}

pub fn script(snap: &Snapshot) -> String {
    let mut s = String::new();
    if !cfg!(windows) {
        s.push_str("#!/bin/sh\n");
    }
    let day: String = chrono::DateTime::from_timestamp(snap.finished_at, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default();
    note(&mut s, &format!("Fathom: cleanup suggestions from the scan of {day}.\n\nEvery command is commented out, so running this file does nothing.\nRead each one, remove the # in front of those you want, and check that you\nhave a backup of anything you cannot replace."));
    for (level, title) in [(Safety::Safe, "SAFE: rebuilt or downloaded again when needed"), (Safety::Review, "REVIEW: look before you decide"), (Safety::Risky, "RISKY: may hold the only copy of something")] {
        let items: Vec<_> = snap.findings.iter().filter(|f| f.safety == level && f.command.is_some()).collect();
        if items.is_empty() {
            continue;
        }
        s.push('\n');
        note(&mut s, &format!("{}\n{title}\n{}", "=".repeat(70), "=".repeat(70)));
        for f in items {
            s.push('\n');
            note(&mut s, &format!("{} | about {} | {}\n{}", f.category, human(f.reclaimable), f.path, f.explanation));
            note(&mut s, f.command.as_deref().unwrap_or(""));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;

    #[test]
    fn nothing_runs() {
        let f = Finding {
            rule: "x".into(),
            category: "Cache".into(),
            path: "/home/a/evil\nrm -rf ~".into(),
            size: 10,
            reclaimable: 10,
            last_modified: None,
            last_accessed: None,
            safety: Safety::Safe,
            explanation: "a\r\nb".into(),
            command: Some("rm -rf /x\nrm -rf /y".into()),
        };
        let snap = Snapshot { findings: vec![f], ..Default::default() };
        let s = script(&snap);
        assert!(s.contains("# rm -rf /y"));
        for l in s.split(['\n', '\r']) {
            assert!(l.is_empty() || l.starts_with('#'), "would run: {l}");
        }
    }
}
