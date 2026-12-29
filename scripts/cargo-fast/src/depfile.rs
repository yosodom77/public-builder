//! Parses rustc/Cargo `.d` Makefile depfiles to capture every source file,
//! `include_str!`/`include_bytes!` asset, proc-macro read, and generated file.

use std::collections::BTreeSet;
use std::path::Path;

/// Extract all unique dependency input paths from a rustc `.d` file.
/// Handles line continuations (`\`), escaped spaces (`\ `), and Windows drive letters (`C:\`).
pub fn parse_depfile(content: &str) -> Vec<String> {
    let joined = content.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut deps = BTreeSet::new();

    for line in joined.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Skip Cargo env-dep comments (`# env-dep:...`) or find the `target: deps...` colon.
        // On Windows, target paths can start with `C:\`, so ignore colons immediately followed by `\` or `/`.
        let Some(rhs) = split_target_deps(line) else {
            continue;
        };
        for tok in tokenize_deps(rhs) {
            if !tok.is_empty() {
                deps.insert(tok);
            }
        }
    }

    deps.into_iter().collect()
}

/// Find the separator `:` between target and dependencies (skipping Windows drive letter colons).
fn split_target_deps(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            // Skip escaped colon or space in target name (only for `\ ` or `\:`)
            let next = bytes[i + 1];
            if next == b' ' || next == b':' {
                i += 2;
                continue;
            }
        }
        if bytes[i] == b':' {
            let next = bytes.get(i + 1).copied();
            if next == Some(b' ') || next == Some(b'\t') || next.is_none() {
                return Some(&line[i + 1..]);
            }
        }
        i += 1;
    }
    None
}

/// Split RHS dependency list respecting `\ ` escaped spaces while preserving Windows backslashes.
fn tokenize_deps(rhs: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = rhs.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && i + 1 < chars.len() && chars[i + 1] == ' ' {
            cur.push(' ');
            i += 2;
            continue;
        }
        if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            i += 1;
            continue;
        }
        cur.push(ch);
        i += 1;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Filter out non-existent virtual entries and resolve relative paths against cwd (Cargo's rustc working dir)
/// before checking existence, falling back to depfile.parent().
pub fn existing_dep_files(depfile: &Path, content: &str) -> Vec<String> {
    let cwd = std::env::current_dir().ok();
    let base = depfile.parent();
    let mut out = BTreeSet::new();
    for raw in parse_depfile(content) {
        let p = Path::new(&raw);
        let resolved = if p.is_absolute() {
            Some(p.to_path_buf())
        } else if let Some(c) = cwd.as_deref()
            && c.join(p).is_file()
        {
            Some(c.join(p))
        } else if let Some(b) = base
            && b.join(p).is_file()
        {
            Some(b.join(p))
        } else {
            None
        };
        if let Some(abs) = resolved
            && abs.is_file()
        {
            // Store the canonical absolute path so CAS lookups stay valid across different target dirs/cwds.
            out.insert(abs.to_string_lossy().to_string());
        }
    }
    out.into_iter().collect()
}
