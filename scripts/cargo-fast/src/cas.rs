//! Sound content-addressed store (CAS) with same-volume NTFS hard-links
//! (and atomic copy fallback across volumes).
//!
//! Layout under `<cas_dir>`:
//!   entries/<p2>/<primary_key>/<dep_sig>/
//!     manifest.tsv   (dest_kind \t rel_or_name \t sha256 \t size)
//!     deps.txt       (sorted list of input file paths recorded from .d)
//!     stdout.bin
//!     stderr.bin
//!     art/<idx>      (hard-linked artifact bytes)

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::hash::{self, Hasher};

/// Default maximum disk size for the cargo-fast CAS cache: 4 GiB.
pub const DEFAULT_MAX_CACHE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Minimum non-zero cap allowed via `CARGO_FAST_MAX_GB` (64 MiB).
const MIN_MAX_CACHE_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum interval between automatic opportunistic prunes during `store_entry`.
const AUTO_PRUNE_INTERVAL_SECS: u64 = 60;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns the configured maximum cache size in bytes.
/// Checks `CARGO_FAST_MAX_BYTES` first, then `CARGO_FAST_MAX_GB` (float GiB, floor 64 MiB).
/// Explicit `0` disables automatic eviction. Defaults to 4 GiB.
pub fn max_cache_bytes() -> u64 {
    if let Ok(raw) = std::env::var("CARGO_FAST_MAX_BYTES")
        && let Ok(val) = raw.trim().parse::<u64>()
    {
        return val;
    }
    if let Ok(raw) = std::env::var("CARGO_FAST_MAX_GB")
        && let Ok(gb) = raw.trim().parse::<f64>()
        && gb.is_finite()
        && gb >= 0.0
    {
        if gb == 0.0 {
            return 0;
        }
        let bytes = (gb * (1024.0 * 1024.0 * 1024.0)) as u64;
        return bytes.max(MIN_MAX_CACHE_BYTES);
    }
    DEFAULT_MAX_CACHE_BYTES
}

fn read_last_used_secs(entry_dir: &Path) -> u64 {
    let marker = entry_dir.join(".last_used");
    if let Ok(s) = fs::read_to_string(&marker)
        && let Ok(ts) = s.trim().parse::<u64>()
    {
        return ts;
    }
    fs::metadata(entry_dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn touch_last_used(entry_dir: &Path) {
    let _ = fs::write(entry_dir.join(".last_used"), format!("{}\n", now_unix_secs()));
}

#[derive(Clone, Debug)]
pub struct ArtifactSpec {
    /// Original absolute path on disk (inside target dir / out dir).
    pub path: PathBuf,
    /// Path relative to the normalized anchor root (`<OUT>` or `<TARGET>`).
    pub norm_key: String,
    /// Whether this is a `.d` depfile or JSON-referenced file.
    pub is_depfile: bool,
}

#[derive(Default, Debug)]
pub struct CacheStats {
    pub primary_buckets: usize,
    pub total_entries: usize,
    pub total_bytes: u64,
}

pub fn default_cas_dir(target_hint: Option<&Path>) -> PathBuf {
    if let Ok(d) = std::env::var("CARGO_FAST_CAS_DIR")
        && !d.trim().is_empty()
    {
        return PathBuf::from(d);
    }
    // Keep cache on the same drive as target/ when possible so NTFS hard-links are instant.
    if let Some(t) = target_hint {
        let s = t.to_string_lossy();
        let bytes = s.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' {
            return PathBuf::from(format!("{}:\\cargo-fast-cas", bytes[0] as char));
        }
    }
    if cfg!(windows) {
        if let Ok(cwd) = std::env::current_dir() {
            let s = cwd.to_string_lossy();
            let bytes = s.as_bytes();
            if bytes.len() >= 2 && bytes[1] == b':' {
                return PathBuf::from(format!("{}:\\cargo-fast-cas", bytes[0] as char));
            }
        }
        PathBuf::from("C:\\cargo-fast-cas")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".cache").join("cargo-fast")
    } else {
        PathBuf::from("/tmp/cargo-fast-cas")
    }
}

pub fn primary_dir(cas_dir: &Path, primary_key: &str) -> PathBuf {
    let prefix = if primary_key.len() >= 2 { &primary_key[..2] } else { "00" };
    cas_dir.join("entries").join(prefix).join(primary_key)
}

/// Cached SHA-256 digest of `rustc -vV` stored in `<cas_dir>/rustc_ver/<path_hash>.txt`,
/// keyed by `(rustc_path, file_len, mtime_unix_nanos)`.
/// Avoids spawning `rustc -vV` on every crate in large workspaces.
pub fn rustc_version_digest(rustc: &str, cas_dir: &Path) -> io::Result<String> {
    let key_meta = file_len_and_mtime_nanos(Path::new(rustc));
    let mut ph = Hasher::new();
    ph.update_str(rustc);
    let path_hash = ph.finalize_hex();
    let cache_file = cas_dir.join("rustc_ver").join(format!("{path_hash}.txt"));

    if let Some((len, mtime)) = key_meta
        && let Ok(cached) = fs::read_to_string(&cache_file)
    {
        let parts: Vec<&str> = cached.trim().split('\t').collect();
        if parts.len() == 4
            && parts[0] == rustc
            && parts[1].parse::<u64>().ok() == Some(len)
            && parts[2].parse::<u128>().ok() == Some(mtime)
            && is_sha256_hex(parts[3])
        {
            return Ok(parts[3].to_string());
        }
    }

    let out = Command::new(rustc).arg("-vV").output()?;
    if !out.status.success() {
        return Err(io::Error::other("rustc -vV failed"));
    }
    let mut h = Hasher::new();
    h.update(&out.stdout);
    let digest = h.finalize_hex();

    if let Some((len, mtime)) = key_meta
        && let Some(parent) = cache_file.parent()
    {
        let _ = fs::create_dir_all(parent);
        let tmp = cache_file.with_extension(format!(
            "cf-tmp-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let line = format!("{rustc}\t{len}\t{mtime}\t{digest}\n");
        if fs::write(&tmp, line).is_ok() {
            let _ = fs::rename(&tmp, &cache_file);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }

    Ok(digest)
}

/// Returns `Some(s)` if `s` looks like a valid 64-character lowercase/uppercase SHA-256 hex digest.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn file_len_and_mtime_nanos(path: &Path) -> Option<(u64, u128)> {
    let meta = fs::metadata(path).ok()?;
    let len = meta.len();
    let mtime = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_nanos();
    Some((len, mtime))
}

/// Link src -> dst if on same volume, otherwise copy atomically via temp file.
pub fn hard_link_or_copy(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(dst);
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    let tmp = dst.with_extension(format!(
        "cf-tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::copy(src, &tmp)?;
    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Compute a full-content digest of a sorted list of input file paths.
/// Returns None if any listed file no longer exists or cannot be read.
pub fn hash_dep_list(paths: &[String], norm_fn: impl Fn(&str) -> String) -> Option<String> {
    let mut h = Hasher::new();
    for p in paths {
        let path = Path::new(p);
        if !path.is_file() {
            return None;
        }
        h.update_str(&norm_fn(p));
        let len = h.update_file(path).ok()?;
        h.update(&len.to_le_bytes());
    }
    Some(h.finalize_hex())
}

/// Try to find a valid CAS entry for `primary_key` whose ENTIRE recorded `.d` input file set
/// currently hashes identically byte-for-byte.
pub fn find_and_restore(
    cas_dir: &Path,
    primary_key: &str,
    target_root: &Path,
    out_dir: &Path,
    norm_fn: impl Fn(&str) -> String,
    rewrite_paths: impl Fn(&str) -> String,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let pdir = primary_dir(cas_dir, primary_key);
    let rd = fs::read_dir(&pdir).ok()?;

    for ent in rd.flatten() {
        let edir = ent.path();
        if !edir.is_dir() {
            continue;
        }
        let dep_sig = ent.file_name().to_string_lossy().to_string();
        let deps_txt = match fs::read_to_string(edir.join("deps.txt")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let deps: Vec<String> = deps_txt
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| denorm_path(l, target_root, out_dir))
            .collect();
        let Some(current_sig) = hash_dep_list(&deps, &norm_fn) else {
            continue;
        };
        if current_sig != dep_sig {
            continue;
        }
        let manifest = match fs::read_to_string(edir.join("manifest.tsv")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut ok = true;
        for (idx, line) in manifest.lines().enumerate() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 4 {
                ok = false;
                break;
            }
            let norm_key = parts[0];
            let expected_hash = parts[1];
            let is_depfile = parts[3] == "1";
            let src = edir.join("art").join(idx.to_string());
            if !src.is_file() {
                ok = false;
                break;
            }
            // Verify stored blob isn't corrupt or truncated.
            if let Ok((got_hash, _)) = hash::hash_file_hex(&src) {
                if got_hash != expected_hash {
                    ok = false;
                    break;
                }
            } else {
                ok = false;
                break;
            }
            let dst = denorm_path_buf(norm_key, target_root, out_dir);
            if is_depfile {
                if let Ok(raw) = fs::read_to_string(&src) {
                    let rewritten = rewrite_depfile_paths(&raw, target_root, out_dir);
                    if let Some(parent) = dst.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if fs::write(&dst, rewritten).is_err() {
                        ok = false;
                        break;
                    }
                } else {
                    ok = false;
                    break;
                }
            } else if hard_link_or_copy(&src, &dst).is_err() {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let stdout = restore_bytes_paths(
            &fs::read(edir.join("stdout.bin")).unwrap_or_default(),
            &rewrite_paths,
        );
        let stderr = restore_bytes_paths(
            &fs::read(edir.join("stderr.bin")).unwrap_or_default(),
            &rewrite_paths,
        );
        touch_last_used(&edir);
        return Some((stdout, stderr));
    }
    None
}

/// Inputs required to atomically store a compiled crate entry in the CAS.
pub struct StoreRequest<'a> {
    pub cas_dir: &'a Path,
    pub primary_key: &'a str,
    pub dep_sig: &'a str,
    pub norm_deps: &'a [String],
    pub artifacts: &'a [ArtifactSpec],
    pub stdout: &'a [u8],
    pub stderr: &'a [u8],
    pub target_root: &'a Path,
    pub out_dir: &'a Path,
}

/// Atomically store outputs + recorded `.d` deps + normalized stdout/stderr into the CAS.
pub fn store_entry(req: &StoreRequest<'_>) -> io::Result<()> {
    let StoreRequest {
        cas_dir,
        primary_key,
        dep_sig,
        norm_deps,
        artifacts,
        stdout,
        stderr,
        target_root,
        out_dir,
    } = *req;
    let pdir = primary_dir(cas_dir, primary_key);
    let final_dir = pdir.join(dep_sig);
    if final_dir.is_dir() && final_dir.join("manifest.tsv").is_file() {
        return Ok(());
    }
    fs::create_dir_all(&pdir)?;
    let stage_dir = pdir.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let art_dir = stage_dir.join("art");
    fs::create_dir_all(&art_dir)?;

    let mut manifest = String::new();
    for (idx, a) in artifacts.iter().enumerate() {
        if !a.path.is_file() {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing output artifact: {}", a.path.display()),
            ));
        }
        let dst = art_dir.join(idx.to_string());
        let (digest, size) = if a.is_depfile {
            if let Ok(raw) = fs::read_to_string(&a.path) {
                let normalized = normalize_text_paths(&raw, target_root, out_dir);
                let bytes = normalized.as_bytes();
                let mut h = Hasher::new();
                h.update(bytes);
                let digest = h.finalize_hex();
                let size = bytes.len() as u64;
                fs::write(&dst, bytes)?;
                (digest, size)
            } else {
                let (digest, size) = hash::hash_file_hex(&a.path)?;
                hard_link_or_copy(&a.path, &dst)?;
                (digest, size)
            }
        } else {
            let (digest, size) = hash::hash_file_hex(&a.path)?;
            hard_link_or_copy(&a.path, &dst)?;
            (digest, size)
        };
        manifest.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            a.norm_key,
            digest,
            size,
            if a.is_depfile { "1" } else { "0" }
        ));
    }

    let norm_stdout = normalize_bytes_paths(stdout, target_root, out_dir);
    let norm_stderr = normalize_bytes_paths(stderr, target_root, out_dir);
    fs::write(stage_dir.join("deps.txt"), norm_deps.join("\n"))?;
    fs::write(stage_dir.join("manifest.tsv"), manifest)?;
    fs::write(stage_dir.join("stdout.bin"), norm_stdout)?;
    fs::write(stage_dir.join("stderr.bin"), norm_stderr)?;
    fs::write(stage_dir.join(".last_used"), format!("{}\n", now_unix_secs()))?;

    if final_dir.exists() {
        let _ = fs::remove_dir_all(&stage_dir);
        return Ok(());
    }
    if fs::rename(&stage_dir, &final_dir).is_err() {
        let _ = fs::remove_dir_all(&stage_dir);
    }
    maybe_auto_prune(cas_dir);
    Ok(())
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_string();
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i + nb.len() <= hb.len() {
        if haystack.is_char_boundary(i)
            && haystack.is_char_boundary(i + nb.len())
            && hb[i..i + nb.len()].eq_ignore_ascii_case(nb)
        {
            out.push_str(replacement);
            i += nb.len();
        } else {
            let ch = haystack[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    if i < hb.len() {
        out.push_str(&haystack[i..]);
    }
    out
}

/// Normalize occurrences of `out_dir` and `target_root` in text (depfiles, stdout, stderr)
/// to `<OUT>` and `<TARGET>`. Handles JSON-escaped `\\`, raw `\`, and forward-slash `/` forms.
/// Replaces `<OUT>` before `<TARGET>` since `out_dir` is typically nested inside `target_root`.
pub fn normalize_text_paths(raw: &str, target_root: &Path, out_dir: &Path) -> String {
    let mut s = raw.to_string();
    for (token, path) in [("<OUT>", out_dir), ("<TARGET>", target_root)] {
        let base = path.to_string_lossy();
        let trimmed = base.trim_end_matches(['\\', '/']);
        if trimmed.is_empty() {
            continue;
        }
        let fwd = trimmed.replace('\\', "/");
        let bwd = trimmed.replace('/', "\\");
        let json_esc = bwd.replace('\\', "\\\\");
        // Longest / most-escaped form first so `\\` is consumed before `\`.
        s = replace_ascii_case_insensitive(&s, &json_esc, token);
        if bwd != json_esc {
            s = replace_ascii_case_insensitive(&s, &bwd, token);
        }
        if fwd != bwd && fwd != json_esc {
            s = replace_ascii_case_insensitive(&s, &fwd, token);
        }
    }
    s
}

/// Rewrite `<OUT>` and `<TARGET>` tokens inside `.d` depfiles using forward slashes so Cargo's
/// depfile parser never interprets Windows backslashes (`\T`, `\b`, etc.) as escape sequences.
pub fn rewrite_depfile_paths(raw: &str, target_root: &Path, out_dir: &Path) -> String {
    if !raw.contains("<OUT>") && !raw.contains("<TARGET>") {
        return raw.to_string();
    }
    let out_fwd = out_dir.to_string_lossy().trim_end_matches(['\\', '/']).replace('\\', "/");
    let target_fwd = target_root.to_string_lossy().trim_end_matches(['\\', '/']).replace('\\', "/");
    let mut out = String::with_capacity(raw.len() + 32);
    let mut rest = raw;
    while !rest.is_empty() {
        let next_out = rest.find("<OUT>");
        let next_tgt = rest.find("<TARGET>");
        let (pos, tok_len, rep) = match (next_out, next_tgt) {
            (Some(a), Some(b)) if a <= b => (a, 5, out_fwd.as_str()),
            (Some(_), Some(b)) => (b, 8, target_fwd.as_str()),
            (Some(a), None) => (a, 5, out_fwd.as_str()),
            (None, Some(b)) => (b, 8, target_fwd.as_str()),
            (None, None) => {
                out.push_str(rest);
                break;
            }
        };
        out.push_str(&rest[..pos]);
        out.push_str(rep);
        rest = &rest[pos + tok_len..];
    }
    out
}

/// Rewrite `<OUT>` and `<TARGET>` tokens back to the current `out_dir` and `target_root`.
/// For JSON lines (Cargo `--error-format=json`), emits JSON-escaped `\\` paths so artifact
/// notifications remain valid JSON on Windows.
pub fn rewrite_text_paths(raw: &str, target_root: &Path, out_dir: &Path) -> String {
    let out_raw = out_dir.to_string_lossy();
    let out_trim = out_raw.trim_end_matches(['\\', '/']);
    let out_json = out_trim.replace('\\', "\\\\");

    let target_raw = target_root.to_string_lossy();
    let target_trim = target_raw.trim_end_matches(['\\', '/']);
    let target_json = target_trim.replace('\\', "\\\\");

    if !raw.contains("<OUT>") && !raw.contains("<TARGET>") {
        return raw.to_string();
    }

    let mut result = String::with_capacity(raw.len() + 64);
    for chunk in raw.split_inclusive('\n') {
        let trimmed = chunk.trim();
        let is_json = trimmed.starts_with('{') && trimmed.ends_with('}');
        let (rep_out, rep_target) = if is_json {
            (out_json.as_str(), target_json.as_str())
        } else {
            (out_trim, target_trim)
        };
        let line = chunk.replace("<OUT>", rep_out).replace("<TARGET>", rep_target);
        result.push_str(&line);
    }
    result
}

fn normalize_bytes_paths(bytes: &[u8], target_root: &Path, out_dir: &Path) -> Vec<u8> {
    match std::str::from_utf8(bytes) {
        Ok(s) => normalize_text_paths(s, target_root, out_dir).into_bytes(),
        Err(_) => bytes.to_vec(),
    }
}

fn restore_bytes_paths(bytes: &[u8], rewrite_paths: &impl Fn(&str) -> String) -> Vec<u8> {
    match std::str::from_utf8(bytes) {
        Ok(s) => rewrite_paths(s).into_bytes(),
        Err(_) => bytes.to_vec(),
    }
}

fn strip_path_prefix_ci<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() || path.len() < prefix.len() {
        return None;
    }
    if !path.is_char_boundary(prefix.len()) {
        return None;
    }
    if !path[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = &path[prefix.len()..];
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

pub fn norm_path(p: &str, target_root: &Path, out_dir: &Path) -> String {
    let ps = p.replace('\\', "/");
    let ts = target_root
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let os = out_dir
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    if let Some(rest) = strip_path_prefix_ci(&ps, &os) {
        return format!("<OUT>{rest}");
    }
    if let Some(rest) = strip_path_prefix_ci(&ps, &ts) {
        return format!("<TARGET>{rest}");
    }
    ps
}

fn denorm_path(p: &str, target_root: &Path, out_dir: &Path) -> String {
    let join = |base: &Path, rest: &str| {
        let base_s = base.to_string_lossy();
        let trimmed = base_s.trim_end_matches(['\\', '/']);
        if cfg!(windows) {
            format!("{trimmed}{}", rest.replace('/', "\\"))
        } else {
            format!("{trimmed}{rest}")
        }
    };
    if let Some(rest) = p.strip_prefix("<OUT>") {
        return join(out_dir, rest);
    }
    if let Some(rest) = p.strip_prefix("<TARGET>") {
        return join(target_root, rest);
    }
    p.to_string()
}

fn denorm_path_buf(p: &str, target_root: &Path, out_dir: &Path) -> PathBuf {
    PathBuf::from(denorm_path(p, target_root, out_dir))
}

pub fn stats(cas_dir: &Path) -> CacheStats {
    let mut st = CacheStats::default();
    let entries_root = cas_dir.join("entries");
    let Ok(prefixes) = fs::read_dir(entries_root) else {
        return st;
    };
    for p in prefixes.flatten() {
        let Ok(buckets) = fs::read_dir(p.path()) else {
            continue;
        };
        for b in buckets.flatten() {
            st.primary_buckets += 1;
            let Ok(subs) = fs::read_dir(b.path()) else {
                continue;
            };
            for sub in subs.flatten() {
                if !sub.path().is_dir() {
                    continue;
                }
                st.total_entries += 1;
                if let Ok(manifest) = fs::read_to_string(sub.path().join("manifest.tsv")) {
                    for line in manifest.lines() {
                        if let Some(sz) = line.split('\t').nth(2).and_then(|s| s.parse::<u64>().ok()) {
                            st.total_bytes += sz;
                        }
                    }
                }
            }
        }
    }
    st
}

pub fn clear(cas_dir: &Path) -> io::Result<()> {
    let entries_root = cas_dir.join("entries");
    if entries_root.exists() {
        fs::remove_dir_all(entries_root)?;
    }
    Ok(())
}

/// Evict least-recently-used CAS entries when total bytes exceed `max_bytes`,
/// pruning down to 85% of `max_bytes` to avoid thrashing on every write.
/// If `max_bytes == 0`, eviction is disabled. Returns `(removed_entries, freed_bytes)`.
pub fn prune_to_limit(cas_dir: &Path, max_bytes: u64) -> io::Result<(usize, u64)> {
    if max_bytes == 0 {
        return Ok((0, 0));
    }
    let entries_root = cas_dir.join("entries");
    if !entries_root.is_dir() {
        return Ok((0, 0));
    }

    let mut entries: Vec<(PathBuf, u64, u64)> = Vec::new();
    let mut total_bytes: u64 = 0;

    for p in fs::read_dir(&entries_root)?.flatten() {
        let p_path = p.path();
        if !p_path.is_dir() {
            continue;
        }
        let Ok(buckets) = fs::read_dir(&p_path) else {
            continue;
        };
        for b in buckets.flatten() {
            let b_path = b.path();
            if !b_path.is_dir() {
                continue;
            }
            let Ok(subs) = fs::read_dir(&b_path) else {
                continue;
            };
            for sub in subs.flatten() {
                let s_path = sub.path();
                if !s_path.is_dir() {
                    continue;
                }
                let name = sub.file_name().to_string_lossy().to_string();
                if name.starts_with(".tmp-") {
                    continue;
                }
                let mut sz: u64 = 0;
                if let Ok(manifest) = fs::read_to_string(s_path.join("manifest.tsv")) {
                    for line in manifest.lines() {
                        if let Some(v) = line.split('\t').nth(2).and_then(|s| s.parse::<u64>().ok()) {
                            sz = sz.saturating_add(v);
                        }
                    }
                }
                let ts = read_last_used_secs(&s_path);
                total_bytes = total_bytes.saturating_add(sz);
                entries.push((s_path, ts, sz));
            }
        }
    }

    if total_bytes <= max_bytes {
        return Ok((0, 0));
    }

    let target_bytes = (max_bytes / 100) * 85 + ((max_bytes % 100) * 85) / 100;
    entries.sort_by_key(|(_, ts, _)| *ts);

    let mut removed = 0usize;
    let mut freed = 0u64;
    for (dir, _, sz) in entries {
        if total_bytes <= target_bytes {
            break;
        }
        if fs::remove_dir_all(&dir).is_ok() {
            removed += 1;
            freed = freed.saturating_add(sz);
            total_bytes = total_bytes.saturating_sub(sz);
            // Best-effort cleanup of empty parent bucket / prefix dirs.
            if let Some(bucket) = dir.parent()
                && fs::remove_dir(bucket).is_ok()
                && let Some(prefix) = bucket.parent()
            {
                let _ = fs::remove_dir(prefix);
            }
        }
    }
    Ok((removed, freed))
}

/// Opportunistically run `prune_to_limit` at most once per `AUTO_PRUNE_INTERVAL_SECS`.
pub fn maybe_auto_prune(cas_dir: &Path) {
    let limit = max_cache_bytes();
    if limit == 0 {
        return;
    }
    let marker = cas_dir.join(".last_prune");
    let now = now_unix_secs();
    if let Ok(s) = fs::read_to_string(&marker)
        && let Ok(last) = s.trim().parse::<u64>()
        && now.saturating_sub(last) < AUTO_PRUNE_INTERVAL_SECS
    {
        return;
    }
    let _ = fs::write(&marker, format!("{now}\n"));
    let _ = prune_to_limit(cas_dir, limit);
}
