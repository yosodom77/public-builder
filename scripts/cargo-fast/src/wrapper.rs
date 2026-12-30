//! `RUSTC_WRAPPER` implementation for cargo-fast.
//! Soundly caches ALL crate types (`rlib`, `proc-macro`, `bin`, `cdylib`, `dylib`, `staticlib`)
//! using full SHA-256 content hashes of args, env, `--extern` inputs, `OUT_DIR`, and `.d` depfiles.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::cas::{self, ArtifactSpec};
use crate::depfile;
use crate::hash::Hasher;

pub fn run_wrapper(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("cargo-fast --wrapper: missing rustc command");
        return 2;
    }
    let rustc = &args[0];
    let rustc_args = &args[1..];

    if std::env::var("CARGO_FAST_DISABLE").as_deref() == Ok("1") || should_passthrough(rustc_args) {
        return exec_passthrough(rustc, rustc_args);
    }

    // Optional chaining into a custom rustc driver (e.g. Claude's rust-turbo-driver).
    let custom_driver = std::env::var("CARGO_FAST_DRIVER")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let has_custom_driver = custom_driver.is_some();
    let effective_rustc = custom_driver.unwrap_or_else(|| rustc.clone());

    let out_dir_flag = find_flag_value(rustc_args, "--out-dir").map(PathBuf::from);
    let Some(out_dir) = out_dir_flag else {
        return exec_passthrough(&effective_rustc, rustc_args);
    };
    let target_root = infer_target_root(&out_dir);
    let cas_dir = cas::default_cas_dir(Some(&target_root));

    // Inject deterministic /Brepro on Windows MSVC targets (including host proc-macros!). Never on another
    // target: a wasm32 or windows-gnu link has another linker, which takes /Brepro for a file and fails.
    let mut final_args: Vec<String> = rustc_args.to_vec();
    let msvc = find_flag_value(&final_args, "--target").is_none_or(|target| target.contains("msvc"));
    if cfg!(windows) && msvc && !has_brepro(&final_args) && wants_link(&final_args) {
        final_args.push("-C".to_string());
        final_args.push("link-arg=/Brepro".to_string());
    }

    let rustc_ver = match std::env::var("CARGO_FAST_RUSTC_VER_HASH")
        .ok()
        .filter(|s| cas::is_sha256_hex(s))
    {
        Some(h) if !has_custom_driver => h,
        _ => match cas::rustc_version_digest(&effective_rustc, &cas_dir) {
            Ok(v) => v,
            Err(_) => return exec_passthrough(&effective_rustc, &final_args),
        },
    };

    let primary_key = match compute_primary_key(&rustc_ver, &final_args, &target_root, &out_dir) {
        Ok(k) => k,
        Err(_) => return exec_passthrough(&effective_rustc, &final_args),
    };

    let norm_fn = |p: &str| cas::norm_path(p, &target_root, &out_dir);
    let rewrite_paths = |raw: &str| cas::rewrite_text_paths(raw, &target_root, &out_dir);

    // Fast path: check CAS for an entry whose ENTIRE recorded `.d` input graph matches byte-for-byte.
    if let Some((stdout, stderr)) = cas::find_and_restore(
        &cas_dir,
        &primary_key,
        &target_root,
        &out_dir,
        norm_fn,
        |raw| rewrite_paths(raw),
    ) {
        let _ = io::stdout().write_all(&stdout);
        let _ = io::stderr().write_all(&stderr);
        if std::env::var("CARGO_FAST_LOG").as_deref() == Ok("1") {
            let krate = find_flag_value(&final_args, "--crate-name").unwrap_or("?");
            eprintln!("[cargo-fast] HIT  {krate}");
        }
        record_stat("HIT", &final_args);
        return 0;
    }

    // Cache miss: execute rustc and record all emitted outputs + depfile dependencies.
    let output = match Command::new(&effective_rustc)
        .args(&final_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("cargo-fast: failed to spawn {effective_rustc}: {e}");
            return 1;
        }
    };

    let _ = io::stdout().write_all(&output.stdout);
    let _ = io::stderr().write_all(&output.stderr);

    let code = output.status.code().unwrap_or(1);
    if code != 0 {
        return code;
    }
    record_stat("MISS", &final_args);

    if let Some((dep_files, artifacts)) = collect_outputs_and_deps(&final_args, &target_root, &out_dir)
        && let Some(dep_sig) = cas::hash_dep_list(&dep_files, norm_fn)
    {
        let norm_deps: Vec<String> = dep_files.iter().map(|p| norm_fn(p)).collect();
        let _ = cas::store_entry(&cas::StoreRequest {
            cas_dir: &cas_dir,
            primary_key: &primary_key,
            dep_sig: &dep_sig,
            norm_deps: &norm_deps,
            artifacts: &artifacts,
            stdout: &output.stdout,
            stderr: &output.stderr,
            target_root: &target_root,
            out_dir: &out_dir,
        });
        if std::env::var("CARGO_FAST_LOG").as_deref() == Ok("1") {
            let krate = find_flag_value(&final_args, "--crate-name").unwrap_or("?");
            eprintln!("[cargo-fast] MISS {krate} ({} deps, {} outputs)", dep_files.len(), artifacts.len());
        }
    }

    0
}

fn should_passthrough(args: &[String]) -> bool {
    if args.is_empty() {
        return true;
    }
    for a in args {
        if a == "-vV" || a == "-V" || a == "--version" || a == "--print" || a.starts_with("--print=") || a == "-" {
            return true;
        }
    }
    // Skip build-script executions' `--crate-name ___` probes.
    if find_flag_value(args, "--crate-name") == Some("___") {
        return true;
    }
    // Require explicit --out-dir and --emit containing something cacheable.
    find_flag_value(args, "--out-dir").is_none()
}

fn has_brepro(args: &[String]) -> bool {
    args.iter().any(|a| a.to_ascii_lowercase().contains("/brepro"))
}

fn wants_link(args: &[String]) -> bool {
    let mut has_emit_link = false;
    let mut crate_types: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(v) = a.strip_prefix("--emit=") {
            if v.split(',').any(|p| p == "link") {
                has_emit_link = true;
            }
        } else if a == "--emit"
            && let Some(v) = args.get(i + 1)
        {
            if v.split(',').any(|p| p == "link") {
                has_emit_link = true;
            }
            i += 2;
            continue;
        } else if let Some(v) = a.strip_prefix("--crate-type=") {
            crate_types.extend(v.split(','));
        } else if a == "--crate-type"
            && let Some(v) = args.get(i + 1)
        {
            crate_types.extend(v.split(','));
            i += 2;
            continue;
        }
        i += 1;
    }
    if !has_emit_link {
        return false;
    }
    // Missing `--crate-type` defaults to `bin`, which links.
    if crate_types.is_empty() {
        return true;
    }
    crate_types.iter().any(|ct| !matches!(*ct, "rlib" | "lib"))
}

fn exec_passthrough(rustc: &str, args: &[String]) -> i32 {
    match Command::new(rustc).args(args).status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("cargo-fast: failed to run {rustc}: {e}");
            1
        }
    }
}

pub(crate) fn infer_target_root(out_dir: &Path) -> PathBuf {
    // Support both classic Cargo layout:
    //   `<target>/<profile>/deps`
    //   `<target>/<triple>/<profile>/deps`
    //   `<target>/<profile>/build/<pkg>-<hash>`
    // and Cargo 1.100+ new layout:
    //   `<target>/<profile>/build/<pkg>/<hash>/out`
    //   `<target>/<triple>/<profile>/build/<pkg>/<hash>/out`
    let mut cur = out_dir;
    while let Some(name) = cur.file_name().and_then(|s| s.to_str()) {
        if name == "build"
            && let Some(profile_dir) = cur.parent()
        {
            return strip_profile_and_triple(profile_dir);
        }
        if name == "deps"
            && let Some(profile_dir) = cur.parent()
        {
            return strip_profile_and_triple(profile_dir);
        }
        if matches!(name, "debug" | "release")
            && cur.parent().is_some()
        {
            return strip_profile_and_triple(cur);
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    out_dir.to_path_buf()
}

fn looks_like_target_triple(name: &str) -> bool {
    const ARCH_PREFIXES: &[&str] = &[
        "x86_64-",
        "aarch64-",
        "i686-",
        "i586-",
        "arm-",
        "armv7-",
        "thumbv",
        "wasm32-",
        "wasm64-",
        "riscv32",
        "riscv64",
        "powerpc",
        "s390x-",
        "loongarch64-",
        "mips",
        "sparc",
        "nvptx",
        "bpf",
    ];
    ARCH_PREFIXES.iter().any(|p| name.starts_with(p)) && name.contains('-')
}

fn strip_profile_and_triple(profile_dir: &Path) -> PathBuf {
    // `<target>/<profile>` -> `<target>`
    let Some(parent) = profile_dir.parent() else {
        return profile_dir.to_path_buf();
    };
    // If `<parent>` looks like a target triple (e.g. `x86_64-pc-windows-msvc`), step up one more
    // level to `<target>`, provided `<parent>` has a grandparent.
    if let Some(pname) = parent.file_name().and_then(|s| s.to_str())
        && looks_like_target_triple(pname)
        && let Some(target) = parent.parent()
    {
        return target.to_path_buf();
    }
    parent.to_path_buf()
}

fn record_stat(kind: &str, args: &[String]) {
    if let Ok(path) = std::env::var("CARGO_FAST_STATS_FILE")
        && !path.trim().is_empty()
    {
        let krate = find_flag_value(args, "--crate-name").unwrap_or("?");
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{kind} {krate}");
        }
    }
}

fn norm_arg(a: &str, target_root: &Path, out_dir: &Path) -> String {
    if let Some((prefix, val)) = a.split_once('=') {
        format!("{prefix}={}", cas::norm_path(val, target_root, out_dir))
    } else {
        cas::norm_path(a, target_root, out_dir)
    }
}

pub(crate) fn compute_primary_key(
    rustc_ver: &str,
    args: &[String],
    target_root: &Path,
    out_dir: &Path,
) -> io::Result<String> {
    let mut h = Hasher::new();
    h.update_str("cargo-fast-v1");
    h.update_str(rustc_ver);

    let is_linking = wants_link(args);

    // Hash normalized arguments + FULL contents of every `--extern` file and `@response` file.
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        // Skip incremental dir flag since clean-target builds differ here.
        if a == "-C" && args.get(i + 1).is_some_and(|v| v.starts_with("incremental=")) {
            i += 2;
            continue;
        }
        if a.starts_with("-Cincremental=") {
            i += 1;
            continue;
        }
        if let Some(stripped) = a.strip_prefix('@') {
            let resp_path = Path::new(stripped);
            if resp_path.is_file() {
                h.update_str("@resp");
                let _ = h.update_file(resp_path)?;
                i += 1;
                continue;
            }
        }
        if a == "--extern"
            && let Some(val) = args.get(i + 1)
        {
            h.update_str("--extern");
            if let Some((name, path_str)) = val.split_once('=') {
                h.update_str(name);
                let p = Path::new(path_str);
                // Cargo pipelining passes `.rmeta` during cold builds and `.rlib` during warm
                // builds (once both are restored). Non-linking rlib/lib crates only read `.rmeta`,
                // so normalize to the sibling `.rmeta` when available to avoid pipelining misses.
                let hash_path = if !is_linking
                    && p.extension().is_some_and(|e| e == "rlib")
                    && p.with_extension("rmeta").is_file()
                {
                    p.with_extension("rmeta")
                } else {
                    p.to_path_buf()
                };
                if hash_path.is_file() {
                    let len = h.update_file(&hash_path)?;
                    h.update(&len.to_le_bytes());
                } else {
                    h.update_str(&cas::norm_path(path_str, target_root, out_dir));
                }
            } else {
                h.update_str(val);
            }
            i += 2;
            continue;
        }
        h.update_str(&norm_arg(a, target_root, out_dir));
        i += 1;
    }

    // Hash ALL relevant environment variables deterministically.
    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if k.starts_with("CARGO_FEATURE_")
            || k.starts_with("CARGO_CFG_")
            || k.starts_with("CARGO_PKG_")
            || k == "RUSTFLAGS"
            || k == "CARGO_ENCODED_RUSTFLAGS"
            || k == "OPT_LEVEL"
            || k == "DEBUG"
            || k == "PROFILE"
            || k == "TARGET"
            || k == "HOST"
        {
            env_map.insert(k, cas::norm_path(&v, target_root, out_dir));
        }
    }
    for (k, v) in env_map {
        h.update_str(&k);
        h.update_str(&v);
    }

    // Hash ALL files inside OUT_DIR completely (name + full SHA-256 bytes).
    if let Ok(cargo_out) = std::env::var("OUT_DIR") {
        let p = Path::new(&cargo_out);
        if p.is_dir() {
            h.update_str("<ENV_OUT_DIR>");
            hash_dir_recursive(p, p, &mut h)?;
        }
    }

    Ok(h.finalize_hex())
}

fn hash_dir_recursive(root: &Path, dir: &Path, h: &mut Hasher) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let p = ent.path();
        let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
        if p.is_dir() {
            hash_dir_recursive(root, &p, h)?;
        } else if p.is_file() {
            h.update_str(&rel);
            let len = h.update_file(&p)?;
            h.update(&len.to_le_bytes());
        }
    }
    Ok(())
}

fn find_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).map(|s| s.as_str());
        }
        if let Some(rest) = args[i].strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
            return Some(rest);
        }
        i += 1;
    }
    None
}

fn collect_outputs_and_deps(
    args: &[String],
    target_root: &Path,
    out_dir: &Path,
) -> Option<(Vec<String>, Vec<ArtifactSpec>)> {
    let crate_name = find_flag_value(args, "--crate-name")?;
    let extra = args
        .iter()
        .find_map(|a| {
            a.strip_prefix("extra-filename=")
                .or_else(|| a.strip_prefix("-Cextra-filename="))
        })
        .unwrap_or("");
    let stem = format!("{crate_name}{extra}");

    let mut artifacts = Vec::new();
    let mut depfile_path: Option<PathBuf> = None;

    // Collect every file inside out_dir matching this crate's stem (or lib<stem>).
    let lib_stem = format!("lib{stem}");
    if let Ok(rd) = fs::read_dir(out_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let fname = ent.file_name().to_string_lossy().to_string();
            let base = fname.split('.').next().unwrap_or("");
            if base == stem || base == lib_stem {
                let is_d = fname.ends_with(".d");
                if is_d {
                    depfile_path = Some(p.clone());
                }
                let norm_key = cas::norm_path(&p.to_string_lossy(), target_root, out_dir);
                artifacts.push(ArtifactSpec {
                    path: p,
                    norm_key,
                    is_depfile: is_d,
                });
            }
        }
    }

    if artifacts.is_empty() {
        return None;
    }

    let mut deps = Vec::new();
    if let Some(dp) = depfile_path
        && let Ok(content) = fs::read_to_string(&dp)
    {
        deps = depfile::existing_dep_files(&dp, &content);
    }

    // Always include the crate root source file even if `.d` wasn't emitted.
    if let Some(src) = args.iter().find(|a| a.ends_with(".rs") && Path::new(a.as_str()).is_file())
        && !deps.contains(src)
    {
        deps.push(src.clone());
        deps.sort();
    }

    // If we have zero input files tracked, refuse to cache (fail safe).
    if deps.is_empty() {
        return None;
    }

    Some((deps, artifacts))
}
