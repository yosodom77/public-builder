//! High-level Cargo launcher (`cargo-fast build|test|check|run|clippy|live|status|cache-clear`).
//! Pure CPU, zero GPU dependencies. Chains cleanly with:
//! - `--nightly-fast`: newest installed nightly + `--jobs-frontend=8` + `-Zhint-mostly-unused`
//! - `--lazy`: `rust-turbo-driver` (skips dead dep codegen & redundant dep borrowck)
//! - `--cranelift`: routes debug (`opt-level=0`) builds to Cranelift backend
//! - `live`: forwards directly to `rust-live-patch` for ~64ms warm Windows edits

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cas;

const DEFAULT_TURBO_DRIVER: &str = "";
const DEFAULT_LIVE_PATCH: &str = "";
const DEFAULT_WINDOWS_TRIMMED: &str = "";

pub fn run_launcher(subcmd: &str, args: &[String]) -> i32 {
    match subcmd {
        "status" => {
            let dir = cas::default_cas_dir(None);
            let st = cas::stats(&dir);
            let cap = cas::max_cache_bytes();
            let cap_label = if cap == 0 {
                "unlimited".to_string()
            } else {
                format!("{:.2} GiB", cap as f64 / (1024.0 * 1024.0 * 1024.0))
            };
            let drv_label = if DEFAULT_TURBO_DRIVER.is_empty() { "env-only" } else { DEFAULT_TURBO_DRIVER };
            let lp_label = if DEFAULT_LIVE_PATCH.is_empty() { "env-only" } else { DEFAULT_LIVE_PATCH };
            println!(
                "cargo-fast CAS: {}\n  primary keys: {}\n  stored entries: {}\n  stored bytes: {:.2} MiB\n  max cap:      {}\n  turbo driver: {} ({})\n  live patch:   {} ({})",
                dir.display(),
                st.primary_buckets,
                st.total_entries,
                st.total_bytes as f64 / (1024.0 * 1024.0),
                cap_label,
                drv_label,
                if !DEFAULT_TURBO_DRIVER.is_empty() && Path::new(DEFAULT_TURBO_DRIVER).is_file() { "ready" } else { "unset" },
                lp_label,
                if !DEFAULT_LIVE_PATCH.is_empty() && Path::new(DEFAULT_LIVE_PATCH).is_file() { "ready" } else { "unset" },
            );
            0
        }
        "cache-prune" => {
            let dir = cas::default_cas_dir(None);
            let cap = cas::max_cache_bytes();
            match cas::prune_to_limit(&dir, cap) {
                Ok((removed, freed)) => {
                    let st = cas::stats(&dir);
                    let cap_label = if cap == 0 {
                        "unlimited".to_string()
                    } else {
                        format!("{:.2} GiB", cap as f64 / (1024.0 * 1024.0 * 1024.0))
                    };
                    println!(
                        "cargo-fast: pruned {} entries ({:.2} MiB freed), remaining {:.2} MiB / {}",
                        removed,
                        freed as f64 / (1024.0 * 1024.0),
                        st.total_bytes as f64 / (1024.0 * 1024.0),
                        cap_label,
                    );
                    0
                }
                Err(e) => {
                    eprintln!("cargo-fast: prune failed: {e}");
                    1
                }
            }
        }
        "cache-clear" => {
            let dir = cas::default_cas_dir(None);
            match cas::clear(&dir) {
                Ok(()) => {
                    println!("cargo-fast: cleared {}", dir.display());
                    0
                }
                Err(e) => {
                    eprintln!("cargo-fast: clear failed: {e}");
                    1
                }
            }
        }
        "live" => run_live_patch(args),
        "build" | "test" | "check" | "run" | "clippy" => run_cargo(subcmd, args),
        other => {
            eprintln!("cargo-fast: unknown subcommand '{other}' (expected build|test|check|run|clippy|live|status|cache-prune|cache-clear)");
            2
        }
    }
}

fn run_live_patch(args: &[String]) -> i32 {
    let exe = std::env::var("CARGO_FAST_LIVE_PATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_LIVE_PATCH));
    if !exe.is_file() {
        eprintln!("cargo-fast live: missing binary at {}", exe.display());
        return 1;
    }
    match Command::new(exe).args(args).status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("cargo-fast live: failed to launch: {e}");
            1
        }
    }
}

fn nightly_sysroot_bin(toolchain: &str) -> Option<PathBuf> {
    let out = Command::new("rustc")
        .arg(format!("+{toolchain}"))
        .arg("--print")
        .arg("sysroot")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let bin = PathBuf::from(root).join("bin");
    bin.is_dir().then_some(bin)
}

fn has_toolchain(name: &str) -> bool {
    let Ok(out) = Command::new("rustup").args(["toolchain", "list"]).output() else {
        return false;
    };
    let s = String::from_utf8_lossy(&out.stdout);
    s.lines().any(|l| l.starts_with(name))
}

/// Resolve the real full `rustc` executable path via `rustup which` (with optional toolchain)
/// or `PATH` lookup so `cas::rustc_version_digest` can stat the binary and populate the disk cache
/// on both Windows and Linux.
pub(crate) fn resolve_rustc_path(toolchain: Option<&str>) -> Option<PathBuf> {
    let mut cmd = Command::new("rustup");
    cmd.arg("which");
    if let Some(tc) = toolchain {
        cmd.arg("--toolchain").arg(tc);
    }
    cmd.arg("rustc");
    if let Ok(out) = cmd.output()
        && out.status.success()
    {
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_file() {
            return Some(p);
        }
    }

    let bin_name = if cfg!(windows) { "rustc.exe" } else { "rustc" };
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Check if `Cargo.lock` (in `start_dir` or an ancestor directory) declares package
/// `windows` at exact version `0.62.2`.
pub(crate) fn cargo_lock_has_windows_0622(start_dir: &Path) -> bool {
    let mut dir = Some(start_dir);
    while let Some(d) = dir {
        let lock = d.join("Cargo.lock");
        if lock.is_file() {
            if let Ok(content) = std::fs::read_to_string(&lock) {
                return lock_text_has_package(&content, "windows", "0.62.2");
            }
            return false;
        }
        dir = d.parent();
    }
    false
}

pub(crate) fn lock_text_has_package(content: &str, target_name: &str, target_ver: &str) -> bool {
    let mut name: Option<&str> = None;
    let mut version: Option<&str> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            if name == Some(target_name) && version == Some(target_ver) {
                return true;
            }
            name = None;
            version = None;
        } else if let Some(rest) = line.strip_prefix("name = ") {
            name = rest.trim().strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        } else if let Some(rest) = line.strip_prefix("version = ") {
            version = rest.trim().strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        }
    }
    name == Some(target_name) && version == Some(target_ver)
}

/// Return the ready `windows-trimmed` directory path if it exists and has generated projection
/// sources (`projection` or `src/Windows`).
fn ready_windows_trimmed_path() -> (PathBuf, bool) {
    let path = std::env::var("CARGO_FAST_WINDOWS_TRIMMED")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WINDOWS_TRIMMED));
    let has_manifest = path.join("Cargo.toml").is_file();
    let has_proj = path.join("projection").is_dir() || path.join("src").join("Windows").is_dir();
    (path, has_manifest && has_proj)
}

fn run_cargo(subcmd: &str, args: &[String]) -> i32 {
    let mut nightly_fast = false;
    let mut lazy = false;
    let mut cranelift = false;
    let mut auto_windows = std::env::var("CARGO_FAST_AUTO_WINDOWS").as_deref() == Ok("1");
    let mut driver: Option<String> = None;
    let mut cargo_args = Vec::new();
    let mut is_release = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--nightly-fast" => nightly_fast = true,
            "--lazy" => {
                lazy = true;
                nightly_fast = true;
            }
            "--cranelift" => {
                cranelift = true;
                nightly_fast = true;
            }
            "--auto-windows" => auto_windows = true,
            "--driver" => {
                if let Some(d) = args.get(i + 1) {
                    driver = Some(d.clone());
                    i += 1;
                }
            }
            "--release" => {
                is_release = true;
                cargo_args.push(args[i].clone());
            }
            _ => cargo_args.push(args[i].clone()),
        }
        i += 1;
    }

    let self_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cargo-fast: cannot locate own exe: {e}");
            return 1;
        }
    };

    let mut cmd = Command::new("cargo");
    let use_nightly = nightly_fast && !is_release;
    let mut chosen_toolchain = "nightly".to_string();

    if use_nightly {
        // rust-turbo-driver / cranelift link against the `nightly` toolchain sysroot (1.98.0-nightly).
        // Pure `--nightly-fast` uses the newest LLVM 23 nightly (`nightly-2026-11-10`) if installed.
        if !lazy && !cranelift && has_toolchain("nightly-2026-11-10") {
            chosen_toolchain = "nightly-2026-11-10".to_string();
        }
        cmd.arg(format!("+{chosen_toolchain}"));
    }

    cmd.arg(subcmd);

    // Optional zero-edit global patch for windows 0.62.2 -> windows-trimmed.
    if auto_windows {
        let already_patched = cargo_args
            .iter()
            .any(|a| a.contains("patch.crates-io.windows.path"));
        if !already_patched
            && let Ok(cwd) = std::env::current_dir()
            && cargo_lock_has_windows_0622(&cwd)
        {
            let (wt_path, ready) = ready_windows_trimmed_path();
            if ready {
                let toml_path = wt_path.to_string_lossy().replace('\\', "/");
                cmd.arg("--config")
                    .arg(format!("patch.crates-io.windows.path=\"{toml_path}\""));
            } else {
                eprintln!(
                    "cargo-fast: --auto-windows skipped (windows-trimmed not ready at {})",
                    wt_path.display()
                );
            }
        }
    }

    cmd.args(&cargo_args);
    cmd.env("RUSTC_WRAPPER", wrapper_shim_value(&self_exe));

    // Precompute `rustc -vV` digest once in the launcher so child wrapper invocations
    // never spawn `rustc -vV` per crate across large workspaces.
    let use_custom_driver = use_nightly && (lazy || driver.is_some());
    if !use_custom_driver {
        let cas_dir = cas::default_cas_dir(None);
        let tc_opt = use_nightly.then_some(chosen_toolchain.as_str());
        if let Some(rustc_path) = resolve_rustc_path(tc_opt) {
            let rustc_str = rustc_path.to_string_lossy();
            if let Ok(digest) = cas::rustc_version_digest(&rustc_str, &cas_dir) {
                cmd.env("CARGO_FAST_RUSTC_VER_HASH", digest);
            }
        } else if use_nightly {
            if let Ok(out) = Command::new("rustc")
                .arg(format!("+{chosen_toolchain}"))
                .arg("-vV")
                .output()
                && out.status.success()
            {
                let mut h = crate::hash::Hasher::new();
                h.update(&out.stdout);
                cmd.env("CARGO_FAST_RUSTC_VER_HASH", h.finalize_hex());
            }
        } else if let Ok(digest) = cas::rustc_version_digest("rustc", &cas_dir) {
            cmd.env("CARGO_FAST_RUSTC_VER_HASH", digest);
        }
    }

    if use_nightly && (lazy || driver.is_some()) {
        let drv = driver.unwrap_or_else(|| DEFAULT_TURBO_DRIVER.to_string());
        if !drv.is_empty() && Path::new(&drv).is_file() {
            cmd.env("CARGO_FAST_DRIVER", &drv);
            if lazy {
                cmd.env("RUST_TURBO_LAZY", "1");
            }
            if cranelift {
                cmd.env("RUST_TURBO_CRANELIFT", "1");
            }
            // Append (never prepend!) nightly sysroot bin so `cargo` still resolves rustup's shim
            // while child rust-turbo-driver finds `rustc_driver-*.dll`.
            if let Some(bin_dir) = nightly_sysroot_bin(&chosen_toolchain) {
                let prev = std::env::var("PATH").unwrap_or_default();
                let sep = if cfg!(windows) { ";" } else { ":" };
                cmd.env("PATH", format!("{prev}{sep}{}", bin_dir.display()));
            }
        } else {
            eprintln!("cargo-fast: warning: driver not found at {drv}; running stock rustc");
        }
    } else if use_nightly && cranelift {
        let mut flags = std::env::var("RUSTFLAGS").unwrap_or_default();
        if !flags.contains("codegen-backend") {
            if !flags.is_empty() {
                flags.push(' ');
            }
            flags.push_str("-Zcodegen-backend=cranelift");
        }
        cmd.env("RUSTFLAGS", flags);
    }

    // Opt-in parallel frontend + lazy-unused hints for dev builds only!
    if use_nightly {
        let mut flags = std::env::var("RUSTFLAGS").unwrap_or_default();
        if chosen_toolchain == "nightly-2026-11-10" && !flags.contains("jobs-frontend") {
            let jobs = std::env::var("CARGO_FAST_FRONTEND_JOBS").unwrap_or_else(|_| "8".to_string());
            if !flags.is_empty() {
                flags.push(' ');
            }
            flags.push_str(&format!("-Zunstable-options --jobs-frontend={jobs}"));
        }
        if std::env::var("CARGO_FAST_MOSTLY_UNUSED").as_deref() != Ok("0")
            && !flags.contains("hint-mostly-unused")
        {
            if !flags.is_empty() {
                flags.push(' ');
            }
            flags.push_str("-Zhint-mostly-unused");
        }
        if !flags.is_empty() {
            cmd.env("RUSTFLAGS", flags);
        }
    }

    let code = match cmd.status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("cargo-fast: failed to run cargo: {e}");
            1
        }
    };
    let _ = cas::prune_to_limit(&cas::default_cas_dir(None), cas::max_cache_bytes());
    code
}

/// Cargo's `RUSTC_WRAPPER` takes a single executable path (no inline flags).
/// When invoked by Cargo with `argv[1] == rustc`, `main.rs` auto-detects wrapper mode.
fn wrapper_shim_value(self_exe: &Path) -> &Path {
    self_exe
}
