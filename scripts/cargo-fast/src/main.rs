mod cas;
mod depfile;
mod hash;
mod launcher;
mod wrapper;

#[cfg(test)]
mod tests;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!(
            "cargo-fast 0.1.0 — pure-CPU, universal, sound content-addressed Cargo wrapper\n\
             Usage:\n\
               cargo-fast build [--nightly-fast] [--lazy] [--cranelift] [--auto-windows] [--driver PATH] [cargo args...]\n\
               cargo-fast test  [--nightly-fast] [--lazy] [--cranelift] [--auto-windows] [--driver PATH] [cargo args...]\n\
               cargo-fast check [--nightly-fast] [--lazy] [--cranelift] [--auto-windows] [--driver PATH] [cargo args...]\n\
               cargo-fast run   [--nightly-fast] [--lazy] [--cranelift] [--auto-windows] [--driver PATH] [cargo args...]\n\
               cargo-fast live  [rust-live-patch args...]\n\
               cargo-fast status\n\
               cargo-fast cache-prune\n\
               cargo-fast cache-clear\n\
             As RUSTC_WRAPPER: cargo-fast <rustc> <args...>"
        );
        std::process::exit(2);
    }

    // Explicit wrapper mode.
    if args[0] == "--wrapper" {
        std::process::exit(wrapper::run_wrapper(&args[1..]));
    }

    // Auto-detect Cargo's RUSTC_WRAPPER invocation (first arg is rustc or clippy-driver/rustc-like path).
    let first_lower = std::path::Path::new(&args[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if first_lower == "rustc" || first_lower == "rustc.exe" {
        std::process::exit(wrapper::run_wrapper(&args));
    }
    if first_lower == "clippy-driver"
        || first_lower == "clippy-driver.exe"
        || first_lower == "rustdoc"
        || first_lower == "rustdoc.exe"
        || first_lower == "miri"
        || first_lower == "miri.exe"
        || first_lower.ends_with("-driver")
        || first_lower.ends_with("-driver.exe")
    {
        let code = std::process::Command::new(&args[0])
            .args(&args[1..])
            .status()
            .map(|s| s.code().unwrap_or(1))
            .unwrap_or(1);
        std::process::exit(code);
    }

    std::process::exit(launcher::run_launcher(&args[0], &args[1..]));
}
