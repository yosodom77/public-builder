use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cas;
use crate::depfile;
use crate::hash;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("cargo-fast-test-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn sha256_nist_vectors() {
    assert_eq!(
        hash::to_hex(&hash::hash_bytes(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hash::to_hex(&hash::hash_bytes(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn depfile_parser_handles_windows_paths_and_continuations() {
    let raw = "D:\\proj\\target\\debug\\deps\\libfoo.rlib: \\\n\
               D:\\proj\\src\\lib.rs D:\\proj\\src\\my\\ file.rs D:\\proj\\assets\\logo.png\n";
    let deps = depfile::parse_depfile(raw);
    assert_eq!(deps.len(), 3, "deps={deps:?}");
    assert!(deps.contains(&"D:\\proj\\src\\lib.rs".to_string()));
    assert!(deps.contains(&"D:\\proj\\src\\my file.rs".to_string()));
    assert!(deps.contains(&"D:\\proj\\assets\\logo.png".to_string()));
}

#[test]
fn cas_detects_middle_byte_mutation_and_restores_across_targets() {
    let root = temp_dir("cas-soundness");
    let cas_dir = root.join("cas");
    let target_a = root.join("target_a");
    let out_a = target_a.join("debug").join("deps");
    let target_b = root.join("target_b");
    let out_b = target_b.join("debug").join("deps");
    fs::create_dir_all(&out_a).unwrap();
    fs::create_dir_all(&out_b).unwrap();

    // Create a 32 KiB dependency file (bigger than cargo-gpu's 4 KB head+tail bug!).
    let mut big_dep = vec![0xAAu8; 32768];
    let dep_file = root.join("include_asset.bin");
    fs::write(&dep_file, &big_dep).unwrap();

    let artifact_a = out_a.join("libdemo.rlib");
    fs::write(&artifact_a, b"compiled-bytes-v1").unwrap();

    let deps = vec![dep_file.to_string_lossy().to_string()];
    let norm_a = |p: &str| cas::norm_path(p, &target_a, &out_a);
    let dep_sig = cas::hash_dep_list(&deps, norm_a).unwrap();
    let norm_deps: Vec<String> = deps.iter().map(|p| norm_a(p)).collect();

    let artifacts = [cas::ArtifactSpec {
        path: artifact_a.clone(),
        norm_key: cas::norm_path(&artifact_a.to_string_lossy(), &target_a, &out_a),
        is_depfile: false,
    }];
    cas::store_entry(&cas::StoreRequest {
        cas_dir: &cas_dir,
        primary_key: "deadbeef01",
        dep_sig: &dep_sig,
        norm_deps: &norm_deps,
        artifacts: &artifacts,
        stdout: b"out",
        stderr: b"err",
        target_root: &target_a,
        out_dir: &out_a,
    })
    .unwrap();

    // Clean target_b restore must HIT with identical bytes.
    let norm_b = |p: &str| cas::norm_path(p, &target_b, &out_b);
    let hit = cas::find_and_restore(&cas_dir, "deadbeef01", &target_b, &out_b, norm_b, |s| s.to_string());
    assert!(hit.is_some(), "expected clean-target CAS hit");
    assert_eq!(fs::read(out_b.join("libdemo.rlib")).unwrap(), b"compiled-bytes-v1");

    // Flip a SINGLE BYTE dead-center at offset 16384 (same length, same first/last 4 KB).
    big_dep[16384] ^= 0x01;
    fs::write(&dep_file, &big_dep).unwrap();
    let miss = cas::find_and_restore(&cas_dir, "deadbeef01", &target_b, &out_b, norm_b, |s| s.to_string());
    assert!(miss.is_none(), "single middle-byte mutation MUST invalidate CAS entry!");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn end_to_end_wrapper_clean_target_hit_and_include_str_invalidation() {
    let root = temp_dir("e2e-wrapper");
    let cas_dir = root.join("cas");
    let stats_file = root.join("stats.log");
    let proj = root.join("demo");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(proj.join("src").join("asset.txt"), "hello-v1").unwrap();
    fs::write(
        proj.join("src").join("main.rs"),
        "fn main() { println!(\"{}\", include_str!(\"asset.txt\")); }\n",
    )
    .unwrap();

    let exe_name = if cfg!(windows) { "cargo-fast.exe" } else { "cargo-fast" };
    let wrapper = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("release")
        .join(exe_name);
    assert!(wrapper.is_file(), "run `cargo build --release` first: missing {}", wrapper.display());

    let run_cargo = |target_name: &str| {
        let tdir = root.join(target_name);
        let out = std::process::Command::new("cargo")
            .current_dir(&proj)
            .args(["build", "--quiet"])
            .env("CARGO_TARGET_DIR", &tdir)
            .env("RUSTC_WRAPPER", &wrapper)
            .env("CARGO_FAST_CAS_DIR", &cas_dir)
            .env("CARGO_FAST_STATS_FILE", &stats_file)
            .env("CARGO_FAST_LOG", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "cargo build failed: {}", String::from_utf8_lossy(&out.stderr));
        let bin = tdir.join("debug").join(if cfg!(windows) { "demo.exe" } else { "demo" });
        let run_out = std::process::Command::new(bin).output().unwrap();
        assert!(run_out.status.success());
        (
            String::from_utf8_lossy(&run_out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    // 1. Cold build populates CAS.
    let (v1, log1) = run_cargo("t1");
    assert_eq!(v1, "hello-v1");
    assert!(log1.contains("MISS demo"), "expected MISS on cold build, got: {log1}");

    // 2. Clean target directory t2 must HIT CAS and produce identical binary!
    let (v1_hit, log2) = run_cargo("t2");
    assert_eq!(v1_hit, "hello-v1");
    assert!(log2.contains("HIT  demo"), "expected HIT on clean target t2, got: {log2}");

    // 3. Edit include_str! asset -> MUST MISS and produce updated output (zero stale hits!).
    fs::write(proj.join("src").join("asset.txt"), "hello-v2").unwrap();
    let (v2, log3) = run_cargo("t3");
    assert_eq!(v2, "hello-v2");
    assert!(log3.contains("MISS demo"), "expected MISS after include_str! edit, got: {log3}");

    // Verify CARGO_FAST_STATS_FILE recorded exact MISS/HIT/MISS lines.
    let stats_raw = fs::read_to_string(&stats_file).unwrap().replace("\r\n", "\n");
    assert_eq!(stats_raw, "MISS demo\nHIT demo\nMISS demo\n", "unexpected stats file: {stats_raw:?}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rustc_version_digest_is_cached_on_disk() {
    let root = temp_dir("rustc-ver-cache");
    let cas_dir = root.join("cas");
    let rustc_out = std::process::Command::new("rustc")
        .arg("--print")
        .arg("sysroot")
        .output()
        .unwrap();
    assert!(rustc_out.status.success());
    let sysroot = String::from_utf8_lossy(&rustc_out.stdout).trim().to_string();
    let rustc_bin = PathBuf::from(sysroot)
        .join("bin")
        .join(if cfg!(windows) { "rustc.exe" } else { "rustc" });
    let rustc_str = rustc_bin.to_string_lossy().to_string();

    let d1 = cas::rustc_version_digest(&rustc_str, &cas_dir).unwrap();
    assert!(cas::is_sha256_hex(&d1), "digest should be 64-char sha256 hex: {d1}");

    let ver_dir = cas_dir.join("rustc_ver");
    let files: Vec<_> = fs::read_dir(&ver_dir).unwrap().filter_map(|e| e.ok()).collect();
    assert_eq!(files.len(), 1, "expected exactly 1 cache file in rustc_ver/");

    // Second call must return identical digest from cache.
    let d2 = cas::rustc_version_digest(&rustc_str, &cas_dir).unwrap();
    assert_eq!(d1, d2);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn json_stderr_and_depfile_path_rewriting_roundtrip() {
    if cfg!(windows) {
        let target_a = PathBuf::from(r"D:\ws\target_a");
        let out_a = target_a.join("debug").join("deps");
        let target_b = PathBuf::from(r"D:\ws\target_b");
        let out_b = target_b.join("debug").join("deps");

        let json_line = r#"{"$message_type":"artifact","artifact":"D:\\ws\\target_a\\debug\\deps\\libdemo.rlib","emit":"link"}"#;
        let dep_line = r"D:\ws\target_a\debug\deps\libdemo.rlib: D:\ws\src\lib.rs D:\ws\target_a\debug\build\demo-1\out\gen.rs";
        let fwd_line = "warning: emitted D:/ws/target_a/debug/deps/libdemo.rlib";
        let combined = format!("{json_line}\n{dep_line}\n{fwd_line}\n");

        let norm = cas::normalize_text_paths(&combined, &target_a, &out_a);
        assert!(norm.contains(r#"<OUT>\\libdemo.rlib"#), "json path not normalized: {norm}");
        assert!(norm.contains(r"<OUT>\libdemo.rlib:"), "depfile out path not normalized: {norm}");
        assert!(norm.contains(r"<TARGET>\debug\build\demo-1\out\gen.rs"), "depfile target path not normalized: {norm}");
        assert!(norm.contains("<OUT>/libdemo.rlib"), "forward-slash path not normalized: {norm}");
        assert!(!norm.contains("target_a"), "stale target_a remained in normalized text: {norm}");

        let restored = cas::rewrite_text_paths(&norm, &target_b, &out_b);
        let expected_json = r#"{"$message_type":"artifact","artifact":"D:\\ws\\target_b\\debug\\deps\\libdemo.rlib","emit":"link"}"#;
        let expected_dep = r"D:\ws\target_b\debug\deps\libdemo.rlib: D:\ws\src\lib.rs D:\ws\target_b\debug\build\demo-1\out\gen.rs";
        let expected_fwd = r"warning: emitted D:\ws\target_b\debug\deps/libdemo.rlib";
        assert!(restored.contains(expected_json), "json line restore mismatch: {restored}");
        assert!(restored.contains(expected_dep), "dep line restore mismatch: {restored}");
        assert!(restored.contains(expected_fwd), "fwd line restore mismatch: {restored}");
        assert!(!restored.contains("<OUT>") && !restored.contains("<TARGET>"), "tokens left unrewritten: {restored}");
    } else {
        let target_a = PathBuf::from("/ws/target_a");
        let out_a = target_a.join("debug").join("deps");
        let target_b = PathBuf::from("/ws/target_b");
        let out_b = target_b.join("debug").join("deps");

        let json_line = r#"{"$message_type":"artifact","artifact":"/ws/target_a/debug/deps/libdemo.rlib","emit":"link"}"#;
        let dep_line = "/ws/target_a/debug/deps/libdemo.rlib: /ws/src/lib.rs /ws/target_a/debug/build/demo-1/out/gen.rs";
        let combined = format!("{json_line}\n{dep_line}\n");

        let norm = cas::normalize_text_paths(&combined, &target_a, &out_a);
        assert!(norm.contains(r#"<OUT>/libdemo.rlib""#), "json path not normalized: {norm}");
        assert!(norm.contains("<OUT>/libdemo.rlib:"), "depfile out path not normalized: {norm}");
        assert!(norm.contains("<TARGET>/debug/build/demo-1/out/gen.rs"), "depfile target path not normalized: {norm}");
        assert!(!norm.contains("target_a"), "stale target_a remained in normalized text: {norm}");

        let restored = cas::rewrite_text_paths(&norm, &target_b, &out_b);
        let expected_json = r#"{"$message_type":"artifact","artifact":"/ws/target_b/debug/deps/libdemo.rlib","emit":"link"}"#;
        let expected_dep = "/ws/target_b/debug/deps/libdemo.rlib: /ws/src/lib.rs /ws/target_b/debug/build/demo-1/out/gen.rs";
        assert!(restored.contains(expected_json), "json line restore mismatch: {restored}");
        assert!(restored.contains(expected_dep), "dep line restore mismatch: {restored}");
        assert!(!restored.contains("<OUT>") && !restored.contains("<TARGET>"), "tokens left unrewritten: {restored}");
    }
}

#[test]
fn resolve_rustc_path_populates_disk_cache() {
    let resolved = crate::launcher::resolve_rustc_path(None).expect("expected resolved rustc path");
    assert!(resolved.is_file(), "resolved rustc does not exist: {}", resolved.display());

    let root = temp_dir("resolve-rustc-cache");
    let cas_dir = root.join("cas");
    let d = cas::rustc_version_digest(&resolved.to_string_lossy(), &cas_dir).unwrap();
    assert!(cas::is_sha256_hex(&d));

    let ver_dir = cas_dir.join("rustc_ver");
    let files: Vec<_> = fs::read_dir(&ver_dir).unwrap().filter_map(|e| e.ok()).collect();
    assert_eq!(files.len(), 1, "expected 1 rustc_ver cache file for {}", resolved.display());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn primary_key_strips_incremental_and_normalizes_target_paths() {
    let target_a = PathBuf::from(if cfg!(windows) { r"D:\wt_a\target" } else { "/wt_a/target" });
    let out_a = target_a.join("debug").join("deps");
    let target_b = PathBuf::from(if cfg!(windows) { r"D:\wt_b\target" } else { "/wt_b/target" });
    let out_b = target_b.join("debug").join("deps");

    let args_a = vec![
        "--crate-name".to_string(),
        "demo".to_string(),
        "-C".to_string(),
        format!("incremental={}", target_a.join("debug").join("incremental").display()),
        "-L".to_string(),
        format!("dependency={}", out_a.display()),
        "-L".to_string(),
        format!("native={}", target_a.join("debug").join("build").join("demo-1").join("out").display()),
        "--out-dir".to_string(),
        out_a.to_string_lossy().to_string(),
    ];
    let args_b = vec![
        "--crate-name".to_string(),
        "demo".to_string(),
        format!("-Cincremental={}", target_b.join("debug").join("incremental").display()),
        "-L".to_string(),
        format!("dependency={}", out_b.display()),
        "-L".to_string(),
        format!("native={}", target_b.join("debug").join("build").join("demo-1").join("out").display()),
        "--out-dir".to_string(),
        out_b.to_string_lossy().to_string(),
    ];

    let k1 = crate::wrapper::compute_primary_key("abc", &args_a, &target_a, &out_a).unwrap();
    let k2 = crate::wrapper::compute_primary_key("abc", &args_b, &target_b, &out_b).unwrap();
    assert_eq!(k1, k2, "primary keys must match across worktrees/target dirs and incremental flag forms");
}

#[test]
fn cargo_lock_detects_exact_windows_0622() {
    let lock_hit = "[[package]]\nname = \"windows-sys\"\nversion = \"0.60.2\"\n\n[[package]]\nname = \"windows\"\nversion = \"0.62.2\"\n";
    assert!(crate::launcher::lock_text_has_package(lock_hit, "windows", "0.62.2"));

    let lock_wrong_ver = "[[package]]\nname = \"windows\"\nversion = \"0.58.0\"\n";
    assert!(!crate::launcher::lock_text_has_package(lock_wrong_ver, "windows", "0.62.2"));

    let lock_other = "[[package]]\nname = \"windows-core\"\nversion = \"0.62.2\"\n";
    assert!(!crate::launcher::lock_text_has_package(lock_other, "windows", "0.62.2"));
}

#[test]
fn norm_path_respects_directory_boundaries() {
    let target = PathBuf::from(if cfg!(windows) { r"D:\wt\t1" } else { "/wt/t1" });
    let out = target.join("debug").join("deps");

    let inside_out = out.join("libfoo.rlib").to_string_lossy().to_string();
    assert_eq!(cas::norm_path(&inside_out, &target, &out), "<OUT>/libfoo.rlib");

    let inside_target = target.join("debug").join("build").join("a-1").to_string_lossy().to_string();
    assert_eq!(cas::norm_path(&inside_target, &target, &out), "<TARGET>/debug/build/a-1");

    // Sibling prefix `/wt/t10` MUST NOT be rewritten to `<TARGET>0`.
    let sibling_target = if cfg!(windows) { r"D:\wt\t10\debug\deps\libfoo.rlib" } else { "/wt/t10/debug/deps/libfoo.rlib" };
    let norm_sib = cas::norm_path(sibling_target, &target, &out);
    assert!(!norm_sib.starts_with("<TARGET>"), "sibling prefix wrongly normalized: {norm_sib}");

    let sibling_out = if cfg!(windows) { r"D:\wt\t1\debug\deps2\libfoo.rlib" } else { "/wt/t1/debug/deps2/libfoo.rlib" };
    let norm_sib_out = cas::norm_path(sibling_out, &target, &out);
    assert!(!norm_sib_out.starts_with("<OUT>"), "sibling out prefix wrongly normalized: {norm_sib_out}");
    assert_eq!(norm_sib_out, "<TARGET>/debug/deps2/libfoo.rlib");
}

#[test]
fn infer_target_root_handles_classic_and_cargo_1100_layouts() {
    let cases = if cfg!(windows) {
        vec![
            (r"D:\bench\t1\debug\deps", r"D:\bench\t1"),
            (r"D:\bench\t1\x86_64-pc-windows-msvc\debug\deps", r"D:\bench\t1"),
            (r"D:\bench\t1\debug\build\proc-macro2-abc", r"D:\bench\t1"),
            (r"D:\bench\t1\debug\build\proc-macro2\9524b740fb034c7c\out", r"D:\bench\t1"),
            (r"D:\bench\t1f-t-opt1\debug\build\block-buffer\19f49307238464a3\out", r"D:\bench\t1f-t-opt1"),
            (r"D:\bench\t1\x86_64-pc-windows-msvc\release\build\windows\1234abcd\out", r"D:\bench\t1"),
            (r"D:\bench\t1\debug", r"D:\bench\t1"),
        ]
    } else {
        vec![
            ("/bench/t1/debug/deps", "/bench/t1"),
            ("/bench/t1/x86_64-unknown-linux-gnu/debug/deps", "/bench/t1"),
            ("/bench/t1/debug/build/proc-macro2-abc", "/bench/t1"),
            ("/bench/t1/debug/build/proc-macro2/9524b740fb034c7c/out", "/bench/t1"),
            ("/bench/t1f-t-opt1/debug/build/block-buffer/19f49307238464a3/out", "/bench/t1f-t-opt1"),
            ("/bench/t1/x86_64-unknown-linux-gnu/release/build/windows/1234abcd/out", "/bench/t1"),
            ("/bench/t1/debug", "/bench/t1"),
        ]
    };
    for (input, expected) in cases {
        let got = crate::wrapper::infer_target_root(&PathBuf::from(input));
        assert_eq!(got, PathBuf::from(expected), "failed for {input}");
    }
}

#[test]
fn primary_key_matches_pipelined_rmeta_and_warm_rlib_for_rlib_crate() {
    let root = temp_dir("pipelined-rmeta");
    let target = root.join("t1");
    let out = target.join("debug").join("deps");
    fs::create_dir_all(&out).unwrap();

    let dep_rmeta = out.join("libdep-abc.rmeta");
    let dep_rlib = out.join("libdep-abc.rlib");
    fs::write(&dep_rmeta, b"meta-bytes").unwrap();
    fs::write(&dep_rlib, b"full-rlib-bytes-different-length").unwrap();

    let mk_args = |crate_type: &str, dep: &PathBuf| {
        vec![
            "--crate-name".to_string(),
            "consumer".to_string(),
            "--crate-type".to_string(),
            crate_type.to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "--extern".to_string(),
            format!("dep={}", dep.display()),
            "--out-dir".to_string(),
            out.to_string_lossy().to_string(),
        ]
    };

    // rlib crate: pipelined `.rmeta` and warm `.rlib` MUST yield the exact same primary key.
    let k_rlib_meta = crate::wrapper::compute_primary_key("v", &mk_args("rlib", &dep_rmeta), &target, &out).unwrap();
    let k_rlib_full = crate::wrapper::compute_primary_key("v", &mk_args("rlib", &dep_rlib), &target, &out).unwrap();
    assert_eq!(k_rlib_meta, k_rlib_full, "rlib crate must match pipelined .rmeta and warm .rlib");

    // bin crate: MUST still hash the full `.rlib` bytes (different from `.rmeta`).
    let k_bin_meta = crate::wrapper::compute_primary_key("v", &mk_args("bin", &dep_rmeta), &target, &out).unwrap();
    let k_bin_full = crate::wrapper::compute_primary_key("v", &mk_args("bin", &dep_rlib), &target, &out).unwrap();
    assert_ne!(k_bin_meta, k_bin_full, "bin crate must hash full .rlib, not .rmeta");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn end_to_end_multi_crate_workspace_build_rs_proc_macro_lib_bin() {
    let root = temp_dir("e2e-multicrate");
    let cas_dir = root.join("cas");
    let ws = root.join("ws");

    // Workspace layout:
    //   Cargo.toml (workspace with members: my_macro, my_lib, my_bin)
    //   my_macro/  (proc-macro crate emitting a helper fn returning a literal)
    //   my_lib/    (build.rs writing generated.rs into OUT_DIR + include_str!("lib_asset.txt"))
    //   my_bin/    (binary crate calling both my_lib and my_macro)
    fs::create_dir_all(ws.join("my_macro").join("src")).unwrap();
    fs::create_dir_all(ws.join("my_lib").join("src")).unwrap();
    fs::create_dir_all(ws.join("my_bin").join("src")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"my_macro\", \"my_lib\", \"my_bin\"]\n",
    )
    .unwrap();

    // proc-macro crate (zero external deps!)
    fs::write(
        ws.join("my_macro").join("Cargo.toml"),
        "[package]\nname = \"my_macro\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\nproc-macro = true\n",
    )
    .unwrap();
    fs::write(
        ws.join("my_macro").join("src").join("lib.rs"),
        "use proc_macro::TokenStream;\n\
         #[proc_macro]\n\
         pub fn tag(_input: TokenStream) -> TokenStream {\n\
             \"\\\"macro-ok\\\"\".parse().unwrap()\n\
         }\n",
    )
    .unwrap();

    // lib crate with build.rs -> OUT_DIR/generated.rs and include_str!("lib_asset.txt")
    fs::write(
        ws.join("my_lib").join("Cargo.toml"),
        "[package]\nname = \"my_lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(ws.join("my_lib").join("gen_input.txt"), "gen-v1").unwrap();
    fs::write(
        ws.join("my_lib").join("build.rs"),
        "use std::fs;\n\
         use std::path::PathBuf;\n\
         fn main() {\n\
             println!(\"cargo::rerun-if-changed=gen_input.txt\");\n\
             let val = fs::read_to_string(\"gen_input.txt\").unwrap();\n\
             let out = PathBuf::from(std::env::var(\"OUT_DIR\").unwrap()).join(\"generated.rs\");\n\
             fs::write(out, format!(\"pub const GEN: &str = {val:?};\\n\")).unwrap();\n\
         }\n",
    )
    .unwrap();
    fs::write(ws.join("my_lib").join("src").join("lib_asset.txt"), "inc-v1").unwrap();
    fs::write(
        ws.join("my_lib").join("src").join("lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\n\
         pub const INC: &str = include_str!(\"lib_asset.txt\");\n\
         pub fn summary() -> String { format!(\"{GEN}|{INC}\") }\n",
    )
    .unwrap();

    // bin crate using both my_lib and my_macro
    fs::write(
        ws.join("my_bin").join("Cargo.toml"),
        "[package]\nname = \"my_bin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [dependencies]\nmy_lib = { path = \"../my_lib\" }\nmy_macro = { path = \"../my_macro\" }\n",
    )
    .unwrap();
    fs::write(
        ws.join("my_bin").join("src").join("main.rs"),
        "fn main() { println!(\"{}|{}\", my_lib::summary(), my_macro::tag!()); }\n",
    )
    .unwrap();

    let exe_name = if cfg!(windows) { "cargo-fast.exe" } else { "cargo-fast" };
    let wrapper = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("release")
        .join(exe_name);
    assert!(wrapper.is_file(), "run `cargo build --release` first: missing {}", wrapper.display());

    let run_ws = |target_name: &str| {
        let tdir = root.join(target_name);
        let out = std::process::Command::new("cargo")
            .current_dir(&ws)
            .args(["build", "--workspace", "--message-format=short"])
            .env("CARGO_TARGET_DIR", &tdir)
            .env("RUSTC_WRAPPER", &wrapper)
            .env("CARGO_FAST_CAS_DIR", &cas_dir)
            .env("CARGO_FAST_LOG", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "workspace build ({target_name}) failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let bin = tdir.join("debug").join(if cfg!(windows) { "my_bin.exe" } else { "my_bin" });
        let run_out = std::process::Command::new(bin).output().unwrap();
        assert!(run_out.status.success());
        (
            String::from_utf8_lossy(&run_out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    // (a) Cold build populates CAS with MISS for every crate.
    let (v1, log1) = run_ws("t1");
    assert_eq!(v1, "gen-v1|inc-v1|macro-ok");
    for krate in ["my_macro", "my_lib", "my_bin"] {
        assert!(log1.contains(&format!("MISS {krate}")), "expected MISS {krate} on cold build:\n{log1}");
    }

    // (b) Brand-new empty target dir t2 must HIT CAS across ALL crates and match output.
    let (v1_hit, log2) = run_ws("t2");
    assert_eq!(v1_hit, "gen-v1|inc-v1|macro-ok");
    for krate in ["my_macro", "my_lib", "my_bin"] {
        assert!(log2.contains(&format!("HIT  {krate}")), "expected HIT {krate} on clean target t2:\n{log2}");
    }

    // (c1) Edit a single byte in OUT_DIR-generated input -> my_lib (and my_bin) MUST MISS and update output!
    fs::write(ws.join("my_lib").join("gen_input.txt"), "gen-v2").unwrap();
    let (v2, log3) = run_ws("t3");
    assert_eq!(v2, "gen-v2|inc-v1|macro-ok");
    assert!(log3.contains("MISS my_lib"), "expected MISS my_lib after OUT_DIR input edit:\n{log3}");
    assert!(log3.contains("MISS my_bin"), "expected MISS my_bin after my_lib changed:\n{log3}");
    assert!(log3.contains("HIT  my_macro"), "expected HIT my_macro (untouched):\n{log3}");

    // (c2) Edit a single byte in include_str! input -> my_lib (and my_bin) MUST MISS and update output!
    fs::write(ws.join("my_lib").join("src").join("lib_asset.txt"), "inc-v2").unwrap();
    let (v3, log4) = run_ws("t4");
    assert_eq!(v3, "gen-v2|inc-v2|macro-ok");
    assert!(log4.contains("MISS my_lib"), "expected MISS my_lib after include_str! edit:\n{log4}");
    assert!(log4.contains("MISS my_bin"), "expected MISS my_bin after my_lib changed:\n{log4}");
    assert!(log4.contains("HIT  my_macro"), "expected HIT my_macro (untouched):\n{log4}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cas_lru_eviction_enforces_size_cap_and_keeps_recently_used() {
    let root = temp_dir("cas-lru");
    let cas_dir = root.join("cas");
    let target = root.join("target");
    let out = target.join("debug").join("deps");
    fs::create_dir_all(&out).unwrap();

    let make_entry = |pk: &str, byte_val: u8, ts: u64| {
        let dep = root.join(format!("dep_{pk}.txt"));
        fs::write(&dep, format!("dep-{pk}")).unwrap();
        let art = out.join(format!("lib{pk}.rlib"));
        fs::write(&art, vec![byte_val; 1024]).unwrap();
        let deps = vec![dep.to_string_lossy().to_string()];
        let norm = |p: &str| cas::norm_path(p, &target, &out);
        let sig = cas::hash_dep_list(&deps, norm).unwrap();
        let norm_deps: Vec<String> = deps.iter().map(|p| norm(p)).collect();
        let artifacts = [cas::ArtifactSpec {
            path: art.clone(),
            norm_key: norm(&art.to_string_lossy()),
            is_depfile: false,
        }];
        cas::store_entry(&cas::StoreRequest {
            cas_dir: &cas_dir,
            primary_key: pk,
            dep_sig: &sig,
            norm_deps: &norm_deps,
            artifacts: &artifacts,
            stdout: b"",
            stderr: b"",
            target_root: &target,
            out_dir: &out,
        })
        .unwrap();
        let edir = cas::primary_dir(&cas_dir, pk).join(&sig);
        fs::write(edir.join(".last_used"), format!("{ts}\n")).unwrap();
        (sig, edir)
    };

    // 3 entries of 1024 bytes each (3072 total).
    // e1 starts oldest (100), e2 is middle (200), e3 is newest (300).
    let (_, e1_dir) = make_entry("pk1001", 1, 100);
    let (_, e2_dir) = make_entry("pk2002", 2, 200);
    let (_, e3_dir) = make_entry("pk3003", 3, 300);

    // Hit e1 to refresh its `.last_used` timestamp to now (> 300).
    let norm = |p: &str| cas::norm_path(p, &target, &out);
    assert!(cas::find_and_restore(&cas_dir, "pk1001", &target, &out, norm, |s| s.to_string()).is_some());

    // Prune with cap 2500 bytes (target 85% = 2125 bytes -> must drop at least 1 entry: 3072 -> 2048).
    let (removed, freed) = cas::prune_to_limit(&cas_dir, 2500).unwrap();
    assert_eq!(removed, 1, "expected exactly 1 evicted entry");
    assert_eq!(freed, 1024);

    // e2 (ts=200) must be evicted; e1 (refreshed on hit) and e3 (ts=300) must survive.
    assert!(!e2_dir.exists(), "oldest untouched entry e2 should be evicted");
    assert!(e1_dir.exists(), "recently hit entry e1 must be preserved");
    assert!(e3_dir.exists(), "newest entry e3 must be preserved");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn wrapper_works_with_cargo_incremental_enabled() {
    let root = temp_dir("e2e-incremental");
    let cas_dir = root.join("cas");
    let proj = root.join("inc_demo");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"inc_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(proj.join("src").join("main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();

    let exe_name = if cfg!(windows) { "cargo-fast.exe" } else { "cargo-fast" };
    let wrapper = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("release")
        .join(exe_name);
    assert!(wrapper.is_file(), "run `cargo build --release` first: missing {}", wrapper.display());

    let run = |target_name: &str| {
        let tdir = root.join(target_name);
        let out = std::process::Command::new("cargo")
            .current_dir(&proj)
            .args(["build", "--quiet"])
            .env("CARGO_INCREMENTAL", "1")
            .env("CARGO_TARGET_DIR", &tdir)
            .env("RUSTC_WRAPPER", &wrapper)
            .env("CARGO_FAST_CAS_DIR", &cas_dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "cargo incremental build failed: {}", String::from_utf8_lossy(&out.stderr));
        let bin = tdir.join("debug").join(if cfg!(windows) { "inc_demo.exe" } else { "inc_demo" });
        let run_out = std::process::Command::new(bin).output().unwrap();
        assert!(run_out.status.success());
        String::from_utf8_lossy(&run_out.stdout).trim().to_string()
    };

    // 1. Cold incremental build
    assert_eq!(run("t1"), "v1");
    // 2. Edit source file -> incremental rebuild in same target dir
    fs::write(proj.join("src").join("main.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
    assert_eq!(run("t1"), "v2");
    // 3. Brand-new target dir rebuild with incremental still enabled
    assert_eq!(run("t2"), "v2");

    let _ = fs::remove_dir_all(&root);
}
