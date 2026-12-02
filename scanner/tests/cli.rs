//! End-to-end tests that drive the real `vigil` binary against tests/fixtures.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
fn fixtures() -> PathBuf {
    manifest().join("tests/fixtures")
}
fn intel() -> PathBuf {
    manifest().join("../vulnerabilities.md")
}
fn clamscan_available() -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("clamscan").is_file()))
}

/// Run vigil in a scratch cwd (so `.vigil/` never lands in the repo) with an isolated HOME.
fn vigil(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigil"))
        .args(args)
        .current_dir(cwd)
        .env("HOME", cwd)
        .output()
        .unwrap()
}

fn scan_json(args: &[&str]) -> (i32, serde_json::Value) {
    let tmp = tempfile::tempdir().unwrap();
    let fx = fixtures();
    let intel = intel();
    let mut a = vec![
        "scan",
        fx.to_str().unwrap(),
        "--intel",
        intel.to_str().unwrap(),
        "--json",
    ];
    a.extend_from_slice(args);
    let out = vigil(tmp.path(), &a);
    let text = String::from_utf8_lossy(&out.stdout);
    let v = serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "bad json ({e}): {text}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap(), v)
}

fn has(v: &serde_json::Value, kind: &str, needle: &str) -> bool {
    v["findings"].as_array().unwrap().iter().any(|f| {
        f["kind"] == kind
            && f["severity"] == "MALICIOUS"
            && f["source"] == "https://example.com/vigil-test"
            && format!("{} {}", f["path"], f["detail"]).contains(needle)
    })
}

#[test]
fn validate_accepts_seed_and_rejects_bad_file_with_line_numbers() {
    let tmp = tempfile::tempdir().unwrap();
    let ok = vigil(
        tmp.path(),
        &["validate", "--intel", intel().to_str().unwrap()],
    );
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let bad = std::fs::read_to_string(intel())
        .unwrap()
        .replace("| verified |", "| bogus |");
    let bad_path = tmp.path().join("bad.md");
    std::fs::write(&bad_path, bad).unwrap();
    let out = vigil(
        tmp.path(),
        &["validate", "--intel", bad_path.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("line 10: status:"), "{err}");
}

#[test]
fn compile_writes_expected_files() {
    let tmp = tempfile::tempdir().unwrap();
    let out = vigil(
        tmp.path(),
        &[
            "compile",
            "--intel",
            intel().to_str().unwrap(),
            "--out",
            "db",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let hsb = std::fs::read_to_string(tmp.path().join("db/custom.hsb")).unwrap();
    assert_eq!(
        hsb,
        "315819cf20bc9f111d9e8cd88b3348c90f57c91e2a895bf6fcb26f6317c17680:*:Vigil.TEST.HashSample:73\n"
    );
    let yar = std::fs::read_to_string(tmp.path().join("db/custom.yar")).unwrap();
    assert!(yar.contains("rule Vigil_TEST_Marker"));
    assert!(
        tmp.path().join("db/packages.json").is_file() && tmp.path().join("db/iocs.json").is_file()
    );
}

#[test]
fn scan_without_clamav_uses_hash_fallback_and_still_finds_packages_and_iocs() {
    let (code, v) = scan_json(&["--no-clamav"]);
    assert_eq!(code, 1);
    assert!(
        has(&v, "clamav", "sample.txt"),
        "hash fallback missing: {v}"
    );
    assert!(has(&v, "package", "package-lock.json"));
    assert!(has(&v, "package", "yarn.lock"));
    assert!(has(&v, "package", "pnpm-lock.yaml"));
    assert!(has(&v, "package", "node_modules"));
    assert!(has(&v, "ioc", "scripts.postinstall"));
    // YARA needs ClamAV, so the marker file must NOT be reported here, and a warning explains why.
    assert!(!has(&v, "clamav", "marker.txt"));
    assert!(v["summary"]["warnings"][0]
        .as_str()
        .unwrap()
        .contains("--no-clamav"));
}

#[test]
fn scan_clean_directory_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let clean = tmp.path().join("clean");
    std::fs::create_dir(&clean).unwrap();
    std::fs::write(clean.join("hello.txt"), "nothing to see\n").unwrap();
    let out = vigil(
        tmp.path(),
        &[
            "scan",
            clean.to_str().unwrap(),
            "--intel",
            intel().to_str().unwrap(),
            "--no-clamav",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("No threats found"));
}

#[test]
fn scan_missing_path_or_intel_exits_two() {
    let tmp = tempfile::tempdir().unwrap();
    let out = vigil(
        tmp.path(),
        &[
            "scan",
            "/nonexistent/vigil",
            "--intel",
            intel().to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    let out = vigil(tmp.path(), &["scan", ".", "--intel", "nope.md"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn real_clamscan_detects_hash_and_yara_entries() {
    if !clamscan_available() {
        eprintln!("skipping: clamscan not on PATH");
        return;
    }
    // An empty default-DB dir forces custom-DB-only mode so the test is fast and hermetic.
    let empty = tempfile::tempdir().unwrap();
    let (code, v) = scan_json(&["--clamav-db", empty.path().to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        has(&v, "clamav", "Vigil.TEST.HashSample"),
        "hash not detected: {v}"
    );
    assert!(
        has(&v, "clamav", "YARA.Vigil_TEST_Marker"),
        "yara not detected: {v}"
    );
    assert!(has(&v, "package", "package-lock.json"));
    assert!(has(&v, "ioc", "scripts.postinstall"));
    // The generated .vigil dir and intel file must never be reported.
    let paths = v["findings"].to_string();
    assert!(
        !paths.contains(".vigil") && !paths.contains("vulnerabilities.md"),
        "{paths}"
    );
}

#[test]
fn validate_rejects_yara_that_clamav_cannot_compile() {
    if !clamscan_available() {
        eprintln!("skipping: clamscan not on PATH");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let bad = std::fs::read_to_string(intel())
        .unwrap()
        .replace("condition: $a", "condition: $nonexistent");
    let p = tmp.path().join("badyara.md");
    std::fs::write(&p, bad).unwrap();
    let out = vigil(tmp.path(), &["validate", "--intel", p.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("line 23: ClamAV rejected YARA"), "{err}");
}
