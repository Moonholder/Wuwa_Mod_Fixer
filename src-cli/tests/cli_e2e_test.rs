// src-cli/tests/cli_e2e_test.rs
// End-to-end tests exercising the compiled wuwa-mod-cli binary for dry-run, fix, verify, and package rollback.

use std::{path::PathBuf, process::Command};

use serde_json::Value;

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn parse_ndjson_events(stdout: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<Value>(line)
                .unwrap_or_else(|e| panic!("expected valid NDJSON line, got '{line}': {e}"))
        })
        .collect()
}

#[test]
fn test_cli_dry_run_fix_verify_and_package_rollback_e2e() {
    let cli_bin = env!("CARGO_BIN_EXE_wuwa-mod-cli");
    let root = unique_temp_dir("wmf_cli_e2e");
    let pkg_a = root.join("PkgA");
    let pkg_b = root.join("PkgB");
    std::fs::create_dir_all(&pkg_a).unwrap();
    std::fs::create_dir_all(&pkg_b).unwrap();

    // `14d6362b` is Hiyuki's historical VB0 hash migrating to `91cff509` in bundled config.json.
    let orig_a = "\
[TextureOverrideComponent0]
hash = 14d6362b
drawindexed = 100, 0, 0
";
    let orig_b = "\
[TextureOverrideComponent0]
hash = 14d6362b
drawindexed = 200, 0, 0
";
    let ini_a = pkg_a.join("mod.ini");
    let ini_b = pkg_b.join("mod.ini");
    std::fs::write(&ini_a, orig_a).unwrap();
    std::fs::write(&ini_b, orig_b).unwrap();

    // 1. `--dry-run`: preview without touching disk or generating `.BAK`.
    let dry_out = Command::new(cli_bin)
        .args([
            "--path",
            root.to_str().unwrap(),
            "--dry-run",
            "--format",
            "json",
            "--slot-overlap",
            "shift",
        ])
        .output()
        .unwrap();
    assert!(
        dry_out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_events = parse_ndjson_events(&dry_out.stdout);
    let dry_report = dry_events
        .iter()
        .find(|ev| ev["event"] == "fix_report")
        .expect("fix_report event emitted");
    assert_eq!(dry_report["report"]["dry_run"], Value::Bool(true));
    assert_eq!(dry_report["report"]["summary"]["success_count"], Value::from(2));
    assert_eq!(std::fs::read_to_string(&ini_a).unwrap(), orig_a);
    assert_eq!(std::fs::read_to_string(&ini_b).unwrap(), orig_b);
    let has_bak = std::fs::read_dir(&pkg_a)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().ends_with(".BAK"));
    assert!(!has_bak, "dry-run must not write .BAK files");

    // 2. Execute real fix across both packages.
    let fix_out = Command::new(cli_bin)
        .args([
            "--path",
            root.to_str().unwrap(),
            "--format",
            "json",
            "--slot-overlap",
            "shift",
        ])
        .output()
        .unwrap();
    assert!(
        fix_out.status.success(),
        "fix failed: {}",
        String::from_utf8_lossy(&fix_out.stderr)
    );
    let fix_events = parse_ndjson_events(&fix_out.stdout);
    let fix_report = fix_events
        .iter()
        .find(|ev| ev["event"] == "fix_report")
        .expect("fix_report event emitted");
    assert_eq!(fix_report["report"]["dry_run"], Value::Bool(false));
    assert_eq!(fix_report["report"]["summary"]["success_count"], Value::from(2));
    assert!(std::fs::read_to_string(&ini_a).unwrap().contains("91cff509"));
    assert!(std::fs::read_to_string(&ini_b).unwrap().contains("91cff509"));

    // 3. `--verify`: clean INIs pass with 0 errors.
    let verify_out = Command::new(cli_bin)
        .args(["--path", root.to_str().unwrap(), "--verify", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_events = parse_ndjson_events(&verify_out.stdout);
    let verify_report = verify_events
        .iter()
        .find(|ev| ev["event"] == "verify_report")
        .expect("verify_report event emitted");
    assert_eq!(verify_report["report"]["total_files"], Value::from(2));
    assert_eq!(verify_report["report"]["files_with_errors"], Value::from(0));

    // 4. `--rollback --package PkgA`: reverts only PkgA while keeping PkgB fixed.
    let rb_out = Command::new(cli_bin)
        .args([
            "--path",
            root.to_str().unwrap(),
            "--rollback",
            "--package",
            "PkgA",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        rb_out.status.success(),
        "package rollback failed: {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&ini_a).unwrap(), orig_a);
    assert!(std::fs::read_to_string(&ini_b).unwrap().contains("91cff509"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_cli_verify_detects_invariant_error_and_exits_nonzero() {
    let cli_bin = env!("CARGO_BIN_EXE_wuwa-mod-cli");
    let root = unique_temp_dir("wmf_cli_verify_err");
    let bad_ini = root.join("broken.ini");
    std::fs::write(
        &bad_ini,
        "\
[TextureOverrideComponent0]
hash = 91cff509
ps-t[FilterMissing] = ref ResourceTex0
drawindexed = 10, 0, 0

[ResourceTex0]
filename = Textures/A.dds
",
    )
    .unwrap();

    let out = Command::new(cli_bin)
        .args(["--path", root.to_str().unwrap(), "--verify", "--format", "json"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "expected non-zero exit when invariants fail");
    let events = parse_ndjson_events(&out.stdout);
    let report = events
        .iter()
        .find(|ev| ev["event"] == "verify_report")
        .expect("verify_report event emitted");
    assert_eq!(report["report"]["files_with_errors"], Value::from(1));
    assert_eq!(
        report["report"]["files"][0]["diagnostics"][0]["code"],
        Value::String("dangling_filter_ref".to_string())
    );

    let _ = std::fs::remove_dir_all(&root);
}
