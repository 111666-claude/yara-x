use assert_cmd::{Command, cargo_bin};
use assert_fs::TempDir;
use assert_fs::prelude::*;
use predicates::prelude::*;

/// Rules, namespaces, offsets and module results obtained by scanning with a
/// rule package must be identical to those obtained by compiling the sources
/// from scratch (cold compilation).
#[test]
fn pack_scan_matches_cold_compile() {
    let temp_dir = TempDir::new().unwrap();
    let yar_file = temp_dir.child("test.yar");
    let package_file = temp_dir.child("test.yarx");

    yar_file
        .write_str(
            r#"
            import "math"

            rule string_rule : tag1 {
                meta:
                    author = "test"
                strings:
                    $foo = "foo"
                condition:
                    $foo
            }

            rule module_rule {
                condition:
                    math.entropy(0, filesize) >= 0
            }
            "#,
        )
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("pack")
        .arg("-o")
        .arg(package_file.path())
        .arg(yar_file.path())
        .assert()
        .success();

    // Scan with all the options that print rule, namespace, metadata and
    // match offsets, both from source and from the package.
    let scan_args = |rules_path: &std::path::Path| {
        let mut cmd = Command::new(cargo_bin!("yr"));
        cmd.arg("scan")
            .arg("--print-namespace")
            .arg("--print-meta")
            .arg("--print-tags")
            .arg("--print-strings");
        if rules_path.extension().is_some_and(|ext| ext == "yarx") {
            cmd.arg("--compiled-rules");
        }
        cmd.arg(rules_path)
            .arg("src/tests/testdata/dummy.file")
            .arg("--disable-console-logs");
        cmd
    };

    let cold = scan_args(yar_file.path()).assert().success();
    let packed = scan_args(package_file.path()).assert().success();

    let cold_stdout =
        String::from_utf8(cold.get_output().stdout.clone()).unwrap();
    let packed_stdout =
        String::from_utf8(packed.get_output().stdout.clone()).unwrap();

    assert!(!cold_stdout.is_empty());
    assert_eq!(cold_stdout, packed_stdout);

    // The output must contain the rule names, the namespace and the match
    // offset of $foo in dummy.file (which contains "foo").
    assert!(cold_stdout.contains("default:string_rule"));
    assert!(cold_stdout.contains("default:module_rule"));
    assert!(cold_stdout.contains("0x0"));
}

/// A package whose compiled rules blob has been corrupted (bad cache) must
/// be rejected by the integrity check instead of being used.
#[test]
fn pack_corrupted_package_is_rejected() {
    let temp_dir = TempDir::new().unwrap();
    let yar_file = temp_dir.child("test.yar");
    let package_file = temp_dir.child("test.yarx");

    yar_file.write_str(r#"rule always_true { condition: true }"#).unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("pack")
        .arg("-o")
        .arg(package_file.path())
        .arg(yar_file.path())
        .assert()
        .success();

    // Corrupt a byte near the end of the file, inside the compiled rules
    // blob.
    let mut bytes = std::fs::read(package_file.path()).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(package_file.path(), &bytes).unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg(package_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure()
        .stderr(predicate::str::contains("integrity check failed"));

    // A truncated package must be rejected as well.
    let truncated = &bytes[..bytes.len() / 2];
    std::fs::write(package_file.path(), truncated).unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg(package_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure();
}

/// `--verify-deps` must detect that a source file changed after the package
/// was built, including files pulled in via `include` statements.
#[test]
fn pack_verify_deps_detects_changes() {
    let temp_dir = TempDir::new().unwrap();
    let included_file = temp_dir.child("included.yar");
    let yar_file = temp_dir.child("test.yar");
    let package_file = temp_dir.child("test.yarx");

    included_file
        .write_str(r#"rule included_rule { condition: true }"#)
        .unwrap();

    yar_file
        .write_str(&format!(
            "include \"{}\"\nrule main_rule {{ condition: included_rule }}",
            included_file.path().display()
        ))
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("pack")
        .arg("--include-dir")
        .arg(temp_dir.path())
        .arg("-o")
        .arg(package_file.path())
        .arg(yar_file.path())
        .assert()
        .success();

    // Right after packing, verification passes.
    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg("--verify-deps")
        .arg(package_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .success()
        .stdout(predicate::str::contains("included_rule"));

    // Changing the main source file is detected.
    yar_file
        .write_str(&format!(
            "include \"{}\"\nrule main_rule {{ condition: included_rule }}\n",
            included_file.path().display()
        ))
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg("--verify-deps")
        .arg(package_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure()
        .stderr(predicate::str::contains("out of date"));

    // Restore the main file; changing an included file is detected too.
    yar_file
        .write_str(&format!(
            "include \"{}\"\nrule main_rule {{ condition: included_rule }}",
            included_file.path().display()
        ))
        .unwrap();

    included_file
        .write_str(r#"rule included_rule { condition: false }"#)
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg("--verify-deps")
        .arg(package_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure()
        .stderr(predicate::str::contains("included.yar"));

    // Without --verify-deps the (now stale) package still loads, because its
    // integrity is intact: the scan uses the complete old package.
    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg(package_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .success()
        .stdout(predicate::str::contains("included_rule"));
}

/// A failed re-pack (e.g. because the new sources don't compile) must leave
/// the previous package untouched: scans keep using the complete old
/// package.
#[test]
fn pack_failed_repack_keeps_previous_package() {
    let temp_dir = TempDir::new().unwrap();
    let yar_file = temp_dir.child("test.yar");
    let package_file = temp_dir.child("test.yarx");

    yar_file.write_str(r#"rule old_rule { condition: true }"#).unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("pack")
        .arg("-o")
        .arg(package_file.path())
        .arg(yar_file.path())
        .assert()
        .success();

    // Break the sources and try to re-pack over the same output file.
    yar_file
        .write_str(r#"rule new_rule { condition: undefined_ident }"#)
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("pack")
        .arg("-o")
        .arg(package_file.path())
        .arg(yar_file.path())
        .assert()
        .failure();

    // The previous package is still intact and usable.
    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg(package_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .success()
        .stdout(predicate::str::contains("old_rule"));

    // No temporary files are left behind in the output directory.
    let leftovers: Vec<_> = std::fs::read_dir(temp_dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty());
}

/// Packing rules with duplicate identifiers must fail with the same error
/// as `yr compile`.
#[test]
fn pack_duplicate_rule_identifiers() {
    let temp_dir = TempDir::new().unwrap();
    let yar_file = temp_dir.child("test.yar");
    let package_file = temp_dir.child("test.yarx");

    yar_file
        .write_str(
            r#"
            rule dup { condition: true }
            rule dup { condition: false }
            "#,
        )
        .unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("pack")
        .arg("-o")
        .arg(package_file.path())
        .arg(yar_file.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("error(s) found"));

    // No package is created when compilation fails.
    assert!(!package_file.path().exists());
}

/// `--verify-deps` only makes sense with a rule package.
#[test]
fn verify_deps_requires_package() {
    let temp_dir = TempDir::new().unwrap();
    let yar_file = temp_dir.child("test.yar");
    let yarc_file = temp_dir.child("test.yarc");

    yar_file.write_str(r#"rule always_true { condition: true }"#).unwrap();

    // A plain compiled rules file produced by `yr compile` is not a package.
    Command::new(cargo_bin!("yr"))
        .arg("compile")
        .arg("-o")
        .arg(yarc_file.path())
        .arg(yar_file.path())
        .assert()
        .success();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg("--verify-deps")
        .arg(yarc_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure()
        .stderr(predicate::str::contains("requires a rule package"));

    // But it still scans fine without --verify-deps (backwards
    // compatibility).
    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg(yarc_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .success()
        .stdout(predicate::str::contains("always_true"));
}

/// Namespaces given at pack time are preserved in the package.
#[test]
fn pack_preserves_namespaces() {
    let temp_dir = TempDir::new().unwrap();
    let yar_file = temp_dir.child("test.yar");
    let package_file = temp_dir.child("test.yarx");

    yar_file.write_str(r#"rule ns_rule { condition: true }"#).unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("pack")
        .arg("-o")
        .arg(package_file.path())
        .arg(format!("myns:{}", yar_file.path().display()))
        .assert()
        .success();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--compiled-rules")
        .arg("--print-namespace")
        .arg(package_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .success()
        .stdout(predicate::str::contains("myns:ns_rule"));
}
