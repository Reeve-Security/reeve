#[allow(dead_code)]
mod common;

use serde_json::{Value, json};
use std::fs;
use std::process::Command;
use tempfile::TempDir;

const BINARIES: [&str; 2] = [env!("CARGO_BIN_EXE_aibom-cli"), env!("CARGO_BIN_EXE_reeve")];

#[test]
fn aliases_have_identical_help_version_and_error_exit_codes() {
    for (args, code) in [
        (vec!["--help"], 0),
        (vec!["--version"], 0),
        (vec!["scan", "--help"], 0),
        (vec!["not-a-command"], 2),
        (vec!["scan", "--cyclonedx-version", "1.8"], 2),
    ] {
        let outputs: Vec<_> = BINARIES
            .iter()
            .map(|binary| Command::new(binary).args(&args).output().unwrap())
            .collect();
        assert_eq!(outputs[0].status.code(), Some(code));
        assert_eq!(outputs[1].status.code(), Some(code));
        assert_eq!(outputs[0].stdout, outputs[1].stdout);
        assert_eq!(outputs[0].stderr, outputs[1].stderr);
    }
}

#[test]
fn both_aliases_scan_and_validate_every_cyclonedx_version() {
    for binary in BINARIES {
        for version in [None, Some("1.5"), Some("1.6"), Some("1.7")] {
            let out = TempDir::new().unwrap();
            let mut command = Command::new(binary);
            command
                .args([
                    "scan",
                    "--no-system-config",
                    "--sign-mode",
                    "fixture",
                    "--target",
                ])
                .arg(common::cli_scan_target_dir())
                .arg("--output-dir")
                .arg(out.path());
            if let Some(version) = version {
                command.args(["--cyclonedx-version", version]);
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let (cdx_path, _, _) = common::find_triplet(out.path());
            let mut cdx: Value = serde_json::from_slice(&fs::read(&cdx_path).unwrap()).unwrap();
            assert_eq!(cdx["specVersion"], version.unwrap_or("1.7"));
            // Direct executable fixtures keep hashes but cannot claim an npm ecosystem.
            for component in cdx["components"].as_array().unwrap() {
                assert!(component.get("purl").is_none());
                assert_eq!(component["properties"][0]["value"], "unresolved");
                assert_eq!(component["hashes"][0]["alg"], "SHA-256");
            }
            let output = Command::new(binary)
                .arg("verify")
                .arg(out.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            // Exercise full runtime validation, not only the schema helper.
            cdx["components"][0]["type"] = json!("invalid-component-type");
            fs::write(&cdx_path, serde_json::to_vec(&cdx).unwrap()).unwrap();
            let output = Command::new(binary)
                .arg("verify")
                .arg(out.path())
                .output()
                .unwrap();
            assert!(!output.status.success());
            let diagnostic = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                diagnostic.contains("schema.generic_violation"),
                "{diagnostic}"
            );
        }
    }
}
