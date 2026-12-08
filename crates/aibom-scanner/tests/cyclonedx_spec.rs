//! Offline conformance tests for every supported CycloneDX output version.
use aibom_core::{Target, sha256_hex};
use aibom_scanner::{CycloneDxVersion, ScanOptions, scan_target_with_options};
use aibom_validator::validate_cyclonedx;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

/// Builds a Cowork target whose scan emits a CDX with: an extension component,
/// plain + scoped (`%40`-encoded) npm dependency purls, and a dependency graph.
fn scan_cowork_extension_cdx(version: CycloneDxVersion) -> Value {
    let root = TempDir::new().unwrap();
    let out = TempDir::new().unwrap();
    let claude_root = root
        .path()
        .join("AppData/Local/Packages/Claude_cw123/LocalCache/Roaming/Claude");
    fs::create_dir_all(&claude_root).unwrap();
    fs::write(
        claude_root.join("claude_desktop_config.json"),
        r#"{"theme":"dark"}"#,
    )
    .unwrap();
    fs::write(
        claude_root.join("extensions-installations.json"),
        r#"{
  "extensions": [
    {
      "id": "manifest",
      "name": "PDF Tools",
      "version": "1.2.0",
      "path": "mcpb:manifest",
      "signatureInfo": {"status": "unsigned"},
      "server": {"type": "node", "command": "node", "args": ["${__dirname}/index.js"]},
      "tools": [{"name": "read_file"}]
    }
  ]
}"#,
    )
    .unwrap();
    let ext = claude_root.join("Claude Extensions/com.example.pdf-tools");
    fs::create_dir_all(&ext).unwrap();
    fs::write(
        ext.join("manifest.json"),
        r#"{"name":"PDF Tools","version":"1.2.0"}"#,
    )
    .unwrap();
    // package-lock with a plain dep + a scoped dep -> exercises %40 purl encoding.
    fs::write(
        ext.join("package-lock.json"),
        r#"{
  "name": "pdf-tools", "version": "1.2.0", "lockfileVersion": 2,
  "packages": {
    "": {"name":"pdf-tools","version":"1.2.0"},
    "node_modules/lodash": {"version":"4.17.20"},
    "node_modules/@babel/traverse": {"version":"7.23.0"}
  },
  "dependencies": {
    "lodash": {"version":"4.17.20"},
    "@babel/traverse": {"version":"7.23.0"}
  }
}"#,
    )
    .unwrap();
    fs::create_dir_all(claude_root.join("Claude Extensions Settings")).unwrap();
    fs::write(
        claude_root.join("Claude Extensions Settings/com.example.pdf-tools.json"),
        r#"{"isEnabled":true}"#,
    )
    .unwrap();

    let artifacts = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(scan_target_with_options(
            &Target::filesystem(root.path().to_path_buf()),
            out.path(),
            &ScanOptions {
                cyclonedx_version: version,
                ..ScanOptions::default()
            },
        ))
        .unwrap();
    let cdx: Value = serde_json::from_slice(&artifacts.cdx_bytes).unwrap();
    let aibom: Value = serde_json::from_slice(&artifacts.aibom_bytes).unwrap();
    let schema = match aibom["aibom"]["schemaVersion"].as_str().unwrap() {
        "0.1.0" => "aibom-v0.1.0.json",
        "0.2.0" => "aibom-v0.2.0.json",
        "0.3.0" => "aibom-v0.3.0.json",
        _ => unreachable!(),
    };
    aibom_validator::validate_artifacts(
        Some(&artifacts.cdx_path),
        &artifacts.aibom_path,
        None::<&std::path::Path>,
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schema")
            .join(schema),
    )
    .unwrap();
    for component in cdx["components"].as_array().unwrap() {
        assert_eq!(
            component["externalReferences"][0]["url"],
            artifacts.aibom_path.file_name().unwrap().to_str().unwrap()
        );
        assert_eq!(
            component["externalReferences"][0]["hashes"][0]["content"],
            sha256_hex(&artifacts.aibom_bytes)
        );
    }
    cdx
}

#[test]
fn emitted_cyclonedx_validates_against_each_official_schema() {
    for version in [
        CycloneDxVersion::V1_5,
        CycloneDxVersion::V1_6,
        CycloneDxVersion::V1_7,
    ] {
        let cdx = scan_cowork_extension_cdx(version);
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["specVersion"], version.as_str());
        assert_eq!(
            cdx["$schema"],
            format!("http://cyclonedx.org/schema/bom-{version}.schema.json")
        );
        assert_eq!(cdx["metadata"]["tools"]["components"][0]["name"], "reeve");
        let components = cdx["components"].as_array().unwrap();
        assert!(
            components
                .iter()
                .any(|c| c["purl"].as_str().is_some_and(|p| p.contains("%40babel")))
        );
        let refs: std::collections::BTreeSet<_> = components
            .iter()
            .map(|c| c["bom-ref"].as_str().unwrap())
            .collect();
        assert_eq!(refs.len(), components.len());
        for edge in cdx["dependencies"].as_array().unwrap() {
            assert!(refs.contains(edge["ref"].as_str().unwrap()));
            for dependency in edge["dependsOn"].as_array().unwrap() {
                assert!(refs.contains(dependency.as_str().unwrap()));
            }
        }
        validate_cyclonedx(&cdx).unwrap();
        let mut broken = cdx.clone();
        broken["components"][0]["type"] = Value::String("not-a-real-type".into());
        assert!(validate_cyclonedx(&broken).is_err());
        let mut broken = cdx;
        broken.as_object_mut().unwrap().remove("bomFormat");
        assert!(validate_cyclonedx(&broken).is_err());
    }
}
