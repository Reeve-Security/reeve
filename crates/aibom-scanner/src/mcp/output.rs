//! File-producing compatibility API for MCP scans.
pub use super::collect::{ProviderGroup, group_registrations};
pub use super::serialize::CycloneDxVersion;
use super::{collect, discovery, serialize};
use crate::sensitive_data::{
    SensitiveDataScanOptions, write_sensitive_data_report, write_sensitive_data_sarif_report,
};
use aibom_core::Target;
use anyhow::{Result, bail};
use chrono::{SecondsFormat, Utc};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct ScanArtifacts {
    pub scan_id: String,
    pub cdx_path: PathBuf,
    pub aibom_path: PathBuf,
    pub cdx_bytes: Vec<u8>,
    pub aibom_bytes: Vec<u8>,
    pub sensitive_report_path: Option<PathBuf>,
    pub sensitive_report_bytes: Option<Vec<u8>>,
    pub sensitive_sarif_path: Option<PathBuf>,
    pub sensitive_sarif_bytes: Option<Vec<u8>>,
}

pub async fn scan_target(target: &Target, output_dir: &Path) -> Result<ScanArtifacts> {
    scan_target_with_options(target, output_dir, &ScanOptions::default()).await
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub cyclonedx_version: CycloneDxVersion,
    pub profile: bool,
    pub introspect_execute: bool,
    pub profile_timeout_per_tool_seconds: u64,
    pub profile_timeout_total_seconds: u64,
    /// Opt in to observational only Windows profiling, which has no kernel level
    /// enforcement. Default deny on Windows; ignored on macOS and Linux.
    pub profile_allow_windows_unenforced: bool,
    pub custom_surfaces: Vec<discovery::CustomSurfaceSpec>,
    pub include_conversation_metadata: bool,
    pub scan_conversation_secrets: bool,
    pub conversation_suppressions_file: Option<PathBuf>,
    pub conversation_rules_file: Option<PathBuf>,
    pub sensitive_data_sarif: bool,
}

pub async fn scan_target_with_options(
    target: &Target,
    output_dir: &Path,
    opts: &ScanOptions,
) -> Result<ScanArtifacts> {
    if opts.conversation_rules_file.is_some() && !opts.scan_conversation_secrets {
        bail!("--conversation-rules-file requires --scan-conversation-secrets");
    }
    fs::create_dir_all(output_dir)?;
    let scan_id = format!("scan-{}", unix_nanos());
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let collected = collect::collect(target, opts, &scan_id).await?;
    let serialize::SerializedScan {
        aibom_filename,
        cdx_filename,
        aibom_bytes,
        cdx_bytes,
    } = serialize::serialize(
        collected,
        &scan_id,
        &timestamp,
        &target.description,
        opts.cyclonedx_version,
    )?;
    let aibom_path = output_dir.join(&aibom_filename);
    let cdx_path = output_dir.join(&cdx_filename);
    fs::write(&aibom_path, &aibom_bytes)?;
    fs::write(&cdx_path, &cdx_bytes)?;
    let (
        sensitive_report_path,
        sensitive_report_bytes,
        sensitive_sarif_path,
        sensitive_sarif_bytes,
    ) = if opts.include_conversation_metadata || opts.scan_conversation_secrets {
        let report_path = write_sensitive_data_report(
            target,
            output_dir,
            &scan_id,
            &timestamp,
            &SensitiveDataScanOptions {
                scan_conversation_secrets: opts.scan_conversation_secrets,
                suppressions_file: opts.conversation_suppressions_file.clone(),
                conversation_rules_file: opts.conversation_rules_file.clone(),
            },
        )?;
        let report_bytes = fs::read(&report_path)?;
        let (sarif_path, sarif_bytes) = if opts.sensitive_data_sarif {
            let sarif_path = write_sensitive_data_sarif_report(&report_path, output_dir, &scan_id)?;
            let sarif_bytes = fs::read(&sarif_path)?;
            (Some(sarif_path), Some(sarif_bytes))
        } else {
            (None, None)
        };
        (
            Some(report_path),
            Some(report_bytes),
            sarif_path,
            sarif_bytes,
        )
    } else {
        (None, None, None, None)
    };

    Ok(ScanArtifacts {
        scan_id,
        cdx_path,
        aibom_path,
        cdx_bytes,
        aibom_bytes,
        sensitive_report_path,
        sensitive_report_bytes,
        sensitive_sarif_path,
        sensitive_sarif_bytes,
    })
}

fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}
