pub mod mcp;
pub mod sensitive_data;

pub use mcp::{
    CycloneDxVersion, McpAdapter, ScanArtifacts, ScanOptions, scan_target, scan_target_with_options,
};
