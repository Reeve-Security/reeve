//! Pure projection of collected evidence into canonical AIBOM and CycloneDX bytes.
use super::collect::{CollectedProvider, CollectedScan};
use super::extension_deps::NpmDependency;
use super::redact_home_identity;
use aibom_core::{
    AIBOM_SCHEMA_URL, AIBOM_SCHEMA_URL_V2, AIBOM_SCHEMA_URL_V3, AIBOM_SCHEMA_VERSION,
    AIBOM_SCHEMA_VERSION_V2, AIBOM_SCHEMA_VERSION_V3, Capability, DiscoverySource, EvidenceRecord,
    Transport, canonicalize_json, sha256_hex,
};
use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// CycloneDX output versions supported by the scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CycloneDxVersion {
    V1_5,
    V1_6,
    #[default]
    V1_7,
}

impl CycloneDxVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_5 => "1.5",
            Self::V1_6 => "1.6",
            Self::V1_7 => "1.7",
        }
    }
}

impl std::fmt::Display for CycloneDxVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CycloneDxVersion {
    type Err = &'static str;
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "1.5" => Ok(Self::V1_5),
            "1.6" => Ok(Self::V1_6),
            "1.7" => Ok(Self::V1_7),
            _ => Err("expected CycloneDX version 1.5, 1.6, or 1.7"),
        }
    }
}

pub(super) struct SerializedScan {
    pub aibom_filename: String,
    pub cdx_filename: String,
    pub aibom_bytes: Vec<u8>,
    pub cdx_bytes: Vec<u8>,
}

pub(super) fn serialize(
    collected: CollectedScan,
    scan_id: &str,
    timestamp: &str,
    target_description: &str,
    version: CycloneDxVersion,
) -> Result<SerializedScan> {
    let mut components = Vec::new();
    let mut cdx_components = Vec::new();
    let mut bom_ref_counts = BTreeMap::new();
    let mut used_bom_refs = BTreeSet::new();
    let mut npm_dependency_components: BTreeMap<String, NpmDependencyComponent> = BTreeMap::new();
    let mut cdx_dependency_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let mut emit_v2 = collected.emit_v2;
    let mut emit_v3 = false;
    let evidence: Vec<_> = collected.evidence.into_iter().map(evidence_value).collect();
    for (index, provider) in collected.providers.into_iter().enumerate() {
        let CollectedProvider {
            group,
            declared,
            observed,
            granted,
            npm_dependencies,
        } = provider;
        let canonical = &group.occurrences[0];
        let declared = capability_values(declared, "declared");
        let observed = capability_values(observed, "observed");
        let granted = capability_values(granted, "granted");
        if capabilities_require_v3(&declared)
            || capabilities_require_v3(&observed)
            || capabilities_require_v3(&granted)
        {
            emit_v3 = true;
        }
        let bom_ref = reserve_bom_ref(
            unique_bom_ref(
                &group.identity.bom_ref,
                canonical,
                index,
                &mut bom_ref_counts,
            ),
            &mut used_bom_refs,
            &format!("component-{index}"),
        );
        if !npm_dependencies.is_empty() {
            emit_v2 = true;
            let edge = cdx_dependency_edges.entry(bom_ref.clone()).or_default();
            for dependency in npm_dependencies {
                let component = npm_dependency_components
                    .entry(dependency.purl.clone())
                    .or_insert_with(|| {
                        let bom_ref = reserve_bom_ref(
                            dependency.purl.clone(),
                            &mut used_bom_refs,
                            "npm-dependency",
                        );
                        NpmDependencyComponent {
                            bom_ref,
                            dependency,
                        }
                    });
                edge.insert(component.bom_ref.clone());
            }
        }
        if emit_v2 {
            let source = if group
                .occurrences
                .iter()
                .any(|occurrence| occurrence.discovery_source == DiscoverySource::UserDefined)
            {
                "user-defined"
            } else {
                "built-in"
            };
            components.push(json!({
                "bom-ref": bom_ref,
                "source": source,
                "capabilities": {
                    "declared": declared,
                    "observed": observed,
                    "granted": granted
                }
            }));
        } else {
            components.push(json!({
                "bom-ref": bom_ref,
                "capabilities": {
                    "declared": declared,
                    "observed": observed
                }
            }));
        }

        let mut cdx_component = json!({
            "type": "application",
            "bom-ref": bom_ref,
            "name": group.identity.name,
            "externalReferences": []
        });
        if let Some(version) = group.identity.version.clone() {
            cdx_component["version"] = json!(version);
        }
        if let Some(purl) = group.identity.purl.clone() {
            cdx_component["purl"] = json!(purl);
        }
        if group.identity.purl.is_none() && matches!(canonical.transport, Transport::Stdio(_)) {
            cdx_component["properties"] =
                json!([{"name": "aibom:packageEcosystem", "value": "unresolved"}]);
        }
        if let Some(hash) = group.identity.entry_point_sha256.clone() {
            cdx_component["hashes"] = json!([{"alg":"SHA-256","content":hash}]);
        }
        cdx_components.push(cdx_component);
    }

    for component in npm_dependency_components.values() {
        components.push(npm_dependency_aibom_component(component));
        cdx_components.push(npm_dependency_cdx_component(component));
    }

    let aibom_filename = format!("{scan_id}.aibom.json");
    let cdx_filename = format!("{scan_id}.cdx.json");
    if emit_v2 || emit_v3 {
        upgrade_components_to_v2_shape(&mut components);
    }
    let schema_url = if emit_v2 {
        if emit_v3 {
            AIBOM_SCHEMA_URL_V3
        } else {
            AIBOM_SCHEMA_URL_V2
        }
    } else if emit_v3 {
        AIBOM_SCHEMA_URL_V3
    } else {
        AIBOM_SCHEMA_URL
    };
    let schema_version = if emit_v2 {
        if emit_v3 {
            AIBOM_SCHEMA_VERSION_V3
        } else {
            AIBOM_SCHEMA_VERSION_V2
        }
    } else if emit_v3 {
        AIBOM_SCHEMA_VERSION_V3
    } else {
        AIBOM_SCHEMA_VERSION
    };
    let aibom_value = json!({
        "$schema": schema_url,
        "aibom": {
            "canonicalization": "RFC8785-JCS+aibom-array-order-v0.1",
            "components": components,
            "evidence": evidence,
            "scan": {
                "adapter": {"name":"mcp","version": env!("CARGO_PKG_VERSION")},
                "scanId": scan_id,
                "scanner": {"name":"reeve","version": env!("CARGO_PKG_VERSION")},
                "target": {"description": redact_home_identity(target_description), "kind": "filesystem"},
                "timestamp": timestamp
            },
            "schemaVersion": schema_version
        }
    });
    let aibom_bytes = canonicalize_json(&aibom_value)?;
    let aibom_hash = sha256_hex(&aibom_bytes);

    for component in &mut cdx_components {
        let refs = component
            .pointer_mut("/externalReferences")
            .and_then(Value::as_array_mut)
            .context("missing externalReferences")?;
        refs.push(json!({
            "type": "bom",
            "url": aibom_filename,
            "hashes": [{"alg":"SHA-256","content": aibom_hash}]
        }));
    }

    let mut cdx_value = json!({
        "bomFormat": "CycloneDX",
        "$schema": format!("http://cyclonedx.org/schema/bom-{version}.schema.json"),
        "specVersion": version.as_str(),
        "serialNumber": format!("urn:uuid:{}", pseudo_uuid(scan_id)),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{"type": "application", "name": "reeve", "version": env!("CARGO_PKG_VERSION")}]}
        },
        "components": cdx_components
    });
    if !cdx_dependency_edges.is_empty() {
        cdx_value["dependencies"] = json!(cdx_dependency_values(&cdx_dependency_edges));
    }
    let cdx_bytes = canonicalize_json(&cdx_value)?;

    Ok(SerializedScan {
        aibom_filename,
        cdx_filename,
        aibom_bytes,
        cdx_bytes,
    })
}

struct NpmDependencyComponent {
    bom_ref: String,
    dependency: NpmDependency,
}

fn npm_dependency_aibom_component(component: &NpmDependencyComponent) -> Value {
    json!({
        "bom-ref": component.bom_ref,
        "source": "built-in",
        "capabilities": {
            "declared": [],
            "observed": [],
            "granted": []
        }
    })
}

fn npm_dependency_cdx_component(component: &NpmDependencyComponent) -> Value {
    let dependency = &component.dependency;
    let mut component = json!({
        "type": "library",
        "bom-ref": component.bom_ref,
        "name": dependency.name,
        "purl": dependency.purl,
        "externalReferences": [],
        "properties": [
            {"name": "aibom:dependencyScope", "value": "ai-harness-extension"},
            {"name": "aibom:packageManager", "value": "npm"},
            {"name": "aibom:dependencyManifestScope", "value": dependency.scope},
            {"name": "aibom:dependencySource", "value": dependency.source.as_str()},
            {"name": "aibom:dependencyManifest", "value": redact_home_identity(&dependency.source_path.display().to_string())}
        ]
    });
    if let Some(version) = dependency.version.as_ref() {
        component["version"] = json!(version);
    }
    component
}

fn reserve_bom_ref(preferred: String, used: &mut BTreeSet<String>, suffix_hint: &str) -> String {
    if used.insert(preferred.clone()) {
        return preferred;
    }
    for index in 1.. {
        let candidate = format!("{preferred}#aibom-{suffix_hint}-{index}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!("unbounded bom-ref suffix loop")
}

fn cdx_dependency_values(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<Value> {
    edges
        .iter()
        .map(|(parent, dependencies)| {
            let depends_on: Vec<_> = dependencies.iter().cloned().collect();
            json!({
                "ref": parent,
                "dependsOn": depends_on
            })
        })
        .collect()
}

fn capabilities_require_v3(capabilities: &[Value]) -> bool {
    capabilities.iter().any(|capability| {
        matches!(
            capability
                .pointer("/qualifiers/path")
                .and_then(Value::as_str),
            Some(path) if super::is_windows_path(path)
        )
    })
}

fn upgrade_components_to_v2_shape(components: &mut [Value]) {
    for component in components {
        let Some(component) = component.as_object_mut() else {
            continue;
        };
        component
            .entry("source")
            .or_insert_with(|| json!("built-in"));
        if let Some(capabilities) = component
            .get_mut("capabilities")
            .and_then(Value::as_object_mut)
        {
            capabilities.entry("granted").or_insert_with(|| json!([]));
        }
    }
}

fn unique_bom_ref(
    base: &str,
    provider: &aibom_core::ToolProvider,
    index: usize,
    seen: &mut BTreeMap<String, usize>,
) -> String {
    let count = seen.entry(base.to_string()).or_insert(0);
    if *count == 0 {
        *count += 1;
        return base.to_string();
    }
    *count += 1;
    format!(
        "{}#instance-{}-{}-{}",
        base,
        normalize_fragment(&provider.surface),
        normalize_fragment(&provider.name),
        index
    )
}

fn normalize_fragment(input: &str) -> String {
    let mut out = String::new();
    for ch in input.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
        } else if matches!(ch, '-' | '_' | '.' | ':' | '/') {
            out.push('-');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out.trim_matches('-').to_string()
    }
}

fn capability_value(
    id: String,
    qualifiers: Map<String, Value>,
    source: &str,
    evidence: Vec<String>,
) -> Value {
    json!({
        "evidence": evidence,
        "id": id,
        "qualifiers": qualifiers,
        "source": source
    })
}

fn evidence_value(record: EvidenceRecord) -> Value {
    json!({
        "id": record.id,
        "kind": record.kind,
        "reference": record.reference
    })
}

fn pseudo_uuid(scan_id: &str) -> String {
    let digest = sha256_hex(scan_id.as_bytes());
    format!(
        "{}-{}-{}-{}-{}",
        &digest[0..8],
        &digest[8..12],
        &digest[12..16],
        &digest[16..20],
        &digest[20..32]
    )
}

fn capability_values(capabilities: Vec<Capability>, source: &str) -> Vec<Value> {
    capabilities
        .into_iter()
        .map(|cap| capability_value(cap.id, cap.qualifiers, source, cap.evidence))
        .collect()
}
