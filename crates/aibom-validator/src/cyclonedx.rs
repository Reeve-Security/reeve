//! Offline validation against the official, versioned CycloneDX schemas.
use crate::{ValidationFailure, schema_failure};
use aibom_core::ErrorCode;
use jsonschema::{Retrieve, Uri, Validator};
use serde_json::Value;
use std::sync::OnceLock;

struct BundledRetriever {
    spdx: &'static str,
}

impl Retrieve for BundledRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let schema = match uri.as_str() {
            "http://cyclonedx.org/schema/spdx.schema.json" => self.spdx,
            "http://cyclonedx.org/schema/jsf-0.82.schema.json" => {
                include_str!("../schemas/cyclonedx/jsf-0.82.schema.json")
            }
            "http://cyclonedx.org/schema/cryptography-defs.schema.json" => {
                include_str!("../schemas/cyclonedx/cryptography-defs.schema.json")
            }
            _ => return Err(format!("unbundled CycloneDX schema reference: {uri}").into()),
        };
        Ok(serde_json::from_str(schema)?)
    }
}

fn validator(version: &str) -> Option<&'static Result<Validator, String>> {
    static V1_5: OnceLock<Result<Validator, String>> = OnceLock::new();
    static V1_6: OnceLock<Result<Validator, String>> = OnceLock::new();
    static V1_7: OnceLock<Result<Validator, String>> = OnceLock::new();
    let (cache, bom, spdx) = match version {
        "1.5" => (
            &V1_5,
            include_str!("../schemas/cyclonedx/bom-1.5.schema.json"),
            include_str!("../schemas/cyclonedx/spdx.schema.json"),
        ),
        "1.6" => (
            &V1_6,
            include_str!("../schemas/cyclonedx/bom-1.6.schema.json"),
            include_str!("../schemas/cyclonedx/spdx-1.6.schema.json"),
        ),
        "1.7" => (
            &V1_7,
            include_str!("../schemas/cyclonedx/bom-1.7.schema.json"),
            include_str!("../schemas/cyclonedx/spdx-1.7.schema.json"),
        ),
        _ => return None,
    };
    Some(cache.get_or_init(|| {
        let schema: Value = serde_json::from_str(bom).map_err(|error| error.to_string())?;
        jsonschema::options()
            .with_retriever(BundledRetriever { spdx })
            .build(&schema)
            .map_err(|error| error.to_string())
    }))
}

/// Validate a CycloneDX 1.5, 1.6, or 1.7 document without network access.
/// Cross-document references and digests are checked by `validate_artifacts`.
pub fn validate_cyclonedx(document: &Value) -> Result<(), ValidationFailure> {
    let version = document
        .get("specVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let validator = validator(version)
        .ok_or_else(|| schema_failure(ErrorCode::SchemaGenericViolation, "/specVersion"))?
        .as_ref()
        .map_err(|_| schema_failure(ErrorCode::SchemaGenericViolation, ""))?;
    // Older documents may omit $schema. If present, it must agree with the
    // version used for dispatch; never fetch a document-supplied URL.
    if let Some(schema) = document.get("$schema") {
        let http = format!("http://cyclonedx.org/schema/bom-{version}.schema.json");
        let https = format!("https://cyclonedx.org/schema/bom-{version}.schema.json");
        if schema.as_str() != Some(&http) && schema.as_str() != Some(&https) {
            return Err(schema_failure(
                ErrorCode::SchemaGenericViolation,
                "/$schema",
            ));
        }
    }
    if let Some(error) = validator.iter_errors(document).next() {
        return Err(schema_failure(
            ErrorCode::SchemaGenericViolation,
            error.instance_path.to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versioned_schemas_compile_offline_and_enforce_structure() {
        for version in ["1.5", "1.6", "1.7"] {
            let compiled = validator(version).unwrap();
            assert!(compiled.is_ok(), "schema {version}: {compiled:?}");
            let mut bom = json!({"bomFormat": "CycloneDX", "specVersion": version,
                "components": [{"type": "application", "name": "reeve"}]});
            assert!(validate_cyclonedx(&bom).is_ok());
            bom["components"][0]["type"] = json!("invalid");
            assert!(validate_cyclonedx(&bom).is_err());
            bom["components"][0]["type"] = json!("application");
            bom["components"][0]["hashes"] = json!([{"alg": "SHA-256", "content": "not-a-hash"}]);
            assert!(validate_cyclonedx(&bom).is_err());
        }
    }

    #[test]
    fn rejects_unknown_versions_and_conflicting_schema_urls() {
        for version in ["1.4", "1.8", "", "latest"] {
            let err = validate_cyclonedx(&json!({"bomFormat":"CycloneDX", "specVersion": version}))
                .unwrap_err();
            assert_eq!(err.pointer, "/specVersion");
        }
        let err = validate_cyclonedx(&json!({"bomFormat":"CycloneDX", "specVersion":"1.7", "$schema":"https://example.org/schema.json"})).unwrap_err();
        assert_eq!(err.pointer, "/$schema");
    }

    #[test]
    fn retriever_never_fetches_unknown_urls() {
        let retriever = BundledRetriever { spdx: "{}" };
        let uri = Uri::parse("https://example.org/spdx.schema.json".to_string()).unwrap();
        assert!(retriever.retrieve(&uri).is_err());
    }
}
