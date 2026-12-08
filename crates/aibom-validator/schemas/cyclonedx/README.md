# Vendored CycloneDX schemas

Official Apache-2.0 schemas from [CycloneDX/specification](https://github.com/CycloneDX/specification).

The existing 1.5 BOM, SPDX and JSF copies were moved from the scanner test data
without changing their bytes. The 1.5 BOM matches the upstream master copy
(including post-release errata), rather than the original 1.5 tag. The 1.6 and 1.7 schemas are unmodified upstream
files. The 1.6 and 1.7 BOMs use their release-specific SPDX lists; 1.5 retains
its existing SPDX snapshot (the original upstream revision was not recorded).
JSF is identical across
the supported releases; 1.7 also requires the cryptography definitions.

Runtime validation and scanner conformance tests share these files. The
retriever only resolves the bundled schema IDs and never accesses the network.

| File | Upstream release path | SHA-256 |
| --- | --- | --- |
| `bom-1.5.schema.json` | [master/bom-1.5.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.5.schema.json) | `a00fcba23a44b72179ac1f288be4c3529b59f6e1b3719709a40685f177516b46` |
| `bom-1.6.schema.json` | [1.6/bom-1.6.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json) | `3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93` |
| `bom-1.7.schema.json` | [1.7/bom-1.7.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/bom-1.7.schema.json) | `df472ef4aaf593904c479293723a1a5c191d6672715c93b3c0b5c318f3914221` |
| `cryptography-defs.schema.json` | [1.7/cryptography-defs.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/cryptography-defs.schema.json) | `018ea7f78b5208ec647cfd10f669cc9c26aba6aceb79c4da7f9c0ef4c99b60de` |
| `jsf-0.82.schema.json` | [1.5/jsf-0.82.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/1.5/schema/jsf-0.82.schema.json) | `2faf5eb3651f2ae5f46091a131770d8d847bbd121139d19c85fc7051bfa58c46` |
| `spdx-1.6.schema.json` | [1.6/spdx.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/spdx.schema.json) | `baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e` |
| `spdx-1.7.schema.json` | [1.7/spdx.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/spdx.schema.json) | `54a6288292bc6c90b0d3952f5f939f17436fa76704ffe68a46e5b78539c7cc1b` |
| `spdx.schema.json` | [SPDX upstream path](https://github.com/CycloneDX/specification/blob/master/schema/spdx.schema.json) | `c87aa7bb5eb503d40b52ec6bf00de8045df15da7a13cea48d290cf6d36a8d2ea` |
