// SPDX-License-Identifier: MIT

//! Ensures the committed docs/openapi.yaml is up to date with the generator. The spec
//! is generated from the code (`fleet openapi` / `make openapi`) — schemas come from
//! the Rust types via schemars — so this compares the freshly-generated document with
//! the checked-in file (semantically, ignoring formatting). If a spec type changes and
//! the file wasn't regenerated, this fails with a clear instruction.

#[test]
fn committed_openapi_is_up_to_date() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/openapi.yaml");
    let committed: serde_json::Value =
        serde_norway::from_str(&std::fs::read_to_string(path).expect("read docs/openapi.yaml"))
            .expect("parse committed openapi.yaml");
    let generated: serde_json::Value =
        serde_norway::from_str(&fleet_server::openapi::yaml()).expect("parse generated openapi");

    assert_eq!(
        committed, generated,
        "docs/openapi.yaml is stale — regenerate it with `make openapi`"
    );
}
