// SPDX-License-Identifier: MIT

//! Dev tool: print the generated OpenAPI 3.1 spec (from the Rust types) as YAML.
//! Not a user-facing command — run via `make openapi`, which writes docs/openapi.yaml.

fn main() {
    print!("{}", fleet_server::openapi::yaml());
}
