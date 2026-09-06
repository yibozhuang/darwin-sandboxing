// SPDX-License-Identifier: MIT

//! The built-in web dashboard, served by the apiserver at `/`.
//!
//! The page is a TypeScript single-page app (source in `fleet/ui`, built by `make ui`)
//! whose bundle is compiled **into this binary**. Serving it from the control plane
//! itself is what makes it same-origin with the API: no CORS, no second thing to
//! deploy, no way for the dashboard and the cluster it points at to be different
//! versions. `build.rs` writes a placeholder page when the SPA hasn't been built, so a
//! plain `cargo build` needs no node toolchain — see there.
//!
//! Everything under here is unauthenticated, exactly like `/healthz`: the bundle is
//! public code, and the *data* it renders is fetched by the browser with a bearer token
//! through the normal guarded `/api/v1` surface.

use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

#[cfg(feature = "ui")]
static DIST: include_dir::Dir<'_> = include_dir::include_dir!("$CARGO_MANIFEST_DIR/../../ui/dist");

/// Defence in depth alongside the `<meta>` policy in the page itself.
///
/// A header outranks the meta tag and can carry directives the meta form ignores —
/// `frame-ancestors` among them, which is what stops another site embedding this
/// dashboard in an iframe and clickjacking an operator into draining a node. Everything
/// the page needs is same-origin, so the policy is simply "nothing else".
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; \
     base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// The SPA entry point.
pub async fn index() -> Response {
    serve("index.html")
}

/// A hashed build asset (`/assets/index-<hash>.js`).
pub async fn asset(uri: Uri) -> Response {
    // `uri.path()` is already normalized by the router and always starts with `/`. The
    // leading slash has to go because `include_dir` paths are relative — and note that
    // no user-controlled path ever reaches the filesystem here: the bundle is compiled
    // in, so a lookup either matches an embedded file or misses.
    serve(uri.path().trim_start_matches('/'))
}

/// Client-side routes (`/apps/default/web`) must return the app, not a 404 — a browser
/// asked to reload one of those sends the path to us, and only the SPA knows what it
/// means. Anything that looks like an API path is a genuine 404, though: answering
/// those with HTML would turn a typo'd endpoint into an unparseable response.
pub async fn fallback(uri: Uri) -> Response {
    let path = uri.path();
    if path.starts_with("/api/") || path.starts_with("/raft/") || path.starts_with("/assets/") {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    index().await
}

#[cfg(feature = "ui")]
fn serve(path: &str) -> Response {
    let Some(file) = DIST.get_file(path) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let mut res = (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mime_of(path)),
        )],
        file.contents(),
    )
        .into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_of(path)),
    );
    res
}

#[cfg(not(feature = "ui"))]
fn serve(_path: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
        "this control plane was built without the web UI (cargo feature `ui`)",
    )
        .into_response()
}

/// Asset file names carry a content hash, so their bytes can never change under a given
/// URL — they are safe to cache forever. `index.html` must never be cached: it is what
/// names the current hashed bundle, and a stale copy pins a browser to a bundle the
/// binary no longer contains.
fn cache_of(path: &str) -> &'static str {
    if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

fn mime_of(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") | Some("map") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        Some("ico") => "image/x-icon",
        // Unknown extensions are served as bytes rather than guessed at. Paired with
        // `nosniff`, that means a file we don't recognise can never be interpreted as
        // script by the browser.
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_assets_cache_forever_and_the_entry_point_never_does() {
        assert!(cache_of("assets/index-abc123.js").contains("immutable"));
        assert_eq!(cache_of("index.html"), "no-cache");
    }

    #[test]
    fn known_types_are_named_and_unknown_ones_are_bytes() {
        assert_eq!(mime_of("index.html"), "text/html; charset=utf-8");
        assert_eq!(mime_of("assets/x.js"), "text/javascript; charset=utf-8");
        assert_eq!(mime_of("assets/x.css"), "text/css; charset=utf-8");
        assert_eq!(mime_of("weird"), "application/octet-stream");
        assert_eq!(mime_of("a.unknown"), "application/octet-stream");
    }

    /// A client-side route reloads into the app; a mistyped API path must still 404, or
    /// a caller gets HTML where it expects JSON.
    #[tokio::test]
    async fn fallback_serves_the_app_but_not_over_the_api() {
        let html = fallback("/apps/default/web".parse().unwrap()).await;
        assert_eq!(html.status(), StatusCode::OK);

        for path in ["/api/v1/nope", "/raft/nope", "/assets/missing.js"] {
            let res = fallback(path.parse().unwrap()).await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }

    /// The bundle is public, but it must not be embeddable or content-type-sniffable.
    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn the_page_carries_its_security_headers() {
        let res = index().await;
        assert_eq!(res.status(), StatusCode::OK);
        let h = res.headers();
        let csp = h
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(csp.contains("frame-ancestors 'none'"), "clickjacking guard");
        assert!(csp.contains("default-src 'self'"));
        assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    }
}
