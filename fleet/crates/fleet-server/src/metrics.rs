// SPDX-License-Identifier: MIT

//! Runtime metrics + request observability. Store-derived gauges are rendered on
//! demand in `/metrics` (see `lib::metrics`); this module holds the process-lifetime
//! HTTP counters (updated by the request middleware) and the middleware itself, which
//! wraps every request in a tracing span and logs its method/path/status/latency.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::Instant;
use tracing::Instrument;

#[derive(Default)]
pub struct HttpMetrics {
    pub reqs_2xx: AtomicU64,
    pub reqs_3xx: AtomicU64,
    pub reqs_4xx: AtomicU64,
    pub reqs_5xx: AtomicU64,
    pub duration_ms_sum: AtomicU64,
    pub duration_count: AtomicU64,
}

pub fn http() -> &'static HttpMetrics {
    static M: OnceLock<HttpMetrics> = OnceLock::new();
    M.get_or_init(HttpMetrics::default)
}

fn record(status: u16, ms: u64) {
    let h = http();
    match status / 100 {
        2 => &h.reqs_2xx,
        3 => &h.reqs_3xx,
        4 => &h.reqs_4xx,
        _ => &h.reqs_5xx,
    }
    .fetch_add(1, Relaxed);
    h.duration_ms_sum.fetch_add(ms, Relaxed);
    h.duration_count.fetch_add(1, Relaxed);
}

/// Middleware: span + log + count each request. The span carries method/path so any
/// log emitted while handling the request is correlated to it.
pub async fn observe(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let span = tracing::info_span!("http.request", %method, path = %path);
    // Run the handler *and* emit the completion log inside the span, so the log (and
    // any log the handler emits) carries the request's method/path.
    async move {
        let start = Instant::now();
        let resp = next.run(req).await;
        let ms = start.elapsed().as_millis() as u64;
        let status = resp.status().as_u16();
        record(status, ms);
        // Errors surface at info/warn; successful requests stay at debug (avoid spam).
        if status >= 500 {
            tracing::warn!(status, ms, "request failed");
        } else if status >= 400 {
            tracing::info!(status, ms, "request rejected");
        } else {
            tracing::debug!(status, ms, "request");
        }
        resp
    }
    .instrument(span)
    .await
}

/// Append the HTTP metrics in Prometheus text format.
pub fn render_http(b: &mut String) {
    let h = http();
    b.push_str("# HELP fleet_http_requests_total HTTP requests by status class\n");
    b.push_str("# TYPE fleet_http_requests_total counter\n");
    for (class, ctr) in [
        ("2xx", &h.reqs_2xx),
        ("3xx", &h.reqs_3xx),
        ("4xx", &h.reqs_4xx),
        ("5xx", &h.reqs_5xx),
    ] {
        b.push_str(&format!(
            "fleet_http_requests_total{{class=\"{class}\"}} {}\n",
            ctr.load(Relaxed)
        ));
    }
    b.push_str("# HELP fleet_http_request_duration_ms Total/count of request latency (ms)\n");
    b.push_str("# TYPE fleet_http_request_duration_ms summary\n");
    b.push_str(&format!(
        "fleet_http_request_duration_ms_sum {}\n",
        h.duration_ms_sum.load(Relaxed)
    ));
    b.push_str(&format!(
        "fleet_http_request_duration_ms_count {}\n",
        h.duration_count.load(Relaxed)
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_increments_the_right_class_and_duration() {
        // delta-based so it's robust to other tests touching the global counters
        let (ok0, bad0, cnt0, sum0) = {
            let h = http();
            (
                h.reqs_2xx.load(Relaxed),
                h.reqs_4xx.load(Relaxed),
                h.duration_count.load(Relaxed),
                h.duration_ms_sum.load(Relaxed),
            )
        };
        record(200, 5);
        record(404, 7);
        let h = http();
        assert_eq!(h.reqs_2xx.load(Relaxed), ok0 + 1);
        assert_eq!(h.reqs_4xx.load(Relaxed), bad0 + 1);
        assert_eq!(h.duration_count.load(Relaxed), cnt0 + 2);
        assert_eq!(h.duration_ms_sum.load(Relaxed), sum0 + 12);
    }

    #[test]
    fn render_http_has_all_series() {
        let mut s = String::new();
        render_http(&mut s);
        for class in ["2xx", "3xx", "4xx", "5xx"] {
            assert!(s.contains(&format!("fleet_http_requests_total{{class=\"{class}\"}}")));
        }
        assert!(s.contains("fleet_http_request_duration_ms_sum"));
        assert!(s.contains("fleet_http_request_duration_ms_count"));
    }
}
