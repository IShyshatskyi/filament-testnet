//! The wallet page at `/`, so that a running Filament needs only a browser.
//!
//! The page is `filament_app/index.html`, put into the binary by `build.rs`. It holds all its scripts, so
//! the policy sent with it allows exactly those (by hash), requests to this service only, and no framing:
//! a website that could frame the wallet could trick its user into clicking in it. The origins with full
//! access (`FILAMENT_ALLOWED_ORIGINS`, for example the browser extension) may frame it.

use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64::Engine;
use sha2::{Digest, Sha256};

use super::local_access::LocalAccessPolicy;

const APP: &str = include_str!(concat!(env!("OUT_DIR"), "/filament_app.html"));

/// Tells the page which service it belongs to; without it the page shows sample data.
const API_URL_SCRIPT: &str = "<script>window.FILAMENT_API_URL = window.location.origin;</script>";

/// Was this binary built with the page?
pub fn included() -> bool {
    !APP.is_empty()
}

fn page(app: &str) -> String {
    // A browser hashes a script after turning CRLF into LF, and a Windows checkout may hold CRLF.
    app.replace("\r\n", "\n").replacen("<head>", &format!("<head>\n{API_URL_SCRIPT}"), 1)
}

/// `'sha256-…'` of every inline script, in page order.
fn script_hashes(html: &str) -> Vec<String> {
    let mut hashes = Vec::new();
    let mut rest = html;
    while let Some((_, after)) = rest.split_once("<script>") {
        let Some((code, tail)) = after.split_once("</script>") else { break };
        let digest = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(code.as_bytes()));
        hashes.push(format!("'sha256-{digest}'"));
        rest = tail;
    }
    hashes
}

fn content_security_policy(html: &str, policy: &LocalAccessPolicy) -> String {
    let mut framed_by = policy.full_origins().join(" ");
    if framed_by.is_empty() {
        framed_by = "'none'".into();
    }
    format!(
        "default-src 'none'; script-src {}; style-src 'unsafe-inline'; img-src 'self' data: blob:; \
         font-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors {framed_by}",
        script_hashes(html).join(" ")
    )
}

fn answer(html: &'static str, csp: &HeaderValue) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8")),
            (header::CONTENT_SECURITY_POLICY, csp.clone()),
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
            // The page changes with the binary.
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        ],
        html,
    )
        .into_response()
}

/// `GET /`.
pub fn routes(policy: &LocalAccessPolicy) -> Router {
    if !included() {
        return Router::new().route(
            "/",
            get(|| async { (StatusCode::NOT_FOUND, "This Filament was built without the wallet page; the API is running.\n") }),
        );
    }
    let html: &'static str = Box::leak(page(APP).into_boxed_str());
    let csp = HeaderValue::from_str(&content_security_policy(html, policy)).expect("visible ASCII only");
    Router::new().route("/", get(move || async move { answer(html, &csp) }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmr_client::local_access::protect;

    async fn get_page(policy: LocalAccessPolicy, host: Option<&str>) -> reqwest::Response {
        let app = protect(routes(&policy), policy);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut req = reqwest::Client::new().get(format!("http://{addr}/"));
        if let Some(host) = host {
            req = req.header("host", host);
        }
        req.send().await.unwrap()
    }

    fn csp(r: &reqwest::Response) -> String {
        r.headers()["content-security-policy"].to_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn the_page_comes_with_a_policy_for_its_own_scripts_only() {
        if !included() {
            assert_eq!(get_page(LocalAccessPolicy::default(), None).await.status().as_u16(), 404);
            return;
        }
        let r = get_page(LocalAccessPolicy::default(), None).await;
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.headers()["content-type"], "text/html; charset=utf-8");
        let csp = csp(&r);
        let html = r.text().await.unwrap();
        // The line above, React, ReactDOM and the app; every script element of the page is one of them.
        assert_eq!(script_hashes(&html).len(), 4);
        assert_eq!(html.matches("</script>").count(), 4);
        assert!(html.contains(API_URL_SCRIPT));
        for hash in script_hashes(&html) {
            assert!(csp.contains(&hash));
        }
        let script_src = csp.split("; ").find(|d| d.starts_with("script-src")).unwrap();
        assert!(!script_src.contains("unsafe") && !script_src.contains("http"), "{script_src}");
        assert!(csp.contains("connect-src 'self';") && csp.ends_with("frame-ancestors 'none'"), "{csp}");
    }

    #[tokio::test]
    async fn only_a_full_access_origin_may_frame_the_page() {
        if !included() {
            return;
        }
        let framed = LocalAccessPolicy::new(vec!["https://portal.hcrn.net".into()], vec!["chrome-extension://abc".into()]);
        assert!(csp(&get_page(framed, None).await).ends_with("frame-ancestors chrome-extension://abc"));
        // A value that would end the directive or break the header never widens the policy.
        for bad in ["https://a.example; script-src *", "https://a.example\nx", "https://a.example, x"] {
            let policy = LocalAccessPolicy::new(vec![], vec![bad.into()]);
            assert!(csp(&get_page(policy, None).await).ends_with("frame-ancestors 'none'"), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_foreign_host_name_gets_no_page() {
        let r = get_page(LocalAccessPolicy::default(), Some("evil.example:7380")).await;
        assert_eq!(r.status().as_u16(), 403);
    }

    #[test]
    fn hashes_are_those_of_the_browser() {
        // sha256("alert(1)"), as in `openssl dgst -sha256 -binary | base64`.
        let want = "'sha256-bhHHL3z2vDgxUt0W3dWQOrprscmda2Y5pLsLg4GF+pI='";
        assert_eq!(script_hashes("<p><script>alert(1)</script><script>alert(1)</script>"), [want, want]);
        assert_eq!(script_hashes(&page("<head>\r\n<script>a\r\nb</script>"))[1], script_hashes("<script>a\nb</script>")[0]);
    }
}
