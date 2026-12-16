//! The dashboard's own files: the built pages, from the folder of the release
//! this server runs. Any path that is not a file is the dashboard's page, which
//! finds its way from the path itself.

use crate::{Api, Fail};
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use std::path::{Component, Path, PathBuf};

/// What the pages may load: only from here, and nothing may frame them.
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn kind(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "png" => "image/png",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

/// `uri`'s path as a file under `root`, if it names one there and climbs out of nothing.
fn file_of(root: &Path, uri: &Uri) -> Option<PathBuf> {
    let relative = Path::new(uri.path().trim_start_matches('/'));
    if !relative.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    let path = root.join(relative);
    path.is_file().then_some(path)
}

pub async fn serve(State(api): State<Api>, uri: Uri) -> Result<Response, Fail> {
    let Some(root) = api.0.host.files() else {
        return Err(Fail::missing("the dashboard is not installed on this server"));
    };
    let (path, page) = match file_of(&root, &uri) {
        Some(path) => (path, false),
        None => (root.join("index.html"), true),
    };
    let body = tokio::fs::read(&path).await.map_err(|_| Fail::missing("the dashboard is not installed on this server"))?;
    let cache = if !page && uri.path().starts_with("/assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind(&path)));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(PAGE_CSP));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_files_under_the_folder_are_served() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("assets")).unwrap();
        std::fs::write(dir.path().join("assets/a.js"), "x").unwrap();
        let file = |p: &str| file_of(dir.path(), &p.parse().unwrap());
        assert!(file("/assets/a.js").is_some());
        assert!(file("/assets/../assets/a.js").is_none());
        assert!(file("/assets").is_none(), "a folder is no file");
        assert!(file("/sites/example.com").is_none());
        assert!(file("/%2e%2e/etc/passwd").is_none());
        assert_eq!(kind(Path::new("a.woff2")), "font/woff2");
    }
}
