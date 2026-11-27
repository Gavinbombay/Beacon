use axum::http::{header, HeaderMap};
pub use beacon_core::AuthManager;

pub fn extract_token(headers: &HeaderMap, header_name: &str) -> Option<String> {
    if let Some(token) = headers.get(header_name).and_then(|v| v.to_str().ok()) {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let mut parts = auth.splitn(2, ' ');
    let scheme = parts.next().unwrap_or_default();
    let value = parts.next().unwrap_or_default();
    if scheme.eq_ignore_ascii_case("bearer") && !value.trim().is_empty() {
        return Some(value.trim().to_string());
    }
    None
}
