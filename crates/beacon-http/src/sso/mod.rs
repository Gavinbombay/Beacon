use anyhow::{anyhow, Result};
use axum::{
    extract::Request,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use beacon_core::{host_in_domain, is_dns_name, AuthManager, SsoConfig};
use percent_encoding::percent_decode_str;
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};
use url::{form_urlencoded, Url};
use uuid::Uuid;

const OWNER: &str = "owner";
const MAX_COOKIE_BYTES: usize = 4096;
mod portal;

pub(super) const IDENTITY_HEADERS: [&str; 3] =
    ["x-ecosystem-user", "x-ecosystem-role", "x-ecosystem-auth"];

pub(super) fn strip_identity(headers: &mut HeaderMap) {
    for name in IDENTITY_HEADERS {
        headers.remove(name);
    }
    // Some upstream frameworks map dashes and underscores to the same field.
    let aliases: Vec<_> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str();
            name.contains('_') && IDENTITY_HEADERS.contains(&name.replace('_', "-").as_str())
        })
        .cloned()
        .collect();
    for name in aliases {
        headers.remove(name);
    }
}

pub(super) struct Sso {
    config: SsoConfig,
    auth: Arc<AuthManager>,
    origin: String,
    login_url: String,
    csp: HeaderValue,
    key: hmac::Key,
    revoked: RwLock<HashMap<Uuid, u64>>,
}

#[derive(Serialize, Deserialize)]
struct Session {
    sub: String,
    role: String,
    iat: u64,
    exp: u64,
    jti: Uuid,
}

impl Sso {
    pub(super) fn new(mut config: SsoConfig, auth: Arc<AuthManager>) -> Result<Self> {
        config.validate(auth.enabled())?;
        config.portal_host.make_ascii_lowercase();
        config.cookie_domain.make_ascii_lowercase();
        for pattern in &mut config.protected_hosts {
            pattern.make_ascii_lowercase();
        }
        config.session_ttl_seconds = config.session_ttl_seconds.clamp(300, 604800);

        let key = match config.signing_secret.take() {
            Some(secret) => hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            None => {
                let mut secret = [0u8; 32];
                SystemRandom::new()
                    .fill(&mut secret)
                    .map_err(|_| anyhow!("could not generate the SSO signing key"))?;
                hmac::Key::new(hmac::HMAC_SHA256, &secret)
            }
        };

        let style_hash =
            STANDARD.encode(digest::digest(&digest::SHA256, portal::STYLES.as_bytes()));
        let domain = config.cookie_domain.trim_start_matches('.');
        // Browsers can apply form-action to the redirect after a successful login.
        let csp = HeaderValue::from_str(&format!(
            "default-src 'none'; style-src 'sha256-{style_hash}'; form-action 'self' https://{domain} https://*.{domain}; base-uri 'none'; frame-ancestors 'none'"
        ))?;
        let origin = format!("https://{}", config.portal_host);
        let login_url = format!("{origin}/login");
        Ok(Self {
            config,
            auth,
            origin,
            login_url,
            csp,
            key,
            revoked: RwLock::new(HashMap::new()),
        })
    }

    pub(super) fn is_portal(&self, host: &str) -> bool {
        host.trim_end_matches('.')
            .eq_ignore_ascii_case(&self.config.portal_host)
    }

    pub(crate) fn verify_session_subject(&self, headers: &HeaderMap) -> Option<String> {
        self.session(headers).map(|session| session.sub)
    }

    pub(crate) fn login_redirect_for(&self, next_url: &str) -> Option<String> {
        let next = self.safe_next(Some(next_url))?;
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("next", &next)
            .finish();
        Some(format!("{}?{query}", self.login_url))
    }

    pub(super) fn gate(
        &self,
        req: &mut Request,
        host: &str,
        route_host: Option<&str>,
    ) -> Option<Response> {
        let protected = self.is_protected(host)
            || route_host.is_some_and(|route_host| self.is_protected(route_host));
        if protected && !self.bypasses(req) {
            let identity = self
                .session(req.headers())
                .and_then(|session| HeaderValue::from_str(&session.sub).ok());
            let Some(user) = identity else {
                return Some(self.unauthenticated(req, host));
            };
            let [user_header, role_header, auth_header] = IDENTITY_HEADERS;
            req.headers_mut().insert(user_header, user);
            req.headers_mut()
                .insert(role_header, HeaderValue::from_static(OWNER));
            req.headers_mut()
                .insert(auth_header, HeaderValue::from_static("beacon-sso"));
        }
        if host_in_domain(host.trim_end_matches('.'), self.cookie_domain()) {
            self.strip_cookie(req.headers_mut());
        }
        None
    }

    fn sign(&self, session: &Session) -> serde_json::Result<String> {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(session)?);
        let tag = hmac::sign(&self.key, payload.as_bytes());
        Ok(format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag)))
    }

    fn session(&self, headers: &HeaderMap) -> Option<Session> {
        let mut cookie_values = headers
            .get_all(header::COOKIE)
            .iter()
            .flat_map(|header| header.as_bytes().split(|byte| *byte == b';'))
            .filter_map(|pair| self.cookie_value(pair));
        let signed_value = cookie_values.next()?;
        if cookie_values.next().is_some() || signed_value.len() > MAX_COOKIE_BYTES {
            return None;
        }
        let (payload, tag) = std::str::from_utf8(signed_value).ok()?.split_once('.')?;
        let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
        hmac::verify(&self.key, payload.as_bytes(), &tag).ok()?;
        let session: Session =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        let now = now_seconds();
        if session.iat > now
            || session.exp <= now
            || session.role != OWNER
            || self.revoked.read().unwrap().contains_key(&session.jti)
        {
            return None;
        }
        Some(session)
    }

    fn cookie_value<'a>(&self, pair: &'a [u8]) -> Option<&'a [u8]> {
        let mut pair = pair.trim_ascii().splitn(2, |byte| *byte == b'=');
        let name = pair.next()?.trim_ascii();
        if name == self.config.cookie_name.as_bytes() {
            return Some(pair.next().unwrap_or_default().trim_ascii());
        }
        None
    }

    fn strip_cookie(&self, headers: &mut HeaderMap) {
        if !headers.get_all(header::COOKIE).iter().any(|value| {
            value
                .as_bytes()
                .split(|byte| *byte == b';')
                .any(|pair| self.cookie_value(pair).is_some())
        }) {
            return;
        }

        let remaining: Vec<_> = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| {
                let pairs: Vec<_> = value
                    .as_bytes()
                    .split(|byte| *byte == b';')
                    .map(|pair| pair.trim_ascii())
                    .filter(|pair| !pair.is_empty() && self.cookie_value(pair).is_none())
                    .collect();
                if pairs.is_empty() {
                    return None;
                }
                let mut value = HeaderValue::from_bytes(&pairs.join(b"; ".as_slice())).ok()?;
                value.set_sensitive(true);
                Some(value)
            })
            .collect();
        headers.remove(header::COOKIE);
        for value in remaining {
            headers.append(header::COOKIE, value);
        }
    }

    fn set_cookie(&self, mut response: Response, value: &str, max_age: u64) -> Response {
        let mut cookie = HeaderValue::from_str(&format!(
            "{}={value}; Domain={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}",
            self.config.cookie_name, self.config.cookie_domain
        ))
        .expect("validated SSO cookie settings");
        cookie.set_sensitive(true);
        response.headers_mut().insert(header::SET_COOKIE, cookie);
        response
    }

    fn cookie_domain(&self) -> &str {
        self.config
            .cookie_domain
            .strip_prefix('.')
            .unwrap_or(&self.config.cookie_domain)
    }

    fn is_protected(&self, host: &str) -> bool {
        self.config
            .protected_hosts
            .iter()
            .any(|pattern| matches_host(host, pattern))
    }

    fn safe_next(&self, next: Option<&str>) -> Option<String> {
        let next = next?;
        let authority = next
            .strip_prefix("https://")?
            .split(['/', '?', '#'])
            .next()?;
        if !is_dns_name(authority)
            || next.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            || percent_decode_str(next).any(|byte| byte == b'\\' || byte.is_ascii_control())
        {
            return None;
        }
        let url = Url::parse(next).ok()?;
        let host = url.host_str()?;
        if host == self.config.portal_host || host_in_domain(host, self.cookie_domain()) {
            return Some(url.into());
        }
        None
    }

    fn bypasses(&self, req: &Request) -> bool {
        let path = req.uri().path();
        if !self
            .config
            .bypass_bearer_paths
            .iter()
            .any(|prefix| path.starts_with(prefix))
        {
            return false;
        }

        let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
        let bearer = values
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .is_some_and(|(scheme, value)| {
                scheme.eq_ignore_ascii_case("bearer") && !value.trim().is_empty()
            });
        // Keep paths which normalize outside the configured prefix behind the gate.
        bearer
            && values.next().is_none()
            && path.split('/').all(|segment| {
                let segment = percent_decode_str(segment).decode_utf8_lossy();
                (segment != "." && segment != "..") && !segment.contains(['/', '\\', '%'])
            })
    }

    fn unauthenticated(&self, req: &Request, host: &str) -> Response {
        let mut response = if browser_navigation(req) {
            let path = req.uri().path_and_query().map_or("/", |path| path.as_str());
            let target = format!("https://{host}{path}");
            let location = match self.safe_next(Some(&target)) {
                Some(next) => {
                    let query = form_urlencoded::Serializer::new(String::new())
                        .append_pair("next", &next)
                        .finish();
                    format!("{}?{query}", self.login_url)
                }
                None => self.login_url.clone(),
            };
            redirect(StatusCode::FOUND, &location)
        } else {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "sso_required", "login_url": self.login_url})),
            )
                .into_response()
        };
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

fn matches_host(host: &str, pattern: &str) -> bool {
    let host = host.trim_end_matches('.');
    match pattern.strip_prefix("*.") {
        Some(suffix) => !host.eq_ignore_ascii_case(suffix) && host_in_domain(host, suffix),
        None => host.eq_ignore_ascii_case(pattern),
    }
}

fn browser_navigation(req: &Request) -> bool {
    (req.method() == Method::GET || req.method() == Method::HEAD)
        && (req
            .headers()
            .get("sec-fetch-mode")
            .is_some_and(|mode| mode == "navigate")
            || req
                .headers()
                .get_all(header::ACCEPT)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(','))
                .any(|media_type| {
                    media_type
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("text/html")
                }))
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn redirect(status: StatusCode, location: &str) -> Response {
    (status, [(header::LOCATION, location)]).into_response()
}

#[cfg(test)]
mod tests;
