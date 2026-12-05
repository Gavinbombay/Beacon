use super::{
    json_no_store, now_seconds, oauth_error, random_token_b64url, OAuthProvider,
    PersistedOAuthClient, RateBucket, RegisteredClient, MAX_BODY_BYTES, MAX_REGISTER_SOURCES,
    REGISTER_LIMIT_PER_WINDOW, REGISTER_WINDOW_SECONDS,
};
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, Request},
    http::{header, StatusCode},
    response::Response,
};
use beacon_core::is_dns_name;
use serde::Deserialize;
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};
use url::{Host, Url};

const MAX_REDIRECT_URIS: usize = 10;
const MAX_REDIRECT_URI_LEN: usize = 2048;
const MAX_CLIENT_NAME_LEN: usize = 128;

#[derive(Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

impl OAuthProvider {
    pub(super) async fn handle_register(&self, req: Request) -> Response {
        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if !content_type.eq_ignore_ascii_case("application/json") {
            return oauth_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid_client_metadata",
                "Content-Type must be application/json",
            );
        }

        let source_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|peer| self.auth.login_source(peer.0.ip(), req.headers()));

        if let Some(ip) = source_ip {
            if !self.admit_registration(ip) {
                return oauth_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "invalid_client_metadata",
                    "registration rate limit exceeded",
                );
            }
        }

        let Ok(body) = to_bytes(req.into_body(), MAX_BODY_BYTES).await else {
            return oauth_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_client_metadata",
                "registration payload too large",
            );
        };

        let Ok(payload) = serde_json::from_slice::<RegisterRequest>(&body) else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "malformed client registration JSON",
            );
        };

        if payload.redirect_uris.is_empty() || payload.redirect_uris.len() > MAX_REDIRECT_URIS {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uris must contain between 1 and 10 URIs",
            );
        }

        let mut deduped_uris = Vec::with_capacity(payload.redirect_uris.len());
        for uri in &payload.redirect_uris {
            if let Err(msg) = validate_redirect_uri(uri) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", msg);
            }
            if !deduped_uris.contains(uri) {
                deduped_uris.push(uri.clone());
            }
        }

        if let Some(ref grant_types) = payload.grant_types {
            if grant_types.is_empty()
                || !grant_types
                    .iter()
                    .all(|g| g == "authorization_code" || g == "refresh_token")
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "unsupported grant_types; only authorization_code and refresh_token are allowed",
                );
            }
        }

        if let Some(ref response_types) = payload.response_types {
            if response_types.is_empty() || !response_types.iter().all(|r| r == "code") {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "unsupported response_types; only code is allowed",
                );
            }
        }

        if let Some(ref auth_method) = payload.token_endpoint_auth_method {
            if auth_method != "none" {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "only public PKCE clients (token_endpoint_auth_method=none) are supported",
                );
            }
        }

        let client_name = payload
            .client_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_CLIENT_NAME_LEN)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "MCP Client".to_string());

        let Ok(rand_id) = random_token_b64url(16) else {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "could not generate client_id",
            );
        };
        let client_id = format!("beacon_{rand_id}");
        let issued_at = now_seconds();

        let client = RegisteredClient {
            client_id: client_id.clone(),
            client_name: client_name.clone(),
            redirect_uris: deduped_uris.clone(),
        };

        struct RegistrationSlotGuard<'a> {
            state: &'a std::sync::RwLock<super::OAuthState>,
            active: bool,
        }
        impl Drop for RegistrationSlotGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let mut state = self.state.write().unwrap();
                    state.pending_registrations = state.pending_registrations.saturating_sub(1);
                }
            }
        }

        let mut slot_guard = {
            let mut state = self.state.write().unwrap();
            if state.clients.len() + state.pending_registrations >= self.max_registered_clients {
                return oauth_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "invalid_client_metadata",
                    "maximum registered clients reached",
                );
            }
            state.pending_registrations += 1;
            RegistrationSlotGuard {
                state: &self.state,
                active: true,
            }
        };

        if let Some(ref store) = self.persistence {
            let persisted = PersistedOAuthClient {
                client_id: client_id.clone(),
                client_name: client_name.clone(),
                redirect_uris: deduped_uris.clone(),
                created_at: issued_at as i64,
            };
            if let Err(err) = store.upsert_client(persisted).await {
                tracing::error!("failed to persist oauth client registration: {err}");
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "could not persist client registration",
                );
            }
        }

        {
            let mut state = self.state.write().unwrap();
            state.pending_registrations = state.pending_registrations.saturating_sub(1);
            slot_guard.active = false;
            state.clients.insert(client_id.clone(), client);
        }

        json_no_store(
            StatusCode::CREATED,
            json!({
                "client_id": client_id,
                "client_id_issued_at": issued_at,
                "client_name": client_name,
                "redirect_uris": deduped_uris,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none"
            }),
        )
    }

    fn admit_registration(&self, source: IpAddr) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(REGISTER_WINDOW_SECONDS);
        let mut state = self.state.write().unwrap();
        state.register_rates.retain(|_, b| b.reset_at > now);
        if !state.register_rates.contains_key(&source)
            && state.register_rates.len() >= MAX_REGISTER_SOURCES
        {
            return false;
        }
        let bucket = state.register_rates.entry(source).or_insert(RateBucket {
            count: 0,
            reset_at: now + window,
        });
        if bucket.count >= REGISTER_LIMIT_PER_WINDOW {
            return false;
        }
        bucket.count += 1;
        true
    }
}

pub(super) fn validate_redirect_uri(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() || raw.len() > MAX_REDIRECT_URI_LEN {
        return Err("redirect_uri length out of bounds");
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("redirect_uri must not contain whitespace or control characters");
    }
    let url = Url::parse(raw).map_err(|_| "redirect_uri is not a valid URL")?;
    if url.fragment().is_some() {
        return Err("redirect_uri must not contain a fragment");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("redirect_uri must not contain userinfo");
    }
    let Some(host) = url.host() else {
        return Err("redirect_uri must include a host");
    };

    let scheme = url.scheme();
    match host {
        Host::Domain(domain) => {
            if domain.contains('*') {
                return Err("redirect_uri must not contain wildcard hosts");
            }
            let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
            if normalized == "localhost" {
                if scheme == "http" || scheme == "https" {
                    return Ok(());
                }
                return Err("loopback redirect_uri must use http or https");
            }
            if scheme != "https" {
                return Err("non-loopback redirect_uri must use https");
            }
            if !is_dns_name(&normalized)
                || normalized.ends_with(".localhost")
                || normalized.ends_with(".local")
                || normalized.ends_with(".internal")
            {
                return Err("redirect_uri host must be a public DNS name");
            }
            Ok(())
        }
        Host::Ipv4(v4) => {
            if v4.is_loopback() {
                if scheme == "http" || scheme == "https" {
                    return Ok(());
                }
                return Err("loopback redirect_uri must use http or https");
            }
            if scheme != "https" {
                return Err("non-loopback redirect_uri must use https");
            }
            if is_disallowed_ipv4(v4) {
                return Err("redirect_uri must not target private or reserved IP addresses");
            }
            Ok(())
        }
        Host::Ipv6(v6) => {
            let canonical = IpAddr::V6(v6).to_canonical();
            match canonical {
                IpAddr::V4(v4) => {
                    if v4.is_loopback() {
                        if scheme == "http" || scheme == "https" {
                            return Ok(());
                        }
                        return Err("loopback redirect_uri must use http or https");
                    }
                    if scheme != "https" {
                        return Err("non-loopback redirect_uri must use https");
                    }
                    if is_disallowed_ipv4(v4) {
                        return Err(
                            "redirect_uri must not target private or reserved IP addresses",
                        );
                    }
                    Ok(())
                }
                IpAddr::V6(v6_canon) => {
                    if v6_canon.is_loopback() {
                        if scheme == "http" || scheme == "https" {
                            return Ok(());
                        }
                        return Err("loopback redirect_uri must use http or https");
                    }
                    if scheme != "https" {
                        return Err("non-loopback redirect_uri must use https");
                    }
                    if is_disallowed_ipv6(v6_canon) {
                        return Err(
                            "redirect_uri must not target private or reserved IP addresses",
                        );
                    }
                    Ok(())
                }
            }
        }
    }
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // CGNAT 100.64.0.0/10
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        // Current network 0.0.0.0/8
        || octets[0] == 0
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    ip.is_unspecified()
        || ip.is_multicast()
        // Unique local fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
}
