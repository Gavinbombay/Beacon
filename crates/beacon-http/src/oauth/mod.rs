use anyhow::{anyhow, Result};
use axum::{
    body::Body,
    extract::Request,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use beacon_core::{AuthManager, OAuthConfig};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, RwLock},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use url::Url;
use uuid::Uuid;

mod authorize;
mod register;
mod token;

#[cfg(test)]
mod tests;

const TOKEN_VERSION: &str = "bmcp1";
const MAX_TOKEN_BYTES: usize = 8192;
const MAX_BODY_BYTES: usize = 16 * 1024;
const CONSENT_TTL_SECONDS: u64 = 900;
const MAX_PENDING_CONSENTS: usize = 512;
const MAX_PENDING_CONSENTS_PER_IP: usize = 16;
const MAX_AUTH_CODES: usize = 1024;
const MAX_REFRESH_TOKENS: usize = 4096;
const MAX_REGISTER_SOURCES: usize = 1024;
const REGISTER_LIMIT_PER_WINDOW: u32 = 20;
const REGISTER_WINDOW_SECONDS: u64 = 600;
const CSRF_COOKIE_NAME: &str = "beacon_oauth_csrf";

pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedOAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedRefreshToken {
    pub token_hash: [u8; 32],
    pub family_id: Uuid,
    pub subject: String,
    pub client_id: String,
    pub resource: String,
    pub scope: String,
    pub exp: i64,
    pub revoked: bool,
    pub created_at: i64,
}

pub trait OAuthPersistence: Send + Sync {
    fn load_clients(&self) -> BoxFuture<'_, anyhow::Result<Vec<PersistedOAuthClient>>>;
    fn upsert_client(&self, client: PersistedOAuthClient) -> BoxFuture<'_, anyhow::Result<()>>;
    fn load_refresh_tokens(&self) -> BoxFuture<'_, anyhow::Result<Vec<PersistedRefreshToken>>>;
    fn upsert_refresh_token(
        &self,
        token: PersistedRefreshToken,
    ) -> BoxFuture<'_, anyhow::Result<()>>;
    fn rotate_refresh_token(
        &self,
        old_token_hash: [u8; 32],
        new_token: PersistedRefreshToken,
        now: i64,
        min_revoke_exp: i64,
    ) -> BoxFuture<'_, anyhow::Result<bool>>;
    fn revoke_refresh_family(
        &self,
        family_id: Uuid,
        min_revoke_exp: i64,
    ) -> BoxFuture<'_, anyhow::Result<()>>;
    fn prune_expired_refresh_tokens(&self, now: i64) -> BoxFuture<'_, anyhow::Result<()>>;
}

pub(crate) trait SessionVerifier: Send + Sync {
    fn verify_session(&self, headers: &HeaderMap) -> Option<String>;
    fn login_redirect_url(&self, next_url: &str) -> Option<String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct McpPrincipal {
    pub subject: String,
    pub client_id: String,
    pub resource: String,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthError {
    MissingToken,
    InvalidFormat,
    InvalidSignature,
    Expired,
    WrongAudience,
    Revoked,
}

#[derive(Clone)]
pub(super) struct RegisteredClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
}

#[derive(Clone)]
pub(super) struct PendingConsent {
    pub peer_ip: Option<IpAddr>,
    pub csrf_token: String,
    pub subject: Option<String>,
    pub host: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: Option<String>,
    pub scope: String,
    pub resource: String,
    pub exp: u64,
}

#[derive(Clone)]
pub(super) struct AuthCodeRecord {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub subject: String,
    pub scope: String,
    pub resource: String,
    pub exp: u64,
    pub used: bool,
    pub family_id: Uuid,
}

#[derive(Clone)]
pub(super) struct RefreshTokenRecord {
    pub family_id: Uuid,
    #[allow(dead_code)]
    pub created_at: u64,
    pub client_id: String,
    pub subject: String,
    pub resource: String,
    pub scope: String,
    pub exp: u64,
    pub used: bool,
}

#[derive(Clone, Debug)]
pub(super) struct RateBucket {
    pub count: u32,
    pub reset_at: Instant,
}

#[derive(Default)]
pub(super) struct OAuthState {
    pub clients: HashMap<String, RegisteredClient>,
    pub pending_registrations: usize,
    pub pending_consents: HashMap<[u8; 32], PendingConsent>,
    pub auth_codes: HashMap<[u8; 32], AuthCodeRecord>,
    pub refresh_tokens: HashMap<[u8; 32], RefreshTokenRecord>,
    pub family_jtis: HashMap<Uuid, Vec<(Uuid, u64)>>,
    pub revoked_jtis: HashMap<Uuid, u64>,
    pub revoked_families: HashMap<Uuid, u64>,
    pub register_rates: HashMap<IpAddr, RateBucket>,
}

impl OAuthState {
    pub(super) fn prune(&mut self, now: u64) {
        self.pending_consents.retain(|_, v| v.exp > now);
        self.auth_codes.retain(|_, v| v.exp > now);
        self.refresh_tokens.retain(|_, v| v.exp > now);
        self.revoked_jtis.retain(|_, exp| *exp > now);
        self.revoked_families.retain(|_, exp| *exp > now);
        self.family_jtis.retain(|_, list| {
            list.retain(|(_, exp)| *exp > now);
            !list.is_empty()
        });
    }

    pub(super) fn revoke_family(&mut self, family_id: Uuid, now: u64, access_ttl: u64) {
        let mut max_exp = now.saturating_add(access_ttl);
        for record in self.refresh_tokens.values_mut() {
            if record.family_id == family_id {
                max_exp = max_exp.max(record.exp);
                record.used = true;
                record.exp = now;
            }
        }
        if let Some(jtis) = self.family_jtis.remove(&family_id) {
            for (jti, exp) in jtis {
                if exp > now {
                    max_exp = max_exp.max(exp);
                    self.revoked_jtis.insert(jti, exp);
                }
            }
        }
        self.revoked_families.insert(family_id, max_exp);
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub client_id: String,
    pub scope: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: Uuid,
    pub fam: Uuid,
}

pub(crate) struct OAuthProvider {
    pub(super) auth: Arc<AuthManager>,
    pub(super) sso: Option<Arc<dyn SessionVerifier>>,
    pub(super) key: hmac::Key,
    pub(super) access_token_ttl_seconds: u64,
    pub(super) refresh_token_ttl_seconds: u64,
    pub(super) auth_code_ttl_seconds: u64,
    pub(super) max_registered_clients: usize,
    pub(super) persistence: Option<Arc<dyn OAuthPersistence>>,
    pub(super) state: RwLock<OAuthState>,
}

impl OAuthProvider {
    pub(crate) fn new(
        config: OAuthConfig,
        auth: Arc<AuthManager>,
        sso: Option<Arc<dyn SessionVerifier>>,
    ) -> Result<Self> {
        config.validate()?;
        let secret_material = match config.signing_secret.as_deref() {
            Some(secret) if !secret.trim().is_empty() => secret.as_bytes().to_vec(),
            _ => {
                let mut random = [0u8; 32];
                SystemRandom::new()
                    .fill(&mut random)
                    .map_err(|_| anyhow!("could not generate OAuth signing key"))?;
                random.to_vec()
            }
        };

        // Always domain-separate the OAuth signing key from any shared secret.
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"beacon-mcp-oauth-v1:");
        ctx.update(&secret_material);
        let derived = ctx.finish();
        let key = hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref());

        let access_token_ttl_seconds = config.access_token_ttl_seconds.clamp(60, 86400);
        let refresh_token_ttl_seconds = config
            .refresh_token_ttl_seconds
            .clamp(300, 7_776_000)
            .max(access_token_ttl_seconds);
        Ok(Self {
            auth,
            sso,
            key,
            access_token_ttl_seconds,
            refresh_token_ttl_seconds,
            auth_code_ttl_seconds: config.auth_code_ttl_seconds.clamp(15, 600),
            max_registered_clients: config.max_registered_clients.clamp(1, 4096),
            persistence: None,
            state: RwLock::new(OAuthState::default()),
        })
    }

    pub(crate) fn with_persistence(
        mut self,
        persistence: Option<Arc<dyn OAuthPersistence>>,
    ) -> Self {
        self.persistence = persistence;
        self
    }

    pub(crate) async fn load_persisted(&self) -> Result<()> {
        let Some(ref store) = self.persistence else {
            return Ok(());
        };
        let now = now_seconds();
        if let Err(err) = store.prune_expired_refresh_tokens(now as i64).await {
            tracing::warn!("failed to prune expired oauth refresh tokens on startup: {err}");
        }
        let clients = store.load_clients().await?;
        let tokens = store.load_refresh_tokens().await?;

        let mut clients = clients;
        clients.sort_by_key(|c| c.created_at);
        if clients.len() > self.max_registered_clients {
            tracing::warn!(
                loaded = clients.len(),
                cap = self.max_registered_clients,
                "persisted oauth clients exceed max_registered_clients; truncating hydrated set"
            );
            clients.truncate(self.max_registered_clients);
        }

        let mut state = self.state.write().unwrap();
        state.prune(now);
        for c in clients {
            state.clients.insert(
                c.client_id.clone(),
                RegisteredClient {
                    client_id: c.client_id,
                    client_name: c.client_name,
                    redirect_uris: c.redirect_uris,
                },
            );
        }
        let mut family_status: HashMap<Uuid, (bool, u64)> = HashMap::new();
        for t in tokens {
            if t.exp <= now as i64 {
                continue;
            }
            let exp_u64 = t.exp as u64;
            let entry = family_status.entry(t.family_id).or_insert((false, exp_u64));
            if !t.revoked {
                entry.0 = true;
            }
            entry.1 = entry.1.max(exp_u64);
            state.refresh_tokens.insert(
                t.token_hash,
                RefreshTokenRecord {
                    family_id: t.family_id,
                    created_at: t.created_at.max(0) as u64,
                    client_id: t.client_id,
                    subject: t.subject,
                    resource: t.resource,
                    scope: t.scope,
                    exp: exp_u64,
                    used: t.revoked,
                },
            );
        }
        for (family_id, (has_active, max_exp)) in family_status {
            if !has_active {
                state.revoked_families.insert(family_id, max_exp);
            }
        }
        Ok(())
    }

    pub(crate) fn is_oauth_path(path: &str) -> bool {
        if path == "/.well-known/oauth-protected-resource"
            || path == "/.well-known/oauth-authorization-server"
            || path == "/oauth/register"
            || path == "/oauth/authorize"
            || path == "/oauth/token"
        {
            return true;
        }
        if let Some(rest) = path.strip_prefix("/.well-known/oauth-protected-resource/") {
            return !rest.is_empty()
                && !rest.contains('\\')
                && !rest.split('/').any(|seg| seg == ".." || seg == ".");
        }
        false
    }

    pub(crate) fn www_authenticate_header(host: &str) -> String {
        let host = normalize_host(host);
        format!(r#"Bearer resource_metadata="https://{host}/.well-known/oauth-protected-resource""#)
    }

    pub(crate) async fn handle(&self, req: Request, host: &str, mcp_path: &str) -> Response {
        let host = normalize_host(host);
        let path = req.uri().path().to_string();
        let head = req.method() == Method::HEAD;
        let method = if head { &Method::GET } else { req.method() };

        let mut response = match (method, path.as_str()) {
            (&Method::GET, "/.well-known/oauth-protected-resource") => {
                self.protected_resource_metadata(&host, mcp_path)
            }
            (&Method::GET, p) if p.starts_with("/.well-known/oauth-protected-resource/") => {
                self.protected_resource_metadata(&host, mcp_path)
            }
            (&Method::GET, "/.well-known/oauth-authorization-server") => {
                self.authorization_server_metadata(&host)
            }
            (&Method::POST, "/oauth/register") => self.handle_register(req).await,
            (&Method::GET, "/oauth/authorize") => self.handle_authorize_get(req, &host, mcp_path),
            (&Method::POST, "/oauth/authorize") => {
                self.handle_authorize_post(req, &host, mcp_path).await
            }
            (&Method::POST, "/oauth/token") => self.handle_token(req, &host).await,
            (
                _,
                "/.well-known/oauth-protected-resource" | "/.well-known/oauth-authorization-server",
            ) => method_not_allowed("GET, HEAD"),
            (_, p) if p.starts_with("/.well-known/oauth-protected-resource/") => {
                method_not_allowed("GET, HEAD")
            }
            (_, "/oauth/register" | "/oauth/token") => method_not_allowed("POST"),
            (_, "/oauth/authorize") => method_not_allowed("GET, HEAD, POST"),
            _ => StatusCode::NOT_FOUND.into_response(),
        };

        if head {
            *response.body_mut() = Body::empty();
        }
        response
    }

    pub(crate) fn verify_mcp_bearer(
        &self,
        token: &str,
        expected_resource: &str,
    ) -> Result<McpPrincipal, AuthError> {
        let token = token.trim();
        if token.is_empty() {
            return Err(AuthError::MissingToken);
        }
        if token.len() > MAX_TOKEN_BYTES || token.chars().any(char::is_whitespace) {
            return Err(AuthError::InvalidFormat);
        }

        let mut parts = token.split('.');
        let version = parts.next().ok_or(AuthError::InvalidFormat)?;
        let payload_b64 = parts.next().ok_or(AuthError::InvalidFormat)?;
        let sig_b64 = parts.next().ok_or(AuthError::InvalidFormat)?;
        if parts.next().is_some()
            || version != TOKEN_VERSION
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            return Err(AuthError::InvalidFormat);
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| AuthError::InvalidFormat)?;
        let signing_input = format!("{version}.{payload_b64}");
        hmac::verify(&self.key, signing_input.as_bytes(), &sig_bytes)
            .map_err(|_| AuthError::InvalidSignature)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| AuthError::InvalidFormat)?;
        let claims: AccessTokenClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| AuthError::InvalidFormat)?;

        let now = now_seconds();
        if claims.exp <= now || claims.iat > now.saturating_add(30) {
            return Err(AuthError::Expired);
        }

        {
            let state = self.state.read().unwrap();
            if state.revoked_jtis.contains_key(&claims.jti)
                || state
                    .revoked_families
                    .get(&claims.fam)
                    .is_some_and(|&exp| exp > now)
            {
                return Err(AuthError::Revoked);
            }
        }

        let expected_canonical =
            canonicalize_resource_url(expected_resource).ok_or(AuthError::WrongAudience)?;
        let actual_canonical =
            canonicalize_resource_url(&claims.aud).ok_or(AuthError::WrongAudience)?;
        if actual_canonical != expected_canonical {
            return Err(AuthError::WrongAudience);
        }

        Ok(McpPrincipal {
            subject: claims.sub,
            client_id: claims.client_id,
            resource: claims.aud,
            scope: claims.scope,
        })
    }

    pub(super) fn ct_eq(&self, a: &[u8], b: &[u8]) -> bool {
        let tag = hmac::sign(&self.key, a);
        hmac::verify(&self.key, b, tag.as_ref()).is_ok()
    }

    pub(super) fn sign_access_token(&self, claims: &AccessTokenClaims) -> Result<String> {
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{TOKEN_VERSION}.{payload_b64}");
        let tag = hmac::sign(&self.key, signing_input.as_bytes());
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(tag.as_ref())
        ))
    }

    fn protected_resource_metadata(&self, host: &str, mcp_path: &str) -> Response {
        let resource = canonical_resource(host, mcp_path);
        let issuer = format!("https://{host}");
        json_no_store(
            StatusCode::OK,
            json!({
                "resource": resource,
                "authorization_servers": [issuer],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp"]
            }),
        )
    }

    fn authorization_server_metadata(&self, host: &str) -> Response {
        let issuer = format!("https://{host}");
        json_no_store(
            StatusCode::OK,
            json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/oauth/authorize"),
                "token_endpoint": format!("{issuer}/oauth/token"),
                "registration_endpoint": format!("{issuer}/oauth/register"),
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["mcp"]
            }),
        )
    }
}

pub(super) fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(super) fn canonical_resource(host: &str, mcp_path: &str) -> String {
    let host = normalize_host(host);
    let trimmed = mcp_path.trim_end_matches('/');
    let path = if trimmed.is_empty() {
        ""
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        mcp_path
    };
    format!("https://{host}{path}")
}

pub(super) fn canonicalize_resource_url(raw: &str) -> Option<String> {
    let url = Url::parse(raw.trim()).ok()?;
    if url.scheme() != "https" || url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    let port_suffix = match url.port() {
        Some(443) | None => String::new(),
        Some(p) => format!(":{p}"),
    };
    let path = url.path().trim_end_matches('/');
    Some(format!("https://{host}{port_suffix}{path}"))
}

pub(super) fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn random_token_b64url(num_bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; num_bytes];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| anyhow!("random generation failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

pub(super) fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub(super) fn json_no_store(status: StatusCode, body: serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

pub(super) fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    json_no_store(
        status,
        json!({
            "error": error,
            "error_description": description
        }),
    )
}

fn method_not_allowed(allow: &'static str) -> Response {
    let mut resp = (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, allow)]).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub(super) fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}
