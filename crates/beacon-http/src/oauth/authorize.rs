use super::{
    canonical_resource, canonicalize_resource_url, escape_html, now_seconds, random_token_b64url,
    sha256_bytes, AuthCodeRecord, OAuthProvider, PendingConsent, CONSENT_TTL_SECONDS,
    CSRF_COOKIE_NAME, MAX_AUTH_CODES, MAX_BODY_BYTES, MAX_PENDING_CONSENTS,
    MAX_PENDING_CONSENTS_PER_IP,
};
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, Request},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::digest;
use serde::Deserialize;
use std::net::SocketAddr;
use url::Url;
use uuid::Uuid;

const CONSENT_CSS: &str = r#"
:root { color-scheme: dark; }
body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem 1rem; display: flex; justify-content: center; }
main { width: 100%; max-width: 28rem; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.5rem; box-shadow: 0 12px 30px rgba(0,0,0,0.35); }
h1 { font-size: 1.25rem; margin: 0 0 0.75rem; }
p { color: #cbd5e1; line-height: 1.45; font-size: 0.95rem; }
dl { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 0.75rem 1rem; margin: 1rem 0; font-size: 0.9rem; }
dt { color: #94a3b8; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; margin-top: 0.5rem; }
dt:first-child { margin-top: 0; }
dd { margin: 0.15rem 0 0; word-break: break-all; color: #f8fafc; font-family: ui-monospace, SFMono-Regular, monospace; }
label { display: block; font-size: 0.85rem; margin-top: 0.75rem; color: #cbd5e1; }
input[type=text], input[type=password] { width: 100%; box-sizing: border-box; margin-top: 0.25rem; padding: 0.55rem 0.65rem; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }
.actions { display: flex; gap: 0.75rem; margin-top: 1.25rem; }
button { flex: 1; padding: 0.65rem 1rem; border-radius: 8px; border: 0; font-weight: 600; cursor: pointer; font-size: 0.95rem; }
button.approve { background: #2563eb; color: #ffffff; }
button.deny { background: #334155; color: #e2e8f0; }
"#;

#[derive(Default, Deserialize)]
struct AuthorizeQuery {
    #[serde(default)]
    response_type: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

#[derive(Deserialize)]
struct ConsentForm {
    csrf_token: String,
    decision: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

impl OAuthProvider {
    pub(super) fn handle_authorize_get(
        &self,
        req: Request,
        host: &str,
        mcp_path: &str,
    ) -> Response {
        let query_str = req.uri().query().unwrap_or("");
        let Ok(params) = serde_urlencoded::from_str::<AuthorizeQuery>(query_str) else {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Invalid authorization request",
                "The authorization query parameters could not be parsed.",
            );
        };

        let Some(client_id) = params.client_id.as_deref().filter(|s| !s.is_empty()) else {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Missing client_id",
                "A registered client_id is required.",
            );
        };

        let Some(redirect_uri) = params.redirect_uri.as_deref().filter(|s| !s.is_empty()) else {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Missing redirect_uri",
                "A registered redirect_uri is required.",
            );
        };

        // Strictly validate client_id and exact byte-for-byte redirect_uri BEFORE any redirect.
        let client = {
            let state = self.state.read().unwrap();
            state.clients.get(client_id).cloned()
        };
        let Some(client) = client else {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Unknown client",
                "The requested client_id is not registered.",
            );
        };
        if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Invalid redirect_uri",
                "The requested redirect_uri does not match the registered client.",
            );
        }

        let state_param = match params.state {
            Some(ref s) if s.len() > 8192 || s.chars().any(char::is_control) => {
                return redirect_oauth_error(
                    redirect_uri,
                    "invalid_request",
                    "state parameter is invalid",
                    None,
                );
            }
            other => other,
        };

        if params.response_type.as_deref() != Some("code") {
            return redirect_oauth_error(
                redirect_uri,
                "unsupported_response_type",
                "Only response_type=code is supported",
                state_param.as_deref(),
            );
        }

        if params.code_challenge_method.as_deref() != Some("S256") {
            return redirect_oauth_error(
                redirect_uri,
                "invalid_request",
                "PKCE with code_challenge_method=S256 is required",
                state_param.as_deref(),
            );
        }

        let Some(code_challenge) = params
            .code_challenge
            .as_deref()
            .filter(|c| is_valid_code_challenge(c))
        else {
            return redirect_oauth_error(
                redirect_uri,
                "invalid_request",
                "A valid S256 code_challenge is required",
                state_param.as_deref(),
            );
        };

        let expected_resource = canonical_resource(host, mcp_path);
        if let Some(ref requested_resource) = params.resource {
            match canonicalize_resource_url(requested_resource) {
                Some(ref canon) if canon == &expected_resource => {}
                _ => {
                    return redirect_oauth_error(
                        redirect_uri,
                        "invalid_target",
                        "Requested resource does not match this MCP endpoint",
                        state_param.as_deref(),
                    );
                }
            }
        }

        let scope = match normalize_scope(params.scope.as_deref()) {
            Ok(s) => s,
            Err(msg) => {
                return redirect_oauth_error(
                    redirect_uri,
                    "invalid_scope",
                    msg,
                    state_param.as_deref(),
                );
            }
        };

        // Check SSO session after all OAuth parameters have been validated.
        let subject = if let Some(ref sso) = self.sso {
            match sso.verify_session(req.headers()) {
                Some(sub) => Some(sub),
                None => {
                    let path_and_query = req
                        .uri()
                        .path_and_query()
                        .map_or("/oauth/authorize", |pq| pq.as_str());
                    let current_url = format!("https://{host}{path_and_query}");
                    return match sso.login_redirect_url(&current_url) {
                        Some(login_url) => redirect_no_store(StatusCode::FOUND, &login_url),
                        None => html_error(
                            StatusCode::UNAUTHORIZED,
                            "Authentication required",
                            "Please sign in before authorizing this client.",
                        ),
                    };
                }
            }
        } else {
            None
        };

        let Ok(csrf_token) = random_token_b64url(32) else {
            return html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server error",
                "Could not initialize authorization consent.",
            );
        };
        let peer_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|peer| self.auth.login_source(peer.0.ip(), req.headers()));
        let csrf_hash = sha256_bytes(csrf_token.as_bytes());
        let now = now_seconds();

        {
            let mut state = self.state.write().unwrap();
            state.prune(now);
            if let Some(ip) = peer_ip {
                while state
                    .pending_consents
                    .values()
                    .filter(|c| c.peer_ip == Some(ip))
                    .count()
                    >= MAX_PENDING_CONSENTS_PER_IP
                {
                    let oldest_key = state
                        .pending_consents
                        .iter()
                        .filter(|(_, c)| c.peer_ip == Some(ip))
                        .min_by_key(|(_, c)| c.exp)
                        .map(|(k, _)| *k);
                    if let Some(k) = oldest_key {
                        state.pending_consents.remove(&k);
                    } else {
                        break;
                    }
                }
            }
            if state.pending_consents.len() >= MAX_PENDING_CONSENTS {
                return html_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Busy",
                    "Too many pending authorization requests. Please try again.",
                );
            }
            state.pending_consents.insert(
                csrf_hash,
                PendingConsent {
                    peer_ip,
                    csrf_token: csrf_token.clone(),
                    subject: subject.clone(),
                    host: host.to_string(),
                    client_id: client.client_id.clone(),
                    redirect_uri: redirect_uri.to_string(),
                    code_challenge: code_challenge.to_string(),
                    state: state_param,
                    scope: scope.clone(),
                    resource: expected_resource.clone(),
                    exp: now + CONSENT_TTL_SECONDS,
                },
            );
        }

        let redirect_host_display = Url::parse(redirect_uri)
            .ok()
            .and_then(|u| {
                u.host_str().map(|h| match u.port() {
                    Some(p) => format!("{}://{h}:{p}", u.scheme()),
                    None => format!("{}://{h}", u.scheme()),
                })
            })
            .unwrap_or_else(|| redirect_uri.to_string());

        let auth_fields = match subject.as_deref() {
            Some(user) => format!(
                r#"<p>Signed in as <strong>{}</strong>.</p>"#,
                escape_html(user)
            ),
            None => r#"<label for="username">Username</label>
<input id="username" name="username" type="text" autocomplete="username" required>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>"#
                .to_string(),
        };

        let body_html = format!(
            r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize MCP Access | Beacon</title>
  <style>{CONSENT_CSS}</style>
</head>
<body>
  <main>
    <h1>Authorize MCP Access</h1>
    <p>An application is requesting access to your Beacon MCP server.</p>
    <dl>
      <dt>Application</dt>
      <dd>{client_name}</dd>
      <dt>Client ID</dt>
      <dd>{client_id}</dd>
      <dt>MCP Endpoint</dt>
      <dd>{resource}</dd>
      <dt>Scope</dt>
      <dd>{scope}</dd>
      <dt>Redirect Target</dt>
      <dd>{redirect_target}</dd>
    </dl>
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="{csrf}">
      {auth_fields}
      <div class="actions">
        <button type="submit" name="decision" value="deny" class="deny">Deny</button>
        <button type="submit" name="decision" value="approve" class="approve">Approve</button>
      </div>
    </form>
  </main>
</body>
</html>"#,
            client_name = escape_html(&client.client_name),
            client_id = escape_html(&client.client_id),
            resource = escape_html(&expected_resource),
            scope = escape_html(&scope),
            redirect_target = escape_html(&redirect_host_display),
            csrf = escape_html(&csrf_token),
        );

        let mut resp = (StatusCode::OK, Html(body_html)).into_response();
        apply_consent_security_headers(&mut resp);
        set_csrf_cookie(&mut resp, &csrf_token, CONSENT_TTL_SECONDS);
        resp
    }

    pub(super) async fn handle_authorize_post(
        &self,
        req: Request,
        host: &str,
        _mcp_path: &str,
    ) -> Response {
        let expected_origin = format!("https://{host}");
        if !same_origin_post(req.headers(), &expected_origin) {
            return html_error(
                StatusCode::FORBIDDEN,
                "Forbidden",
                "Cross-origin authorization submission rejected.",
            );
        }

        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if !content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        }

        let csrf_cookie = extract_cookie(req.headers(), CSRF_COOKIE_NAME);
        let sso_subject = self
            .sso
            .as_ref()
            .and_then(|sso| sso.verify_session(req.headers()));
        let login_source = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|peer| self.auth.login_source(peer.0.ip(), req.headers()));

        let Ok(body) = to_bytes(req.into_body(), MAX_BODY_BYTES).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let Ok(form) = serde_urlencoded::from_bytes::<ConsentForm>(&body) else {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Invalid request",
                "Malformed consent form submission.",
            );
        };

        if form.csrf_token.is_empty() {
            return html_error(
                StatusCode::BAD_REQUEST,
                "Invalid consent session",
                "Missing authorization CSRF token.",
            );
        }
        if let Some(cookie_token) = csrf_cookie {
            if !self.ct_eq(cookie_token.as_bytes(), form.csrf_token.as_bytes()) {
                let mut resp = html_error(
                    StatusCode::BAD_REQUEST,
                    "Invalid consent session",
                    "Authorization CSRF token mismatch.",
                );
                set_csrf_cookie(&mut resp, "", 0);
                return resp;
            }
        }

        let now = now_seconds();
        let csrf_hash = sha256_bytes(form.csrf_token.as_bytes());
        let consent = {
            let mut state = self.state.write().unwrap();
            state.prune(now);
            state.pending_consents.remove(&csrf_hash)
        };

        let Some(consent) = consent else {
            let mut resp = html_error(
                StatusCode::BAD_REQUEST,
                "Expired consent session",
                "The authorization request expired or was already used.",
            );
            set_csrf_cookie(&mut resp, "", 0);
            return resp;
        };

        if !self.ct_eq(consent.csrf_token.as_bytes(), form.csrf_token.as_bytes())
            || consent.exp <= now
            || consent.host != host
        {
            let mut resp = html_error(
                StatusCode::BAD_REQUEST,
                "Invalid consent session",
                "The authorization request is no longer valid.",
            );
            set_csrf_cookie(&mut resp, "", 0);
            return resp;
        }

        let subject = if self.sso.is_some() {
            match (sso_subject, consent.subject.as_deref()) {
                (Some(sub), Some(expected)) if sub == expected => sub,
                _ => {
                    let mut resp = html_error(
                        StatusCode::UNAUTHORIZED,
                        "Authentication required",
                        "Your session is missing or changed during authorization.",
                    );
                    set_csrf_cookie(&mut resp, "", 0);
                    return resp;
                }
            }
        } else {
            let username = form.username.as_deref().unwrap_or("");
            let password = form.password.as_deref().unwrap_or("");
            let verified = match login_source {
                Some(source) => {
                    self.auth
                        .verify_credentials(username, password, source)
                        .await
                }
                None => false,
            };
            if !verified {
                let mut resp = html_error(
                    StatusCode::UNAUTHORIZED,
                    "Authentication failed",
                    "Invalid username or password.",
                );
                set_csrf_cookie(&mut resp, "", 0);
                return resp;
            }
            username.to_string()
        };

        if form.decision != "approve" {
            let mut resp = redirect_oauth_error(
                &consent.redirect_uri,
                "access_denied",
                "The user denied the authorization request",
                consent.state.as_deref(),
            );
            set_csrf_cookie(&mut resp, "", 0);
            return resp;
        }

        let Ok(code) = random_token_b64url(32) else {
            let mut resp = html_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server error",
                "Could not issue authorization code.",
            );
            set_csrf_cookie(&mut resp, "", 0);
            return resp;
        };
        let code_hash = sha256_bytes(code.as_bytes());
        let record = AuthCodeRecord {
            client_id: consent.client_id,
            redirect_uri: consent.redirect_uri.clone(),
            code_challenge: consent.code_challenge,
            subject,
            scope: consent.scope,
            resource: consent.resource,
            exp: now + self.auth_code_ttl_seconds,
            used: false,
            family_id: Uuid::new_v4(),
        };

        {
            let mut state = self.state.write().unwrap();
            state.prune(now);
            if state.auth_codes.len() >= MAX_AUTH_CODES {
                let mut resp = html_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Busy",
                    "Authorization code capacity reached. Please try again.",
                );
                set_csrf_cookie(&mut resp, "", 0);
                return resp;
            }
            state.auth_codes.insert(code_hash, record);
        }

        let mut query_pairs = vec![("code", code.as_str())];
        if let Some(ref st) = consent.state {
            query_pairs.push(("state", st.as_str()));
        }
        let target = append_query_params(&consent.redirect_uri, &query_pairs);
        let mut resp = redirect_no_store(StatusCode::FOUND, &target);
        set_csrf_cookie(&mut resp, "", 0);
        resp
    }
}

fn is_valid_code_challenge(challenge: &str) -> bool {
    (43..=128).contains(&challenge.len())
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn normalize_scope(raw: Option<&str>) -> Result<String, &'static str> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("mcp".to_string());
    };
    if raw.len() > 1024 {
        return Err("scope exceeds maximum length");
    }
    let mut tokens = Vec::new();
    for token in raw.split_whitespace() {
        if !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-' | b'/'))
        {
            return Err("scope contains unsupported characters");
        }
        if !tokens.contains(&token) {
            tokens.push(token);
        }
    }
    if tokens.is_empty() {
        Ok("mcp".to_string())
    } else {
        Ok(tokens.join(" "))
    }
}

fn same_origin_post(headers: &HeaderMap, expected_origin: &str) -> bool {
    let mut sites = headers.get_all("sec-fetch-site").iter();
    let site = sites.next();
    if sites.next().is_some() || site.is_some_and(|v| v != "same-origin") {
        return false;
    }

    let mut origins = headers.get_all(header::ORIGIN).iter();
    let origin = origins.next();
    origins.next().is_none()
        && origin.is_none_or(|v| v == expected_origin || (v == "null" && site.is_some()))
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|h| h.as_bytes().split(|b| *b == b';'))
        .filter_map(|pair| {
            let mut parts = pair.trim_ascii().splitn(2, |b| *b == b'=');
            let k = parts.next()?.trim_ascii();
            if k == name.as_bytes() {
                let v = parts.next().unwrap_or_default().trim_ascii();
                std::str::from_utf8(v).ok().map(str::to_owned)
            } else {
                None
            }
        });
    let first = matches.next()?;
    if matches.next().is_some() || first.is_empty() {
        return None;
    }
    Some(first)
}

fn set_csrf_cookie(response: &mut Response, value: &str, max_age: u64) {
    if let Ok(mut cookie) = HeaderValue::from_str(&format!(
        "{CSRF_COOKIE_NAME}={value}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age={max_age}"
    )) {
        cookie.set_sensitive(true);
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

fn apply_consent_security_headers(response: &mut Response) {
    let style_hash = STANDARD.encode(digest::digest(&digest::SHA256, CONSENT_CSS.as_bytes()));
    let csp = format!(
        "default-src 'none'; style-src 'sha256-{style_hash}'; base-uri 'none'; frame-ancestors 'none'"
    );
    let headers = response.headers_mut();
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, val);
    }
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

fn html_error(status: StatusCode, title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} | Beacon</title>
  <style>{CONSENT_CSS}</style>
</head>
<body>
  <main>
    <h1>{title}</h1>
    <p>{message}</p>
  </main>
</body>
</html>"#,
        title = escape_html(title),
        message = escape_html(message),
    );
    let mut resp = (status, Html(html)).into_response();
    apply_consent_security_headers(&mut resp);
    resp
}

fn redirect_no_store(status: StatusCode, location: &str) -> Response {
    let mut resp = (status, [(header::LOCATION, location)]).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn redirect_oauth_error(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> Response {
    let mut pairs = vec![("error", error), ("error_description", description)];
    if let Some(st) = state {
        pairs.push(("state", st));
    }
    let target = append_query_params(redirect_uri, &pairs);
    redirect_no_store(StatusCode::FOUND, &target)
}

fn append_query_params(base: &str, params: &[(&str, &str)]) -> String {
    match Url::parse(base) {
        Ok(mut url) => {
            {
                let mut pairs = url.query_pairs_mut();
                for (k, v) in params {
                    pairs.append_pair(k, v);
                }
            }
            url.into()
        }
        Err(_) => base.to_string(),
    }
}
