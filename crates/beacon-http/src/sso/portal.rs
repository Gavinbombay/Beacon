use super::{matches_host, now_seconds, redirect, Session, Sso, MAX_COOKIE_BYTES, OWNER};
use crate::RouteEntry;
use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, Request},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use beacon_core::is_dns_name;
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeSet, net::SocketAddr};
use uuid::Uuid;

const MAX_LOGIN_BYTES: usize = 16 * 1024;
pub(super) const STYLES: &str = include_str!("portal.css");

#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
    next: Option<String>,
}

#[derive(Default, Deserialize)]
struct LoginQuery {
    next: Option<String>,
}

impl Sso {
    pub(crate) async fn portal(&self, req: Request, routes: &[RouteEntry]) -> Response {
        let head = req.method() == Method::HEAD;
        let method = if head { &Method::GET } else { req.method() };
        let mut response = match (method, req.uri().path()) {
            (&Method::GET, "/" | "/login") => {
                let next = self.safe_next(query_next(&req).as_deref());
                match self.session(req.headers()) {
                    Some(session) => self.dashboard(&session, &self.links(routes), next.as_deref()),
                    None => self.sign_in(StatusCode::OK, next.as_deref(), None),
                }
            }
            (&Method::POST, "/login") if self.same_origin_post(req.headers()) => {
                self.login(req, routes).await
            }
            (&Method::GET, "/logout") => match self.session(req.headers()) {
                Some(_) => page(
                    StatusCode::OK,
                    "Sign out",
                    r#"<h1>Sign out?</h1><p>This ends your session across the ecosystem.</p><form action="/logout" method="post"><button type="submit">Sign out</button></form><a href="/login">Cancel</a>"#,
                ),
                None => redirect(StatusCode::SEE_OTHER, "/login"),
            },
            (&Method::POST, "/logout") if self.same_origin_post(req.headers()) => {
                if let Some(session) = self.session(req.headers()) {
                    let now = now_seconds();
                    let mut revoked = self.revoked.write().unwrap();
                    revoked.retain(|_, exp| *exp > now);
                    revoked.insert(session.jti, session.exp);
                }
                self.set_cookie(redirect(StatusCode::SEE_OTHER, "/login"), "", 0)
            }
            (&Method::POST, "/login" | "/logout") => StatusCode::FORBIDDEN.into_response(),
            (&Method::GET, "/whoami") => session_response(self.session(req.headers()).as_ref()),
            (_, "/login" | "/logout") => (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "GET, HEAD, POST")],
            )
                .into_response(),
            (_, "/" | "/whoami") => (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "GET, HEAD")],
            )
                .into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        };
        if head {
            *response.body_mut() = Body::empty();
        }
        self.secure_response(response)
    }

    async fn login(&self, req: Request, routes: &[RouteEntry]) -> Response {
        let query = query_next(&req);
        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let is_json = content_type.eq_ignore_ascii_case("application/json");
        if !is_json && !content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        }
        let source = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|peer| self.auth.login_source(peer.0.ip(), req.headers()));
        let Ok(body) = to_bytes(req.into_body(), MAX_LOGIN_BYTES).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        let login: Option<Login> = if is_json {
            serde_json::from_slice(&body).ok()
        } else {
            serde_urlencoded::from_bytes(&body).ok()
        };
        let Some(login) = login else {
            return if is_json {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_login_request"})),
                )
                    .into_response()
            } else {
                let next = self.safe_next(query.as_deref());
                self.sign_in(
                    StatusCode::BAD_REQUEST,
                    next.as_deref(),
                    Some("Enter your username and password."),
                )
            };
        };

        let next = self.safe_next(login.next.as_deref().or(query.as_deref()));
        let verified = match source {
            Some(source) => {
                self.auth
                    .verify_credentials(&login.username, &login.password, source)
                    .await
            }
            None => false,
        };
        if !verified {
            return if is_json {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "invalid_credentials"})),
                )
                    .into_response()
            } else {
                self.sign_in(
                    StatusCode::UNAUTHORIZED,
                    next.as_deref(),
                    Some("Sign-in failed. Check your username and password."),
                )
            };
        }

        let now = now_seconds();
        let session = Session {
            sub: login.username,
            role: OWNER.into(),
            iat: now,
            exp: now + self.config.session_ttl_seconds,
            jti: Uuid::new_v4(),
        };
        let Ok(token) = self.sign(&session) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        if token.len() > MAX_COOKIE_BYTES || HeaderValue::from_str(&session.sub).is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }

        let response = if is_json {
            session_response(Some(&session))
        } else {
            let target = next.or_else(|| {
                self.links(routes)
                    .into_iter()
                    .next()
                    .map(|host| format!("https://{host}/"))
            });
            redirect(StatusCode::SEE_OTHER, target.as_deref().unwrap_or("/"))
        };
        self.set_cookie(response, &token, self.config.session_ttl_seconds)
    }

    fn same_origin_post(&self, headers: &HeaderMap) -> bool {
        let mut sites = headers.get_all("sec-fetch-site").iter();
        let site = sites.next();
        if sites.next().is_some() || site.is_some_and(|value| value != "same-origin") {
            return false;
        }

        let mut origins = headers.get_all(header::ORIGIN).iter();
        let origin = origins.next();
        origins.next().is_none()
            && origin.is_none_or(|value| {
                value == self.origin.as_str()
                    // The portal's no-referrer policy can produce a null Origin on form POSTs.
                    || (value == "null" && site.is_some())
            })
    }

    fn links(&self, routes: &[RouteEntry]) -> Vec<String> {
        let mut links = Vec::new();
        for pattern in &self.config.protected_hosts {
            if pattern.starts_with("*.") {
                let matching_hosts: BTreeSet<_> = routes
                    .iter()
                    .map(|route| route.host.trim_end_matches('.').to_ascii_lowercase())
                    .filter(|host| is_dns_name(host) && matches_host(host, pattern))
                    .collect();
                for host in matching_hosts {
                    if !self.is_portal(&host) && !links.contains(&host) {
                        links.push(host);
                    }
                }
            } else if !self.is_portal(pattern) && !links.contains(pattern) {
                links.push(pattern.clone());
            }
        }
        links
    }

    fn sign_in(&self, status: StatusCode, next: Option<&str>, error: Option<&str>) -> Response {
        let next = next
            .map(|next| {
                format!(
                    r#"<input type="hidden" name="next" value="{}">"#,
                    escape_html(next)
                )
            })
            .unwrap_or_default();
        let error = error
            .map(|error| format!(r#"<p class="error" role="alert">{error}</p>"#))
            .unwrap_or_default();
        page(
            status,
            "Sign in",
            &format!(
                r#"<h1>Sign in</h1><p>Use your Beacon account to access Diffuser and the rest of the ecosystem.</p>{error}
<form method="post" action="/login">
  {next}
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="username" required autofocus>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>"#
            ),
        )
    }

    fn dashboard(&self, session: &Session, links: &[String], next: Option<&str>) -> Response {
        let user = escape_html(&session.sub);
        let links = links
            .iter()
            .map(|host| {
                let host = escape_html(host);
                format!(r#"<li><a href="https://{host}/">{host}</a></li>"#)
            })
            .collect::<String>();
        let next = next
            .map(|next| {
                format!(
                    r#"<p><a href="{}">Continue to requested site</a></p>"#,
                    escape_html(next)
                )
            })
            .unwrap_or_default();
        page(
            StatusCode::OK,
            "Your ecosystem",
            &format!(
                r#"<h1>Signed in as {user}</h1>{next}<ul aria-label="Protected sites">{links}</ul><form method="post" action="/logout"><button type="submit" class="secondary">Sign out</button></form>"#
            ),
        )
    }

    fn secure_response(&self, mut response: Response) -> Response {
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_SECURITY_POLICY, self.csp.clone());
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

fn query_next(req: &Request) -> Option<String> {
    let query: LoginQuery = serde_urlencoded::from_str(req.uri().query()?).unwrap_or_default();
    query.next
}

fn session_response(session: Option<&Session>) -> Response {
    let status = if session.is_some() {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    };
    (
        status,
        Json(json!({
            "authenticated": session.is_some(),
            "user": session.map(|session| &session.sub),
            "role": session.map(|session| &session.role),
            "expires_at": session.map(|session| session.exp),
        })),
    )
        .into_response()
}

fn page(status: StatusCode, title: &str, content: &str) -> Response {
    (
        status,
        Html(format!(
            r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} | Diffuser Ecosystem</title>
  <style>{STYLES}</style>
</head>
<body>
  <main>
    <header>Diffuser <span>Ecosystem</span></header>
    {content}
  </main>
</body>
</html>"#
        )),
    )
        .into_response()
}

fn escape_html(value: &str) -> String {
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
