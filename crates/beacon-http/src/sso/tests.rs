use super::*;
use crate::Router;
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    routing::any,
};
use beacon_core::{AuthConfig, Site};
use std::net::SocketAddr;
use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle};

const PORTAL: &str = "auth.edge.test";
const DIFFUSER: &str = "diffuser.edge.test";
const STREAMLINE: &str = "streamline.edge.test";
const PUBLIC: &str = "cips.gavinbombay.com";
const USER: &str = "example-user";

struct Fixture {
    edge: Router,
    auth: Arc<AuthManager>,
    config: SsoConfig,
    passphrase: String,
}

impl Fixture {
    fn new(patterns: &[&str]) -> Self {
        let passphrase = Uuid::new_v4().to_string();
        let auth = Arc::new(AuthManager::new(AuthConfig {
            enabled: true,
            username: USER.into(),
            password: bcrypt::hash(&passphrase, 4).expect("generate bcrypt fixture"),
            ..Default::default()
        }));
        let config = SsoConfig {
            enabled: true,
            portal_host: PORTAL.into(),
            cookie_domain: ".edge.test".into(),
            protected_hosts: patterns.iter().map(|pattern| (*pattern).into()).collect(),
            signing_secret: Some(format!("{}{}", Uuid::new_v4(), Uuid::new_v4())),
            ..Default::default()
        };
        let edge = Router::default()
            .with_sso(config.clone(), auth.clone())
            .unwrap();
        Self {
            edge,
            auth,
            config,
            passphrase,
        }
    }

    async fn form_login(&self, next: Option<&str>) -> Response {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("username", USER)
            .append_pair("password", &self.passphrase);
        if let Some(next) = next {
            form.append_pair("next", next);
        }
        let body = form.finish();
        self.edge
            .handle(
                portal_post("/login")
                    .header(
                        header::CONTENT_TYPE,
                        "application/x-www-form-urlencoded; charset=utf-8",
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn login_cookie(&self) -> HeaderValue {
        let response = self.form_login(None).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        cookie(&response)
    }
}

fn request(host: &str, path: &str) -> axum::http::request::Builder {
    Request::builder()
        .uri(path)
        .header(header::HOST, host)
        .extension(ConnectInfo(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
        ))
}

fn portal_post(path: &str) -> axum::http::request::Builder {
    request(PORTAL, path)
        .method(Method::POST)
        .extension(ConnectInfo(
            "192.0.2.10:41400".parse::<SocketAddr>().unwrap(),
        ))
        .header(header::ORIGIN, "null")
        .header("sec-fetch-site", "same-origin")
}

fn spoof(builder: axum::http::request::Builder) -> axum::http::request::Builder {
    builder
        .header("x-ecosystem-user", "fake")
        .header("X-Ecosystem-User", "fake-again")
        .header("x-ecosystem-role", OWNER)
        .header("x-ecosystem-auth", "beacon-sso")
        .header("x_ecosystem_user", "fake")
}

fn cookie(response: &Response) -> HeaderValue {
    let mut cookie = HeaderValue::from_str(
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap(),
    )
    .unwrap();
    cookie.set_sensitive(true);
    cookie
}

async fn response_text(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

async fn response_json(response: Response) -> serde_json::Value {
    serde_json::from_str(&response_text(response).await).unwrap()
}

fn sites(upstream: &str, hosts: &[&str]) -> Vec<Site> {
    hosts
        .iter()
        .map(|host| {
            serde_json::from_value(json!({
                "id": Uuid::new_v4(),
                "domain": host,
                "subdomain": "",
                "handler_type": "proxy",
                "handler_config": { "upstream": upstream },
                "tls_enabled": true,
                "status": "active",
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z"
            }))
            .unwrap()
        })
        .collect()
}

struct Upstream {
    url: String,
    received: mpsc::UnboundedReceiver<HeaderMap>,
    server: JoinHandle<()>,
}

impl Upstream {
    async fn http() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (sender, received) = mpsc::unbounded_channel();
        let app = axum::Router::new().fallback(any(move |headers: HeaderMap| async move {
            sender.send(headers).unwrap();
            "upstream"
        }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            url,
            received,
            server,
        }
    }

    async fn headers(&mut self) -> HeaderMap {
        tokio::time::timeout(std::time::Duration::from_secs(2), self.received.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn assert_identity_absent(headers: &HeaderMap) {
    for name in IDENTITY_HEADERS {
        assert!(!headers.contains_key(name));
    }
    assert!(!headers.contains_key("x_ecosystem_user"));
}

#[tokio::test]
async fn form_login_sets_cookie_redirects_and_renders_dashboard() {
    let fixture = Fixture::new(&[DIFFUSER, "*.edge.test"]);
    fixture
        .edge
        .update_sites(sites("http://127.0.0.1:1", &[PORTAL, STREAMLINE]));
    let next = format!("https://{DIFFUSER}/app?tab=1&sort=name");
    let login = fixture.form_login(Some(&next)).await;
    assert_eq!(login.status(), StatusCode::SEE_OTHER);
    assert_eq!(login.headers()[header::LOCATION], next);
    let response_header = login.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(response_header.starts_with("beacon_sso="));
    for attribute in [
        "Domain=.edge.test",
        "Path=/",
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Max-Age=86400",
    ] {
        assert!(
            response_header.split("; ").any(|part| part == attribute),
            "missing {attribute}"
        );
    }
    let cookie = cookie(&login);

    let signed_in = fixture
        .edge
        .handle(
            request(PORTAL, "/login")
                .header(header::COOKIE, cookie.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signed_in.status(), StatusCode::OK);
    let headers = signed_in.headers();
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(policy.contains("frame-ancestors 'none'"));
    assert!(policy.contains("default-src 'none'"));
    assert!(policy.contains("form-action 'self' https://edge.test https://*.edge.test"));
    let html = response_text(signed_in).await;
    assert!(html.contains(&format!("Signed in as {USER}")));
    assert!(html.contains(&format!("href=\"https://{DIFFUSER}/\"")));
    assert!(html.contains(&format!("href=\"https://{STREAMLINE}/\"")));
    assert!(!html.contains("href=\"https://*."));
    assert!(html.contains("action=\"/logout\""));

    let who = fixture
        .edge
        .handle(
            request(PORTAL, "/whoami")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(who.status(), StatusCode::OK);
    assert_eq!(who.headers()[header::CACHE_CONTROL], "no-store");
    let info = response_json(who).await;
    assert_eq!(info["user"], USER);
    assert_eq!(info["role"], OWNER);
    assert_eq!(info["authenticated"], true);
    assert!(info["expires_at"].as_u64().unwrap() > now_seconds());
}

#[tokio::test]
async fn json_login_accepts_credentials_and_form_failures_show_banner() {
    let fixture = Fixture::new(&[DIFFUSER]);
    let passphrase = &fixture.passphrase;
    let body = json!({"username": USER, "password": passphrase, "next": "https://evil.com"});
    let response = fixture
        .edge
        .handle(
            portal_post("/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));
    assert_eq!(response_json(response).await["authenticated"], true);

    let anonymous = fixture
        .edge
        .handle(request(PORTAL, "/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = response_text(anonymous).await;
    assert!(html.contains("name=\"username\""));
    assert!(html.contains("name=\"password\""));

    let denied = fixture
        .edge
        .handle(
            portal_post("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("username=unknown&password="))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert!(!denied.headers().contains_key(header::SET_COOKIE));
    assert!(response_text(denied).await.contains("role=\"alert\""));
}

#[tokio::test]
async fn portal_and_admin_share_the_per_ip_login_budget() {
    let fixture = Fixture::new(&[DIFFUSER]);
    let source = "192.0.2.10".parse().unwrap();
    for _ in 0..5 {
        assert!(fixture
            .auth
            .login(USER, &fixture.passphrase, source)
            .await
            .is_some());
    }

    let blocked = fixture.form_login(None).await;
    assert_eq!(blocked.status(), StatusCode::UNAUTHORIZED);
    assert!(!blocked.headers().contains_key(header::SET_COOKIE));

    let passphrase = &fixture.passphrase;
    let body = json!({"username": USER, "password": passphrase});
    let allowed = fixture
        .edge
        .handle(
            portal_post("/login")
                .extension(ConnectInfo(
                    "192.0.2.11:41400".parse::<SocketAddr>().unwrap(),
                ))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed.status(), StatusCode::OK);
}

#[tokio::test]
async fn unsafe_next_falls_back_to_protected_site_or_root() {
    let fixture = Fixture::new(&[DIFFUSER]);
    for target in ["https://evil.com", "//evil.com", "javascript:alert(1)"] {
        let response = fixture.form_login(Some(target)).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()[header::LOCATION],
            format!("https://{DIFFUSER}/")
        );
    }

    let fixture = Fixture::new(&["*.edge.test"]);
    let response = fixture.form_login(Some("https://evil.com")).await;
    assert_eq!(response.headers()[header::LOCATION], "/");
}

#[test]
fn redirect_scope_and_syntax_are_strict() {
    let fixture = Fixture::new(&[]);
    let sso = fixture.edge.sso.as_ref().unwrap();
    for target in [
        "http://diffuser.edge.test/",
        "https://notedge.test/",
        "https://edge.test.evil.com/",
        "https://evil.com@diffuser.edge.test/",
        "https://@diffuser.edge.test/",
        "https://diffuser.edge.test@evil.com/",
        "https://diffuser.edge.test:9443/",
        "https:///diffuser.edge.test/",
        "https://.edge.test/",
        "https://%64iffuser.edge.test/",
        "https://diffuser.edge.test/\\evil.com",
        "https://diffuser.edge.test/%5Cevil.com",
        "https://diffuser.edge.test/\r\n",
        "https://diffuser.edge.test/%0d%0a",
    ] {
        assert!(sso.safe_next(Some(target)).is_none(), "{target:?}");
    }
    for target in [
        "https://auth.edge.test/login",
        "https://edge.test/",
        "https://future.edge.test/path?from=beacon",
        "https://future.edge.test/a%20b",
    ] {
        assert_eq!(sso.safe_next(Some(target)).as_deref(), Some(target));
    }
}

#[tokio::test]
async fn gate_redirects_browser_and_www_alias_but_sends_json_to_clients() {
    let fixture = Fixture::new(&[DIFFUSER, "*.future.edge.test"]);
    fixture
        .edge
        .update_sites(sites("http://127.0.0.1:1", &[DIFFUSER]));
    for (host, method, header, value) in [
        (
            DIFFUSER,
            Method::GET,
            "accept",
            "text/html,application/xhtml+xml",
        ),
        (
            "www.diffuser.edge.test",
            Method::HEAD,
            "sec-fetch-mode",
            "navigate",
        ),
        ("child.future.edge.test", Method::GET, "accept", "text/html"),
    ] {
        let response = fixture
            .edge
            .handle(
                request(host, "/app?q=one%20two")
                    .method(method)
                    .header(header, value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FOUND);
        let location = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        assert_eq!(location.host_str(), Some(PORTAL));
        assert_eq!(location.path(), "/login");
        assert_eq!(
            location.query_pairs().collect::<Vec<_>>(),
            vec![(
                "next".into(),
                format!("https://{host}/app?q=one%20two").into()
            )]
        );
    }
    for (method, accept) in [
        (Method::GET, "application/json"),
        (Method::POST, "text/html"),
    ] {
        let response = fixture
            .edge
            .handle(
                request(DIFFUSER, "/app")
                    .method(method)
                    .header(header::ACCEPT, accept)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            response_json(response).await,
            json!({
                "error": "sso_required", "login_url": "https://auth.edge.test/login"
            })
        );
    }
    for host in ["future.edge.test", "child.future.edge.test.evil.com"] {
        let response = fixture
            .edge
            .handle(request(host, "/app").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn shared_cookie_injects_verified_identity_and_preserves_other_cookies() {
    let mut upstream = Upstream::http().await;
    let fixture = Fixture::new(&[DIFFUSER, STREAMLINE]);
    fixture
        .edge
        .update_sites(sites(&upstream.url, &[DIFFUSER, STREAMLINE]));
    let session_value = fixture.login_cookie().await;

    for host in [DIFFUSER, STREAMLINE] {
        let response = fixture
            .edge
            .handle(
                spoof(request(host, "/"))
                    .header(
                        header::COOKIE,
                        format!("theme=dark; {}; locale=en", session_value.to_str().unwrap()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = upstream.headers().await;
        assert_eq!(headers.get_all("x-ecosystem-user").iter().count(), 1);
        assert_eq!(headers["x-ecosystem-user"], USER);
        assert_eq!(headers["x-ecosystem-role"], OWNER);
        assert_eq!(headers["x-ecosystem-auth"], "beacon-sso");
        assert!(!headers.contains_key("x_ecosystem_user"));
        assert!(headers[header::COOKIE] == "theme=dark; locale=en");
    }
}

#[tokio::test]
async fn unprotected_upstream_is_reached_with_identity_stripped_even_when_sso_is_disabled() {
    let mut upstream = Upstream::http().await;
    let fixture = Fixture::new(&[DIFFUSER]);
    let disabled = Router::default();
    for router in [&fixture.edge, &disabled] {
        router.update_sites(sites(&upstream.url, &[PUBLIC]));
        let response = router
            .handle(
                spoof(request(PUBLIC, "/ordinary"))
                    .header("x-custom", "preserved")
                    .header(header::COOKIE, "theme=dark")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = upstream.headers().await;
        assert_identity_absent(&headers);
        assert_eq!(headers["x-custom"], "preserved");
        assert!(headers[header::COOKIE] == "theme=dark");
    }
}

#[tokio::test]
async fn bearer_passthrough_is_limited_to_configured_paths() {
    let mut upstream = Upstream::http().await;
    let fixture = Fixture::new(&[DIFFUSER]);
    fixture.edge.update_sites(sites(&upstream.url, &[DIFFUSER]));
    let bearer = format!("bEaReR {}", Uuid::new_v4());
    for path in ["/v1/models", "/mcp", "/api/items"] {
        let response = fixture
            .edge
            .handle(
                spoof(request(DIFFUSER, path))
                    .header(header::AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = upstream.headers().await;
        assert_identity_absent(&headers);
        assert!(headers[header::AUTHORIZATION] == bearer);
    }
    for (path, value) in [
        ("/v1/models", "Bearer "),
        ("/mcp", "Basic dGVzdA=="),
        ("/admin", bearer.as_str()),
        ("/api/../admin", bearer.as_str()),
        ("/api/%2E%2e/admin", bearer.as_str()),
    ] {
        let response = fixture
            .edge
            .handle(
                request(DIFFUSER, path)
                    .header(header::AUTHORIZATION, value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn logout_confirmation_is_safe_and_replay_fails_after_post() {
    let fixture = Fixture::new(&[DIFFUSER]);
    let session_value = fixture.login_cookie().await;
    let confirmation = fixture
        .edge
        .handle(
            request(PORTAL, "/logout")
                .header(header::COOKIE, session_value.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirmation.status(), StatusCode::OK);
    assert!(!confirmation.headers().contains_key(header::SET_COOKIE));
    assert!(response_text(confirmation).await.contains("Sign out?"));

    let forged = fixture
        .edge
        .handle(
            request(PORTAL, "/logout")
                .method(Method::POST)
                .header(header::ORIGIN, format!("https://{DIFFUSER}"))
                .header("sec-fetch-site", "same-site")
                .header(header::COOKIE, session_value.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);

    let alive = fixture
        .edge
        .handle(
            request(PORTAL, "/whoami")
                .header(header::COOKIE, session_value.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alive.status(), StatusCode::OK);
    let logout = fixture
        .edge
        .handle(
            portal_post("/logout")
                .header(header::COOKIE, session_value.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(logout.headers()[header::LOCATION], "/login");
    let cleared = logout.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cleared.starts_with("beacon_sso=; Domain=.edge.test"));
    assert!(cleared.ends_with("Max-Age=0"));

    let replay = fixture
        .edge
        .handle(
            request(DIFFUSER, "/")
                .header(header::COOKIE, session_value.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let who = fixture
        .edge
        .handle(
            request(PORTAL, "/whoami")
                .header(header::COOKIE, session_value)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(who.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(who.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response_json(who).await["authenticated"], false);
}

#[tokio::test]
async fn configured_signing_key_preserves_sessions_across_router_restarts() {
    let fixture = Fixture::new(&[DIFFUSER]);
    let session_value = fixture.login_cookie().await;
    let restarted = Router::default()
        .with_sso(fixture.config.clone(), fixture.auth.clone())
        .unwrap();
    let mut rotated_config = fixture.config.clone();
    rotated_config.signing_secret = None;
    let rotated = Router::default()
        .with_sso(rotated_config, fixture.auth.clone())
        .unwrap();

    for (router, status) in [
        (&restarted, StatusCode::OK),
        (&rotated, StatusCode::UNAUTHORIZED),
    ] {
        let response = router
            .handle(
                request(PORTAL, "/whoami")
                    .header(header::COOKIE, session_value.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
}

#[test]
fn signatures_expiration_and_conflicting_cookies_are_checked() {
    let fixture = Fixture::new(&[DIFFUSER]);
    let sso = fixture.edge.sso.as_ref().unwrap();
    let now = now_seconds();
    let mut session = Session {
        sub: USER.into(),
        role: OWNER.into(),
        iat: now,
        exp: now + 300,
        jti: Uuid::new_v4(),
    };
    let signed = sso.sign(&session).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("beacon_sso={signed}").parse().unwrap(),
    );
    assert!(sso.session(&headers).is_some());
    headers.append(header::COOKIE, "beacon_sso=invalid".parse().unwrap());
    assert!(sso.session(&headers).is_none());

    let (payload, tag) = signed.split_once('.').unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(tag).unwrap();
    signature[0] ^= 1;
    let damaged = URL_SAFE_NO_PAD.encode(signature);
    headers.insert(
        header::COOKIE,
        format!("beacon_sso={payload}.{damaged}").parse().unwrap(),
    );
    assert!(sso.session(&headers).is_none());

    session.iat = now - 301;
    session.exp = now - 1;
    let expired = sso.sign(&session).unwrap();
    headers.insert(
        header::COOKIE,
        format!("beacon_sso={expired}").parse().unwrap(),
    );
    assert!(sso.session(&headers).is_none());
}

#[tokio::test]
#[allow(clippy::result_large_err)]
async fn websocket_upstream_receives_only_verified_identity() {
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, handshake::server};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    let fixture = Fixture::new(&[DIFFUSER]);
    fixture.edge.update_sites(sites(&upstream, &[DIFFUSER]));
    let session_value = fixture.login_cookie().await;
    let make_req = || {
        let (parts, ()) = format!("ws://{DIFFUSER}/socket")
            .into_client_request()
            .unwrap()
            .into_parts();
        let mut req = Request::from_parts(parts, Body::empty());
        req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
        ));
        req.headers_mut()
            .insert("x-ecosystem-user", "fake".parse().unwrap());
        req
    };
    let rejected = fixture.edge.handle(make_req()).await.unwrap();
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut captured = None;
        let _ws = tokio_tungstenite::accept_hdr_async(stream, |req: &server::Request, response| {
            captured = Some(req.headers().clone());
            Ok(response)
        })
        .await
        .unwrap();
        captured.unwrap()
    });
    let mut req = make_req();
    req.headers_mut().insert(header::COOKIE, session_value);
    let accepted = fixture.edge.handle(req).await.unwrap();
    assert_eq!(accepted.status(), StatusCode::SWITCHING_PROTOCOLS);
    let headers = server.await.unwrap();
    assert_eq!(headers["x-ecosystem-user"], USER);
    assert_eq!(headers["x-ecosystem-role"], OWNER);
    assert_eq!(headers["x-ecosystem-auth"], "beacon-sso");
    assert!(!headers.contains_key(header::COOKIE));
}
