use super::*;
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use beacon_core::{AuthConfig, AuthManager, OAuthConfig};
use ring::digest;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use url::Url;

struct MockSso {
    subject: Option<String>,
}

impl SessionVerifier for MockSso {
    fn verify_session(&self, headers: &HeaderMap) -> Option<String> {
        if headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.contains("beacon_sso=valid"))
        {
            self.subject.clone()
        } else {
            None
        }
    }

    fn login_redirect_url(&self, next_url: &str) -> Option<String> {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("next", next_url)
            .finish();
        Some(format!("https://auth.edge.test/login?{encoded}"))
    }
}

fn test_provider(max_clients: usize, sso: Option<Arc<dyn SessionVerifier>>) -> OAuthProvider {
    let auth = Arc::new(AuthManager::new(AuthConfig::default()));
    let config = OAuthConfig {
        enabled: true,
        signing_secret: Some("unit-test-oauth-secret-material-32bytes".to_string()),
        access_token_ttl_seconds: 3600,
        refresh_token_ttl_seconds: 86400,
        auth_code_ttl_seconds: 120,
        max_registered_clients: max_clients,
    };
    OAuthProvider::new(config, auth, sso).expect("provider should build")
}

fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()))
}

async fn read_json(resp: Response) -> Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn extract_csrf_from_html(html: &str) -> String {
    let marker = r#"name="csrf_token" value=""#;
    let start = html.find(marker).expect("csrf_token input present") + marker.len();
    let end = html[start..].find('"').expect("closing quote");
    html[start..start + end].to_string()
}

fn extract_csrf_cookie(resp: &Response) -> String {
    for val in resp.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().unwrap();
        if let Some(rest) = s.strip_prefix("beacon_oauth_csrf=") {
            return rest.split(';').next().unwrap().to_string();
        }
    }
    panic!("missing beacon_oauth_csrf Set-Cookie header");
}

async fn register_client(provider: &OAuthProvider, redirect_uri: &str) -> String {
    let mut req = Request::builder()
        .method("POST")
        .uri("/oauth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "client_name": "Gemini Custom App",
                "redirect_uris": [redirect_uri]
            })
            .to_string(),
        ))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        40000,
    )));
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = read_json(resp).await;
    body["client_id"].as_str().unwrap().to_string()
}

async fn approve_and_get_code(
    provider: &OAuthProvider,
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state)
        .append_pair("scope", "mcp")
        .append_pair("resource", "https://mcp.edge.test/mcp")
        .finish();

    let get_req = Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{query}"))
        .header(header::COOKIE, "beacon_sso=valid")
        .body(Body::empty())
        .unwrap();
    let get_resp = provider.handle(get_req, "mcp.edge.test", "/mcp").await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let csrf_cookie = extract_csrf_cookie(&get_resp);
    let html_bytes = to_bytes(get_resp.into_body(), 1024 * 1024).await.unwrap();
    let html = std::str::from_utf8(&html_bytes).unwrap();
    let csrf_form = extract_csrf_from_html(html);
    assert_eq!(csrf_cookie, csrf_form);

    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", &csrf_form)
        .append_pair("decision", "approve")
        .finish();
    let post_req = Request::builder()
        .method("POST")
        .uri("/oauth/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, "https://mcp.edge.test")
        .header("sec-fetch-site", "same-origin")
        .header(
            header::COOKIE,
            format!("beacon_sso=valid; beacon_oauth_csrf={csrf_cookie}"),
        )
        .body(Body::from(form_body))
        .unwrap();
    let post_resp = provider.handle(post_req, "mcp.edge.test", "/mcp").await;
    assert_eq!(post_resp.status(), StatusCode::FOUND);
    let location = post_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = Url::parse(location).unwrap();
    let mut code = None;
    let mut got_state = None;
    for (k, v) in parsed.query_pairs() {
        if k == "code" {
            code = Some(v.into_owned());
        } else if k == "state" {
            got_state = Some(v.into_owned());
        }
    }
    assert_eq!(got_state.as_deref(), Some(state));
    code.expect("authorization code present in redirect")
}

#[test]
fn oauth_path_matching_and_www_authenticate() {
    assert!(OAuthProvider::is_oauth_path(
        "/.well-known/oauth-protected-resource"
    ));
    assert!(OAuthProvider::is_oauth_path(
        "/.well-known/oauth-protected-resource/mcp"
    ));
    assert!(OAuthProvider::is_oauth_path(
        "/.well-known/oauth-authorization-server"
    ));
    assert!(OAuthProvider::is_oauth_path("/oauth/register"));
    assert!(OAuthProvider::is_oauth_path("/oauth/authorize"));
    assert!(OAuthProvider::is_oauth_path("/oauth/token"));

    assert!(!OAuthProvider::is_oauth_path("/mcp"));
    assert!(!OAuthProvider::is_oauth_path("/oauth/unknown"));
    assert!(!OAuthProvider::is_oauth_path(
        "/.well-known/oauth-protected-resource/../secret"
    ));

    assert_eq!(
        OAuthProvider::www_authenticate_header("MCP.Edge.Test."),
        r#"Bearer resource_metadata="https://mcp.edge.test/.well-known/oauth-protected-resource""#
    );
}

#[tokio::test]
async fn discovery_metadata_endpoints() {
    let provider = test_provider(16, None);

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body = read_json(resp).await;
        assert_eq!(body["resource"], "https://mcp.edge.test/mcp");
        assert_eq!(
            body["authorization_servers"],
            json!(["https://mcp.edge.test"])
        );
    }

    let req = Request::builder()
        .method("GET")
        .uri("/.well-known/oauth-authorization-server")
        .body(Body::empty())
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["issuer"], "https://mcp.edge.test");
    assert_eq!(
        body["authorization_endpoint"],
        "https://mcp.edge.test/oauth/authorize"
    );
    assert_eq!(body["token_endpoint"], "https://mcp.edge.test/oauth/token");
    assert_eq!(
        body["registration_endpoint"],
        "https://mcp.edge.test/oauth/register"
    );
    assert_eq!(body["code_challenge_methods_supported"], json!(["S256"]));
}

#[tokio::test]
async fn dcr_validates_redirect_uris_and_capacity() {
    let provider = test_provider(2, None);

    let invalid_uris = [
        "http://example.com/cb",
        "https://10.0.0.1/cb",
        "https://192.168.1.10/cb",
        "https://169.254.169.254/cb",
        "https://100.64.0.1/cb",
        "https://[fd00::1]/cb",
        "https://[::ffff:10.0.0.1]/cb",
        "https://client.example.com/cb#frag",
        "https://user:pass@client.example.com/cb",
        "https://*.example.com/cb",
        "https://router.local/cb",
        "javascript:alert(1)",
    ];
    for uri in invalid_uris {
        let req = Request::builder()
            .method("POST")
            .uri("/oauth/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "redirect_uris": [uri] }).to_string()))
            .unwrap();
        let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected rejection for redirect_uri: {uri}"
        );
    }

    // Valid HTTPS public domain + loopback HTTP URIs succeed.
    let _c1 = register_client(&provider, "https://gemini.google.com/oauth/callback").await;
    let _c2 = register_client(&provider, "http://127.0.0.1:8765/callback").await;

    // Third registration hits max_registered_clients=2.
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "redirect_uris": ["http://localhost:3000/cb"] }).to_string(),
        ))
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn authorize_security_checks_and_login_redirect() {
    let sso = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider = test_provider(16, Some(sso));
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let client_id = register_client(&provider, redirect_uri).await;
    let challenge = s256_challenge("a-sufficiently-long-pkce-code-verifier-string-123456");

    // 1. Unknown client_id returns 400 directly (never redirects).
    let req = Request::builder()
        .method("GET")
        .uri("/oauth/authorize?response_type=code&client_id=unknown&redirect_uri=https://evil.example.com/cb")
        .body(Body::empty())
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(resp.headers().get(header::LOCATION).is_none());

    // 2. Unregistered redirect_uri returns 400 directly (never redirects).
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https://evil.example.com/cb"
        ))
        .body(Body::empty())
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(resp.headers().get(header::LOCATION).is_none());

    // 3. PKCE plain method rejected BEFORE login redirect.
    let q_plain = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "plain")
        .finish();
    let req = Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{q_plain}"))
        .body(Body::empty())
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with(redirect_uri));
    assert!(loc.contains("error=invalid_request"));

    // 4. Valid params without SSO cookie redirect to auth.edge.test/login.
    let q_ok = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .finish();
    let req = Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{q_ok}"))
        .body(Body::empty())
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with("https://auth.edge.test/login?next="));

    // 5. Authenticated GET renders consent screen with security headers and CSRF cookie.
    let req = Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{q_ok}"))
        .header(header::COOKIE, "beacon_sso=valid")
        .body(Body::empty())
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let csp = resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("form-action"));
    let csrf_cookie = extract_csrf_cookie(&resp);
    let html = String::from_utf8(
        to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("Gemini Custom App"));
    assert!(html.contains("https://mcp.edge.test/mcp"));

    // 6. POST with wrong CSRF cookie fails 400.
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", &csrf_cookie)
        .append_pair("decision", "approve")
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, "https://mcp.edge.test")
        .header("sec-fetch-site", "same-origin")
        .header(
            header::COOKIE,
            "beacon_sso=valid; beacon_oauth_csrf=wrong-cookie-value",
        )
        .body(Body::from(form))
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn happy_path_token_issuance_verification_pkce_replay_and_rotation() {
    let sso = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider = test_provider(16, Some(sso));
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let client_id = register_client(&provider, redirect_uri).await;
    let verifier = "pkce-verifier-value-with-plenty-of-entropy-0123456789abcdef";
    let challenge = s256_challenge(verifier);

    let code = approve_and_get_code(&provider, &client_id, redirect_uri, &challenge, "st1").await;

    // 1. Wrong PKCE verifier fails without consuming the code.
    let bad_pkce_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code", &code)
        .append_pair(
            "code_verifier",
            "wrong-verifier-value-with-plenty-of-entropy-0123456789abcdef",
        )
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(bad_pkce_body))
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err = read_json(resp).await;
    assert_eq!(err["error"], "invalid_grant");

    // 2. Valid PKCE exchange succeeds.
    let good_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code", &code)
        .append_pair("code_verifier", verifier)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(good_body.clone()))
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let tok = read_json(resp).await;
    let access_token = tok["access_token"].as_str().unwrap().to_string();
    let refresh_token_1 = tok["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(tok["token_type"], "Bearer");

    // 3. Verify bearer succeeds for exact resource and fails for wrong audience.
    let principal = provider
        .verify_mcp_bearer(&access_token, "https://mcp.edge.test/mcp")
        .expect("bearer should verify");
    assert_eq!(principal.subject, "operator");
    assert_eq!(principal.client_id, client_id);
    assert_eq!(principal.resource, "https://mcp.edge.test/mcp");
    assert_eq!(principal.scope, "mcp");

    assert_eq!(
        provider.verify_mcp_bearer(&access_token, "https://other.edge.test/mcp"),
        Err(AuthError::WrongAudience)
    );
    assert_eq!(
        provider.verify_mcp_bearer(&access_token, "https://mcp.edge.test/other"),
        Err(AuthError::WrongAudience)
    );

    // 4. Refresh token rotation issues a new pair.
    let rt_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_id)
        .append_pair("refresh_token", &refresh_token_1)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt_body.clone()))
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tok2 = read_json(resp).await;
    let access_token_2 = tok2["access_token"].as_str().unwrap().to_string();
    let refresh_token_2 = tok2["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(refresh_token_1, refresh_token_2);
    assert!(provider
        .verify_mcp_bearer(&access_token_2, "https://mcp.edge.test/mcp")
        .is_ok());

    // 5. Replaying refresh_token_1 fails AND revokes the entire token family.
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt_body))
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        provider.verify_mcp_bearer(&access_token_2, "https://mcp.edge.test/mcp"),
        Err(AuthError::Revoked)
    );

    // 6. Replaying the authorization code fails with invalid_grant.
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(good_body))
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn expired_auth_code_and_bearer_error_variants() {
    let sso = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider = test_provider(16, Some(sso));
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let client_id = register_client(&provider, redirect_uri).await;
    let verifier = "pkce-verifier-expired-code-test-0123456789abcdef0123456789";
    let challenge = s256_challenge(verifier);

    let code = approve_and_get_code(&provider, &client_id, redirect_uri, &challenge, "st2").await;

    // Force code expiration in state.
    {
        let mut state = provider.state.write().unwrap();
        let hash = sha256_bytes(code.as_bytes());
        state.auth_codes.get_mut(&hash).unwrap().exp = now_seconds().saturating_sub(5);
    }

    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code", &code)
        .append_pair("code_verifier", verifier)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Bearer error variants.
    assert_eq!(
        provider.verify_mcp_bearer("", "https://mcp.edge.test/mcp"),
        Err(AuthError::MissingToken)
    );
    assert_eq!(
        provider.verify_mcp_bearer("not-a-valid-token", "https://mcp.edge.test/mcp"),
        Err(AuthError::InvalidFormat)
    );

    let expired_claims = AccessTokenClaims {
        iss: "https://mcp.edge.test".into(),
        sub: "operator".into(),
        aud: "https://mcp.edge.test/mcp".into(),
        client_id: client_id.clone(),
        scope: "mcp".into(),
        iat: now_seconds().saturating_sub(4000),
        exp: now_seconds().saturating_sub(10),
        jti: Uuid::new_v4(),
        fam: Uuid::new_v4(),
    };
    let expired_token = provider.sign_access_token(&expired_claims).unwrap();
    assert_eq!(
        provider.verify_mcp_bearer(&expired_token, "https://mcp.edge.test/mcp"),
        Err(AuthError::Expired)
    );

    // Tampered signature fails with InvalidSignature.
    let mut parts: Vec<&str> = expired_token.split('.').collect();
    let bad_sig = URL_SAFE_NO_PAD.encode([0u8; 32]);
    parts[2] = &bad_sig;
    let tampered = parts.join(".");
    assert_eq!(
        provider.verify_mcp_bearer(&tampered, "https://mcp.edge.test/mcp"),
        Err(AuthError::InvalidSignature)
    );

    // Domain separation check: token signed with raw secret (without domain prefix) is rejected.
    let raw_key = hmac::Key::new(
        hmac::HMAC_SHA256,
        b"unit-test-oauth-secret-material-32bytes",
    );
    let fresh_claims = AccessTokenClaims {
        iss: "https://mcp.edge.test".into(),
        sub: "operator".into(),
        aud: "https://mcp.edge.test/mcp".into(),
        client_id,
        scope: "mcp".into(),
        iat: now_seconds(),
        exp: now_seconds() + 3600,
        jti: Uuid::new_v4(),
        fam: Uuid::new_v4(),
    };
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fresh_claims).unwrap());
    let signing_input = format!("{TOKEN_VERSION}.{payload_b64}");
    let raw_sig = hmac::sign(&raw_key, signing_input.as_bytes());
    let forged = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(raw_sig.as_ref())
    );
    assert_eq!(
        provider.verify_mcp_bearer(&forged, "https://mcp.edge.test/mcp"),
        Err(AuthError::InvalidSignature)
    );
}

#[tokio::test]
async fn long_2048_byte_state_round_trips_through_authorize() {
    let sso = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider = test_provider(16, Some(sso));
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let client_id = register_client(&provider, redirect_uri).await;
    let verifier = "pkce-verifier-long-state-test-0123456789abcdef0123456789abcdef";
    let challenge = s256_challenge(verifier);
    let long_state = "S".repeat(2048);

    // Unauthenticated GET preserves the 2048-byte state inside the SSO login redirect next URL.
    let q = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &long_state)
        .finish();
    let unauth_req = Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{q}"))
        .body(Body::empty())
        .unwrap();
    let unauth_resp = provider.handle(unauth_req, "mcp.edge.test", "/mcp").await;
    assert_eq!(unauth_resp.status(), StatusCode::FOUND);
    let login_loc = unauth_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(login_loc.starts_with("https://auth.edge.test/login?next="));

    // Authenticated GET + POST approve returns the exact 2048-byte state and valid code.
    let code =
        approve_and_get_code(&provider, &client_id, redirect_uri, &challenge, &long_state).await;
    assert!(!code.is_empty());
}

#[tokio::test]
async fn consent_synchronizer_token_works_without_csrf_cookie_and_rejects_wrong_token() {
    let sso = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider = test_provider(16, Some(sso));
    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let client_id = register_client(&provider, redirect_uri).await;
    let verifier = "pkce-verifier-no-csrf-cookie-test-0123456789abcdef0123456789";
    let challenge = s256_challenge(verifier);

    let q = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "st-sync")
        .finish();
    let get_req = Request::builder()
        .method("GET")
        .uri(format!("/oauth/authorize?{q}"))
        .header(header::COOKIE, "beacon_sso=valid")
        .body(Body::empty())
        .unwrap();
    let get_resp = provider.handle(get_req, "mcp.edge.test", "/mcp").await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let set_cookie = get_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("Path=/; HttpOnly; Secure; SameSite=None; Max-Age=900"));
    let html_bytes = to_bytes(get_resp.into_body(), 1024 * 1024).await.unwrap();
    let csrf_form = extract_csrf_from_html(std::str::from_utf8(&html_bytes).unwrap());

    // 1. Cookie absent + wrong form csrf_token is rejected with 400.
    let bad_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", "totally-wrong-csrf-token")
        .append_pair("decision", "approve")
        .finish();
    let bad_post = Request::builder()
        .method("POST")
        .uri("/oauth/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, "https://mcp.edge.test")
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, "beacon_sso=valid")
        .body(Body::from(bad_form))
        .unwrap();
    let bad_resp = provider.handle(bad_post, "mcp.edge.test", "/mcp").await;
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // 2. Cookie absent + valid synchronizer form csrf_token + same-origin + valid SSO succeeds.
    let good_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", &csrf_form)
        .append_pair("decision", "approve")
        .finish();
    let good_post = Request::builder()
        .method("POST")
        .uri("/oauth/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, "https://mcp.edge.test")
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, "beacon_sso=valid")
        .body(Body::from(good_form))
        .unwrap();
    let good_resp = provider.handle(good_post, "mcp.edge.test", "/mcp").await;
    assert_eq!(good_resp.status(), StatusCode::FOUND);
    let loc = good_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with(redirect_uri));
    assert!(loc.contains("code="));
    assert!(loc.contains("state=st-sync"));
}

#[derive(Default)]
struct MockPersistence {
    clients: RwLock<HashMap<String, PersistedOAuthClient>>,
    tokens: RwLock<HashMap<[u8; 32], PersistedRefreshToken>>,
}

impl OAuthPersistence for MockPersistence {
    fn load_clients(&self) -> BoxFuture<'_, anyhow::Result<Vec<PersistedOAuthClient>>> {
        let list = self.clients.read().unwrap().values().cloned().collect();
        Box::pin(async move { Ok(list) })
    }

    fn upsert_client(&self, client: PersistedOAuthClient) -> BoxFuture<'_, anyhow::Result<()>> {
        self.clients
            .write()
            .unwrap()
            .insert(client.client_id.clone(), client);
        Box::pin(async move { Ok(()) })
    }

    fn load_refresh_tokens(&self) -> BoxFuture<'_, anyhow::Result<Vec<PersistedRefreshToken>>> {
        let list = self.tokens.read().unwrap().values().cloned().collect();
        Box::pin(async move { Ok(list) })
    }

    fn upsert_refresh_token(
        &self,
        token: PersistedRefreshToken,
    ) -> BoxFuture<'_, anyhow::Result<()>> {
        self.tokens.write().unwrap().insert(token.token_hash, token);
        Box::pin(async move { Ok(()) })
    }

    fn rotate_refresh_token(
        &self,
        old_token_hash: [u8; 32],
        new_token: PersistedRefreshToken,
        now: i64,
        min_revoke_exp: i64,
    ) -> BoxFuture<'_, anyhow::Result<bool>> {
        let mut tokens = self.tokens.write().unwrap();
        let rotated = match tokens.get_mut(&old_token_hash) {
            Some(t) if !t.revoked && t.exp > now => {
                t.revoked = true;
                t.exp = t.exp.max(min_revoke_exp);
                tokens.insert(new_token.token_hash, new_token);
                true
            }
            _ => {
                for t in tokens.values_mut() {
                    if t.family_id == new_token.family_id {
                        t.revoked = true;
                        t.exp = t.exp.max(min_revoke_exp);
                    }
                }
                false
            }
        };
        Box::pin(async move { Ok(rotated) })
    }

    fn revoke_refresh_family(
        &self,
        family_id: Uuid,
        min_revoke_exp: i64,
    ) -> BoxFuture<'_, anyhow::Result<()>> {
        for t in self.tokens.write().unwrap().values_mut() {
            if t.family_id == family_id {
                t.revoked = true;
                t.exp = t.exp.max(min_revoke_exp);
            }
        }
        Box::pin(async move { Ok(()) })
    }

    fn prune_expired_refresh_tokens(&self, now: i64) -> BoxFuture<'_, anyhow::Result<()>> {
        self.tokens.write().unwrap().retain(|_, t| t.exp > now);
        Box::pin(async move { Ok(()) })
    }
}

#[tokio::test]
async fn persisted_clients_and_refresh_tokens_survive_restart_and_detect_replay() {
    let store = Arc::new(MockPersistence::default());
    let sso1 = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider1 = test_provider(16, Some(sso1)).with_persistence(Some(store.clone()));
    provider1.load_persisted().await.unwrap();

    let redirect_uri = "https://gemini.google.com/oauth/callback";
    let client_id = register_client(&provider1, redirect_uri).await;
    let verifier = "pkce-verifier-persistence-restart-test-0123456789abcdef012345";
    let challenge = s256_challenge(verifier);

    let code =
        approve_and_get_code(&provider1, &client_id, redirect_uri, &challenge, "st-p1").await;
    let tok_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code", &code)
        .append_pair("code_verifier", verifier)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(tok_body))
        .unwrap();
    let resp = provider1.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tok1 = read_json(resp).await;
    let refresh_token_1 = tok1["refresh_token"].as_str().unwrap().to_string();

    // Simulate restart: construct a brand-new OAuthProvider hydrated from the same persistence.
    let sso2 = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider2 = test_provider(16, Some(sso2)).with_persistence(Some(store.clone()));
    provider2.load_persisted().await.unwrap();

    // 1. Registered client survives restart (authorize succeeds without re-registering).
    let code2 =
        approve_and_get_code(&provider2, &client_id, redirect_uri, &challenge, "st-p2").await;
    assert!(!code2.is_empty());

    // 2. Refresh token issued before restart rotates cleanly on provider2.
    let rt1_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_id)
        .append_pair("refresh_token", &refresh_token_1)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt1_body.clone()))
        .unwrap();
    let resp = provider2.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tok2 = read_json(resp).await;
    let access_token_2 = tok2["access_token"].as_str().unwrap().to_string();
    let refresh_token_2 = tok2["refresh_token"].as_str().unwrap().to_string();
    assert!(provider2
        .verify_mcp_bearer(&access_token_2, "https://mcp.edge.test/mcp")
        .is_ok());

    // Simulate a second restart: replaying old refresh_token_1 must still be detected and revoke family.
    let provider3 = test_provider(16, None).with_persistence(Some(store.clone()));
    provider3.load_persisted().await.unwrap();

    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt1_body))
        .unwrap();
    let resp = provider3.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Family revocation prevents refresh_token_2 from being used either.
    let rt2_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_id)
        .append_pair("refresh_token", &refresh_token_2)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt2_body))
        .unwrap();
    let resp = provider3.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revoked_access_token_stays_revoked_after_restart() {
    let store = Arc::new(MockPersistence::default());
    let sso1 = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider1 = test_provider(16, Some(sso1)).with_persistence(Some(store.clone()));
    provider1.load_persisted().await.unwrap();

    let redirect_uri = "https://client.edge.test/oauth/callback";
    let client_id = register_client(&provider1, redirect_uri).await;
    let verifier = "pkce-verifier-revoked-after-restart-0123456789abcdef01234567";
    let challenge = s256_challenge(verifier);

    let code =
        approve_and_get_code(&provider1, &client_id, redirect_uri, &challenge, "st-rev").await;
    let token_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("code", &code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_verifier", verifier)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(token_body))
        .unwrap();
    let resp = provider1.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tok1 = read_json(resp).await;
    let access_token_1 = tok1["access_token"].as_str().unwrap().to_string();
    let refresh_token_1 = tok1["refresh_token"].as_str().unwrap().to_string();

    // Rotate once, then replay refresh_token_1 to revoke the whole family.
    let rt1_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_id)
        .append_pair("refresh_token", &refresh_token_1)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt1_body.clone()))
        .unwrap();
    let resp = provider1.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tok2 = read_json(resp).await;
    let access_token_2 = tok2["access_token"].as_str().unwrap().to_string();

    // Before revocation, after restart, normally rotated family remains valid.
    let provider_mid = test_provider(16, None).with_persistence(Some(store.clone()));
    provider_mid.load_persisted().await.unwrap();
    assert!(provider_mid
        .verify_mcp_bearer(&access_token_2, "https://mcp.edge.test/mcp")
        .is_ok());

    // Trigger replay revocation on provider_mid.
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt1_body))
        .unwrap();
    let resp = provider_mid.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Restart into a brand-new provider instance: unexpired access tokens from the revoked family must fail.
    let provider_restarted = test_provider(16, None).with_persistence(Some(store.clone()));
    provider_restarted.load_persisted().await.unwrap();
    assert_eq!(
        provider_restarted.verify_mcp_bearer(&access_token_1, "https://mcp.edge.test/mcp"),
        Err(AuthError::Revoked)
    );
    assert_eq!(
        provider_restarted.verify_mcp_bearer(&access_token_2, "https://mcp.edge.test/mcp"),
        Err(AuthError::Revoked)
    );
}

#[tokio::test]
async fn cross_instance_refresh_token_consumption_is_atomic() {
    let store = Arc::new(MockPersistence::default());
    let sso1 = Arc::new(MockSso {
        subject: Some("operator".to_string()),
    });
    let provider_a = test_provider(16, Some(sso1)).with_persistence(Some(store.clone()));
    provider_a.load_persisted().await.unwrap();

    let redirect_uri = "https://client.edge.test/oauth/callback";
    let client_id = register_client(&provider_a, redirect_uri).await;
    let verifier = "pkce-verifier-cross-instance-atomic-0123456789abcdef0123456";
    let challenge = s256_challenge(verifier);

    let code =
        approve_and_get_code(&provider_a, &client_id, redirect_uri, &challenge, "st-ci").await;
    let token_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("code", &code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_verifier", verifier)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(token_body))
        .unwrap();
    let resp = provider_a.handle(req, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tok1 = read_json(resp).await;
    let refresh_token_1 = tok1["refresh_token"].as_str().unwrap().to_string();

    // Hydrate a second instance that also sees refresh_token_1 as unused in its own memory.
    let provider_b = test_provider(16, None).with_persistence(Some(store.clone()));
    provider_b.load_persisted().await.unwrap();

    let rt_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_id)
        .append_pair("refresh_token", &refresh_token_1)
        .finish();

    // Instance A rotates first.
    let req_a = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt_body.clone()))
        .unwrap();
    let resp_a = provider_a.handle(req_a, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp_a.status(), StatusCode::OK);

    // Instance B attempts to rotate the same token: atomic store consume must reject it and revoke family.
    let req_b = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(rt_body))
        .unwrap();
    let resp_b = provider_b.handle(req_b, "mcp.edge.test", "/mcp").await;
    assert_eq!(resp_b.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn client_registration_cap_enforced_across_hydration_and_concurrency() {
    let store = Arc::new(MockPersistence::default());
    let provider = Arc::new(test_provider(2, None).with_persistence(Some(store.clone())));

    let mut handles = Vec::new();
    for i in 0..6 {
        let p = Arc::clone(&provider);
        handles.push(tokio::spawn(async move {
            let body = serde_json::json!({
                "client_name": format!("Client {i}"),
                "redirect_uris": ["https://client.edge.test/cb"]
            });
            let req = Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            p.handle(req, "mcp.edge.test", "/mcp").await.status()
        }));
    }
    let mut created = 0;
    let mut rejected = 0;
    for h in handles {
        match h.await.unwrap() {
            StatusCode::CREATED => created += 1,
            StatusCode::TOO_MANY_REQUESTS => rejected += 1,
            other => panic!("unexpected status: {other}"),
        }
    }
    assert_eq!(created, 2);
    assert_eq!(rejected, 4);
    assert_eq!(store.clients.read().unwrap().len(), 2);

    // Also verify hydration truncates if persisted rows exceed a lowered cap.
    let smaller = test_provider(1, None).with_persistence(Some(store.clone()));
    smaller.load_persisted().await.unwrap();
    assert_eq!(smaller.state.read().unwrap().clients.len(), 1);
}

#[tokio::test]
async fn pending_consent_per_ip_cap_prevents_global_pool_exhaustion() {
    let provider = test_provider(16, None);
    let redirect_uri = "https://client.edge.test/cb";
    let client_id = register_client(&provider, redirect_uri).await;
    let challenge = s256_challenge("pkce-verifier-pending-consent-cap-0123456789abcdef0123456");

    let attacker_peer: std::net::SocketAddr = "203.0.113.99:55555".parse().unwrap();
    for i in 0..(MAX_PENDING_CONSENTS_PER_IP + 10) {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &format!("st-{i}"))
            .finish();
        let req = Request::builder()
            .method("GET")
            .uri(format!("/oauth/authorize?{query}"))
            .extension(axum::extract::ConnectInfo(attacker_peer))
            .body(Body::empty())
            .unwrap();
        let resp = provider.handle(req, "mcp.edge.test", "/mcp").await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Single IP must never exceed MAX_PENDING_CONSENTS_PER_IP slots.
    assert_eq!(
        provider.state.read().unwrap().pending_consents.len(),
        MAX_PENDING_CONSENTS_PER_IP
    );
}
