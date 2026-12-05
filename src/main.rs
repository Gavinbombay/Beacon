use anyhow::{Context, Result};
#[cfg(test)]
use beacon_admin::get_ui_html;
use beacon_admin::{create_routes, AdminState, AuthManager};
use beacon_brain::Brain;
use beacon_core::{BeaconConfig, DomainConfig, Site, SsoConfig};
use beacon_dns::provider;
#[cfg(feature = "game_forward")]
use beacon_forward::ForwardManager;
use beacon_http::{
    serve_https, BoxFuture, OAuthPersistence, PersistedOAuthClient, PersistedRefreshToken, Router,
};
use beacon_store::Store;
use beacon_tls::TlsManager;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::sync::Arc;

struct StoreOAuthPersistence {
    store: Arc<Store>,
}

impl OAuthPersistence for StoreOAuthPersistence {
    fn load_clients(&self) -> BoxFuture<'_, Result<Vec<PersistedOAuthClient>>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            let rows = store.load_oauth_clients().await?;
            Ok(rows
                .into_iter()
                .map(|c| PersistedOAuthClient {
                    client_id: c.client_id,
                    client_name: c.client_name,
                    redirect_uris: c.redirect_uris,
                    created_at: c.created_at as i64,
                })
                .collect())
        })
    }

    fn upsert_client(&self, client: PersistedOAuthClient) -> BoxFuture<'_, Result<()>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            store
                .upsert_oauth_client(&beacon_core::PersistedOAuthClient {
                    client_id: client.client_id,
                    client_name: client.client_name,
                    redirect_uris: client.redirect_uris,
                    created_at: client.created_at.max(0) as u64,
                })
                .await
        })
    }

    fn load_refresh_tokens(&self) -> BoxFuture<'_, Result<Vec<PersistedRefreshToken>>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let rows = store.load_oauth_refresh_tokens(now).await?;
            let mut out = Vec::with_capacity(rows.len());
            for t in rows {
                let Ok(token_hash): std::result::Result<[u8; 32], _> = t.token_hash.try_into()
                else {
                    continue;
                };
                let Ok(family_id) = uuid::Uuid::from_slice(&t.family_id) else {
                    continue;
                };
                out.push(PersistedRefreshToken {
                    token_hash,
                    family_id,
                    subject: t.subject,
                    client_id: t.client_id,
                    resource: t.resource,
                    scope: t.scope,
                    exp: t.exp as i64,
                    revoked: t.revoked,
                    created_at: t.created_at as i64,
                });
            }
            Ok(out)
        })
    }

    fn upsert_refresh_token(&self, token: PersistedRefreshToken) -> BoxFuture<'_, Result<()>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            store
                .upsert_oauth_refresh_token(&beacon_core::PersistedRefreshToken {
                    token_hash: token.token_hash.to_vec(),
                    family_id: token.family_id.as_bytes().to_vec(),
                    subject: token.subject,
                    client_id: token.client_id,
                    resource: token.resource,
                    scope: token.scope,
                    exp: token.exp.max(0) as u64,
                    revoked: token.revoked,
                    created_at: token.created_at.max(0) as u64,
                })
                .await
        })
    }

    fn rotate_refresh_token(
        &self,
        old_token_hash: [u8; 32],
        new_token: PersistedRefreshToken,
        now: i64,
        min_revoke_exp: i64,
    ) -> BoxFuture<'_, Result<bool>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            store
                .rotate_oauth_refresh_token(
                    &old_token_hash,
                    &beacon_core::PersistedRefreshToken {
                        token_hash: new_token.token_hash.to_vec(),
                        family_id: new_token.family_id.as_bytes().to_vec(),
                        subject: new_token.subject,
                        client_id: new_token.client_id,
                        resource: new_token.resource,
                        scope: new_token.scope,
                        exp: new_token.exp.max(0) as u64,
                        revoked: new_token.revoked,
                        created_at: new_token.created_at.max(0) as u64,
                    },
                    now.max(0) as u64,
                    min_revoke_exp.max(0) as u64,
                )
                .await
        })
    }

    fn revoke_refresh_family(
        &self,
        family_id: uuid::Uuid,
        min_revoke_exp: i64,
    ) -> BoxFuture<'_, Result<()>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            store
                .revoke_oauth_refresh_family(family_id.as_bytes(), min_revoke_exp.max(0) as u64)
                .await
        })
    }

    fn prune_expired_refresh_tokens(&self, now: i64) -> BoxFuture<'_, Result<()>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            let _ = store
                .prune_expired_oauth_refresh_tokens(now.max(0) as u64)
                .await?;
            Ok(())
        })
    }
}

/// SNI cert resolver backed by TlsManager (hot certs) with file-cert fallback.
struct HotSniResolver {
    tls: Arc<TlsManager>,
    fallback: Option<Arc<rustls::sign::CertifiedKey>>,
}

impl HotSniResolver {
    /// Parse the file cert into a CertifiedKey once, at startup.
    fn with_fallback(tls: Arc<TlsManager>, cert_path: &str, key_path: &str) -> Self {
        let fb = (|| {
            let chain = CertificateDer::pem_file_iter(cert_path)
                .ok()?
                .collect::<std::result::Result<Vec<_>, _>>()
                .ok()?;
            if chain.is_empty() {
                return None;
            }
            let private_der = PrivateKeyDer::from_pem_file(key_path).ok()?;
            let signer = rustls::crypto::ring::sign::any_supported_type(&private_der).ok()?;
            Some(Arc::new(rustls::sign::CertifiedKey::new(chain, signer)))
        })();
        Self { tls, fallback: fb }
    }
}

impl std::fmt::Debug for HotSniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HotSniResolver")
    }
}

impl rustls::server::ResolvesServerCert for HotSniResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = client_hello.server_name()?.to_owned();
        // Sync path only: the async RwLock must not be awaited from here.
        if let Some((chain, key_der)) = self.tls.get_cert_sync(&sni) {
            if let Ok(key) = PrivateKeyDer::try_from(key_der) {
                if let Ok(signer) = rustls::crypto::ring::sign::any_supported_type(&key) {
                    return Some(Arc::new(rustls::sign::CertifiedKey::new(chain, signer)));
                }
            }
        }
        // Fallback: file cert, loaded at startup (see HotSniResolver::with_fallback)
        self.fallback.clone()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // rustls 0.23 can include multiple crypto backends; pick one explicitly.
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let config = BeaconConfig::from_env()?;

    tracing::info!(
        "Starting Beacon on {}:{}",
        config.server.host,
        config.server.admin_port
    );

    let store = Arc::new(Store::connect(&config.store.database_url).await?);
    store.run_migrations().await?;
    tracing::info!("Database connected");

    let brain = Arc::new(Brain::new(config.brain.clone()));
    let dns = provider(config.dns.clone())?;
    let auth = Arc::new(AuthManager::new(config.auth.clone()));
    let oauth_persistence: Arc<dyn OAuthPersistence> = Arc::new(StoreOAuthPersistence {
        store: Arc::clone(&store),
    });
    let http_router = Arc::new(
        Router::new(config.proxy.clone())
            .with_sso(config.sso.clone(), Arc::clone(&auth))?
            .with_oauth_persistence(
                config.oauth.clone(),
                Arc::clone(&auth),
                config.sso.signing_secret.clone(),
                Some(oauth_persistence),
            )?,
    );
    http_router
        .load_persisted_oauth()
        .await
        .context("failed to hydrate persisted OAuth state at startup")?;
    #[cfg(feature = "game_forward")]
    let forwards = ForwardManager::new_shared();

    // Startup: reconcile game lanes from Postgres desired state.
    #[cfg(feature = "game_forward")]
    match forwards.reconcile_from(|| store.list_forwards()).await {
        Ok(outcome) => {
            tracing::info!(
                created = ?outcome.created, removed = ?outcome.removed,
                errors = ?outcome.errors, "game lanes reconciled at boot"
            );
        }
        Err(e) => tracing::warn!("could not load game forwards at boot: {e}"),
    }

    // Periodic health probe for live TCP lanes (every 15s).
    #[cfg(feature = "game_forward")]
    {
        let forwards = Arc::clone(&forwards);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                beacon_forward::poll_tcp_health(Arc::clone(&forwards)).await;
            }
        });
    }
    let tls = Arc::new(TlsManager::new());

    let sites = store.list_sites().await.unwrap_or_default();
    http_router.update_sites(sites.clone());
    // Proactive upstream health: dead upstreams trip circuits before users do.
    http_router.spawn_health_checker(std::time::Duration::from_secs(10));

    let state = AdminState {
        store: store.clone(),
        brain,
        dns,
        http_router: http_router.clone(),
        default_ip: config.dns.default_ip.clone(),
        auth,
        #[cfg(feature = "game_forward")]
        forwards: Arc::clone(&forwards),
        tls: Arc::clone(&tls),
    };

    let admin_routes = create_routes(state);

    let admin_app = axum::Router::new()
        .nest("/_beacon", admin_routes)
        .route("/", axum::routing::get(beacon_admin::ui_response));

    let public_fallback_router = http_router.clone();

    let public_app = axum::Router::new()
        .route("/__beacon/health", axum::routing::get(|| async { "ok" }))
        .route(
            "/routes",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::NOT_FOUND,
                    axum::Json(serde_json::json!({"error":"not_found"})),
                )
            }),
        )
        .route(
            "/api/routes",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::NOT_FOUND,
                    axum::Json(serde_json::json!({"error":"not_found"})),
                )
            }),
        )
        .fallback(move |req| {
            let router = public_fallback_router.clone();
            async move {
                match router.handle(req).await {
                    Ok(resp) => resp,
                    Err(e) => axum::response::IntoResponse::into_response((
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Error: {}", e),
                    )),
                }
            }
        });

    let admin_addr =
        std::net::SocketAddr::new(config.server.admin_host.parse()?, config.server.admin_port);
    let admin_app = restrict_admin_host(admin_app, admin_addr.ip());
    let public_addr: std::net::SocketAddr =
        format!("{}:{}", config.server.host, config.server.http_port).parse()?;
    let https_addr: std::net::SocketAddr =
        format!("{}:{}", config.server.host, config.server.https_port).parse()?;

    tracing::info!("Admin listening on http://{}", admin_addr);
    if config.tls.enabled {
        tracing::info!("Public HTTP redirect listening on http://{}", public_addr);
        tracing::info!("Public HTTPS edge listening on https://{}", https_addr);
    } else {
        tracing::info!("Public edge listening on http://{}", public_addr);
    }

    let admin_listener = tokio::net::TcpListener::bind(admin_addr).await?;
    let admin_srv = async move {
        axum::serve(
            admin_listener,
            admin_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))
    };

    if config.tls.enabled {
        let domains = collect_edge_domains(&sites, &config.domains, &config.sso);
        tls.ensure_edge_certificate(&config.tls, &config.dns, &domains)
            .await?;

        // Hot SNI resolution: new vhosts get certs without a restart.
        // Custom rustls resolver backed by TlsManager, with file-cert fallback.
        let tls_for_resolver = Arc::clone(&tls);
        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(HotSniResolver::with_fallback(
                tls_for_resolver,
                &config.tls.cert_pem_path,
                &config.tls.key_pem_path,
            )));
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let https_listener = tokio::net::TcpListener::bind(https_addr).await?;
        let https_srv = serve_https(
            https_listener,
            acceptor,
            public_app,
            config.tls.max_concurrent_handshakes,
            std::time::Duration::from_secs(config.tls.handshake_timeout_seconds),
        );

        let redirect_port = config.server.https_port;
        let redirect_app = axum::Router::new()
            .route("/__beacon/health", axum::routing::get(|| async { "ok" }))
            .route(
                "/routes",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::NOT_FOUND,
                        axum::Json(serde_json::json!({"error":"not_found"})),
                    )
                }),
            )
            .route(
                "/api/routes",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::NOT_FOUND,
                        axum::Json(serde_json::json!({"error":"not_found"})),
                    )
                }),
            )
            .fallback(move |req| async move { redirect_to_https(req, redirect_port) });
        let http_redirect_listener = tokio::net::TcpListener::bind(public_addr).await?;
        let http_redirect_srv = async move {
            axum::serve(http_redirect_listener, redirect_app.into_make_service())
                .await
                .map_err(|e| anyhow::anyhow!(e))
        };

        tokio::try_join!(admin_srv, https_srv, http_redirect_srv)?;
    } else {
        let public_listener = tokio::net::TcpListener::bind(public_addr).await?;
        let public_srv = async move {
            axum::serve(
                public_listener,
                public_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))
        };
        tokio::try_join!(admin_srv, public_srv)?;
    }

    Ok(())
}

fn collect_edge_domains(
    sites: &[Site],
    configured_domains: &[DomainConfig],
    sso: &SsoConfig,
) -> Vec<String> {
    use std::collections::BTreeSet;

    let mut out = BTreeSet::new();
    let mut has_configured = false;

    for domain in configured_domains {
        let name = domain.name.trim();
        if !name.is_empty() {
            has_configured = true;
            out.insert(name.to_string());
        }
    }

    if !has_configured {
        for site in sites {
            out.insert(site.full_domain());
        }
    }

    if sso.enabled {
        out.insert(sso.portal_host.to_ascii_lowercase());
        out.extend(
            sso.protected_hosts
                .iter()
                .map(|host| host.to_ascii_lowercase()),
        );
    }

    out.into_iter().collect()
}

#[test]
fn tls_domain_collection_includes_sso_portal_and_protected_names() {
    let configured = [DomainConfig {
        name: "other.example.com".into(),
        default_ip: None,
    }];
    let mut sso = SsoConfig {
        enabled: true,
        portal_host: "auth.example.com".into(),
        protected_hosts: vec!["*.example.com".into(), "app.example.com".into()],
        ..Default::default()
    };
    assert_eq!(
        collect_edge_domains(&[], &configured, &sso),
        [
            "*.example.com",
            "app.example.com",
            "auth.example.com",
            "other.example.com"
        ]
    );
    sso.enabled = false;
    assert_eq!(
        collect_edge_domains(&[], &configured, &sso),
        ["other.example.com"]
    );
}

/// A loopback listener is not a trusted browser origin if its authority is a
/// non-local DNS name. Apply the policy to the entire management application.
fn restrict_admin_host(app: axum::Router, bind_ip: std::net::IpAddr) -> axum::Router {
    if bind_ip.is_loopback() {
        app.layer(axum::middleware::from_fn(require_loopback_admin_host))
    } else {
        app
    }
}

async fn require_loopback_admin_host(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !has_loopback_admin_authority(&req) {
        return (axum::http::StatusCode::BAD_REQUEST, "Invalid admin Host").into_response();
    }
    next.run(req).await
}

fn has_loopback_admin_authority(req: &axum::extract::Request) -> bool {
    use axum::http::{header::HOST, uri::Authority};
    fn is_local(authority: &Authority) -> bool {
        let host = authority.host();
        // Authority also permits userinfo and non-numeric ports; Host does not.
        if authority.as_str().contains('@')
            || (authority.as_str() != host && authority.port_u16().is_none())
        {
            return false;
        }
        let ip = host
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(host);
        host.eq_ignore_ascii_case("localhost")
            || host.eq_ignore_ascii_case("localhost.")
            || ip
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    let mut hosts = req.headers().get_all(HOST).iter();
    let header = hosts.next();
    if hosts.next().is_some() {
        return false;
    }
    let uri = req.uri().authority();
    (header.is_some() || uri.is_some())
        && header.is_none_or(|value| {
            value
                .to_str()
                .ok()
                .and_then(|v| v.parse::<Authority>().ok())
                .is_some_and(|v| is_local(&v))
        })
        && uri.is_none_or(is_local)
}

#[tokio::test]
async fn loopback_admin_host_policy_covers_management_routes() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::get,
    };
    use tower::ServiceExt;
    let api = axum::Router::new()
        .route("/health", get(|| async { "health" }))
        .route("/sites", get(|| async { "sites" }));
    let app = axum::Router::new()
        .route("/", get(|| async { "ui" }))
        .nest("/_beacon", api);
    for (bind, expected_remote) in [
        ("127.0.0.1", StatusCode::BAD_REQUEST),
        ("::1", StatusCode::BAD_REQUEST),
        ("0.0.0.0", StatusCode::OK),
    ] {
        let app = restrict_admin_host(app.clone(), bind.parse().unwrap());
        for path in ["/", "/_beacon/health", "/_beacon/sites"] {
            for (host, expected) in [
                ("localhost:8080", StatusCode::OK),
                ("LOCALHOST.", StatusCode::OK),
                ("127.0.0.2:8080", StatusCode::OK),
                ("[::1]:8080", StatusCode::OK),
                ("example.com", expected_remote),
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri(path)
                            .header("host", host)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
            }
        }
    }
}

#[test]
fn loopback_admin_authority_requires_unambiguous_local_host() {
    use axum::{body::Body, http::Request};
    let duplicate = Request::builder()
        .uri("/")
        .header("host", "localhost")
        .header("host", "localhost")
        .body(Body::empty())
        .unwrap();
    assert!(!has_loopback_admin_authority(&duplicate));
    for (uri, host, expected) in [
        ("/", None, false),
        ("/", Some("localhost:invalid"), false),
        ("/", Some("localhost.example.com"), false),
        ("/", Some("192.0.2.1"), false),
        ("http://localhost/", None, true),
        ("http://example.com/", None, false),
    ] {
        let mut req = Request::builder().uri(uri);
        if let Some(host) = host {
            req = req.header("host", host);
        }
        assert_eq!(
            has_loopback_admin_authority(&req.body(Body::empty()).unwrap()),
            expected
        );
    }
}

fn redirect_to_https(req: axum::extract::Request, https_port: u16) -> axum::response::Response {
    use axum::http::{header, StatusCode};
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if host.is_empty() {
        return axum::response::IntoResponse::into_response((
            StatusCode::BAD_REQUEST,
            "Missing Host header",
        ));
    }

    let host_no_port = host.split(':').next().unwrap_or(host);
    let uri = req
        .uri()
        .path_and_query()
        .map(|v| v.as_str())
        .unwrap_or("/");
    let target = if https_port == 443 {
        format!("https://{}{}", host_no_port, uri)
    } else {
        format!("https://{}:{}{}", host_no_port, https_port, uri)
    };

    axum::response::IntoResponse::into_response((
        StatusCode::MOVED_PERMANENTLY,
        [(header::LOCATION, target)],
    ))
}

#[cfg(all(test, not(feature = "game_forward")))]
#[test]
fn default_admin_has_no_forward_ui() {
    assert!(!get_ui_html().contains("/forwards"));
}
#[cfg(all(test, feature = "game_forward"))]
#[test]
fn enabled_admin_has_forward_ui() {
    assert!(get_ui_html().contains("/forwards"));
}

#[tokio::test]
async fn maintained_tls_transport_serves_http1_and_http2() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls = Arc::new(TlsManager::new());
    tls.generate_self_signed("example.com").await.unwrap();
    let (chain, _) = tls.get_cert_sync("example.com").unwrap();
    let trust = reqwest::Certificate::from_der(&chain[0]).unwrap();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(HotSniResolver {
            tls,
            fallback: None,
        }));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route("/", axum::routing::get(|| async { "fixture response" }));
    let server = tokio::spawn(serve_https(
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        app,
        1,
        std::time::Duration::from_secs(10),
    ));
    for http2 in [false, true] {
        let builder = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(trust.clone())
            .resolve("example.com", addr)
            .timeout(std::time::Duration::from_secs(3));
        let client = if http2 {
            builder.http2_prior_knowledge()
        } else {
            builder.http1_only()
        }
        .build()
        .unwrap();
        let response = client
            .get(format!("https://example.com:{}/", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.version(),
            if http2 {
                reqwest::Version::HTTP_2
            } else {
                reqwest::Version::HTTP_11
            }
        );
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "fixture response");
    }
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn maintained_pem_reader_loads_file_fallback_and_rejects_malformed_chain() {
    let tls = Arc::new(TlsManager::new());
    let directory = std::env::temp_dir().join(format!(
        "beacon-pem-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    tokio::fs::create_dir_all(&directory).await.unwrap();
    let certificate = directory.join("certificate.pem");
    let private_file = directory.join("private.pem");
    tls.ensure_pem_files(
        certificate.to_str().unwrap(),
        private_file.to_str().unwrap(),
        &["example.com".into()],
    )
    .await
    .unwrap();
    let loaded = HotSniResolver::with_fallback(
        tls.clone(),
        certificate.to_str().unwrap(),
        private_file.to_str().unwrap(),
    );
    assert!(loaded.fallback.is_some());
    tokio::fs::write(&certificate, "[R]").await.unwrap();
    let malformed = HotSniResolver::with_fallback(
        tls,
        certificate.to_str().unwrap(),
        private_file.to_str().unwrap(),
    );
    tokio::fs::remove_dir_all(directory).await.unwrap();
    assert!(malformed.fallback.is_none());
}
