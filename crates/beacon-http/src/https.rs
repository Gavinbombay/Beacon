use crate::{TlsServerName, TlsTransport};
use anyhow::Result;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::TlsAcceptor;

/// Serve the public HTTPS application with bounded, timed TLS handshakes.
pub async fn serve_https(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: axum::Router,
    max_concurrent_handshakes: usize,
    handshake_timeout: Duration,
) -> Result<()> {
    anyhow::ensure!(
        (1..=Semaphore::MAX_PERMITS).contains(&max_concurrent_handshakes),
        "invalid TLS handshake semaphore capacity"
    );
    anyhow::ensure!(
        !handshake_timeout.is_zero(),
        "TLS handshake timeout must be positive"
    );
    let handshakes = Arc::new(Semaphore::new(max_concurrent_handshakes));
    loop {
        // Apply backpressure at the TCP listener rather than spawning tasks
        // that hold accepted sockets while waiting for a permit.
        let permit = handshakes.clone().acquire_owned().await?;
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let handshake = tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await;
            // Established HTTP connections do not consume handshake capacity.
            drop(permit);
            let stream = match handshake {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) => {
                    tracing::debug!("TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!("TLS handshake timed out");
                    return;
                }
            };
            let sni = stream
                .get_ref()
                .1
                .server_name()
                .map(|s| s.trim_end_matches('.').to_ascii_lowercase());
            let service = hyper_util::service::TowerToHyperService::new(
                app.layer(axum::Extension(axum::extract::ConnectInfo(peer)))
                    .layer(axum::Extension(TlsTransport))
                    .layer(axum::Extension(TlsServerName(sni))),
            );
            let io = hyper_util::rt::TokioIo::new(stream);
            if hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection_with_upgrades(io, service)
                .await
                .is_err()
            {
                tracing::debug!("HTTPS connection ended with an error");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tokio::{io::AsyncReadExt, net::TcpStream, time::timeout};
    use tokio_rustls::TlsConnector;

    fn tls_fixture() -> (TlsAcceptor, TlsConnector) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixture = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = fixture.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fixture.key_pair.serialize_der()));
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (
            TlsAcceptor::from(Arc::new(server)),
            TlsConnector::from(Arc::new(client)),
        )
    }

    #[tokio::test]
    async fn handshake_capacity_recovers_after_timeout_and_success() {
        let (acceptor, connector) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_https(
            listener,
            acceptor,
            axum::Router::new(),
            1,
            Duration::from_secs(1),
        ));
        let mut idle = TcpStream::connect(addr).await.unwrap();
        let next = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut next_handshake = Box::pin(connector.connect(name.clone(), next));
        assert!(timeout(Duration::from_millis(50), &mut next_handshake)
            .await
            .is_err());

        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(3), idle.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let established = timeout(Duration::from_secs(3), next_handshake)
            .await
            .unwrap()
            .unwrap();

        // Keep the established connection open while another handshake succeeds.
        let third = TcpStream::connect(addr).await.unwrap();
        let third = timeout(Duration::from_secs(3), connector.connect(name, third))
            .await
            .unwrap()
            .unwrap();
        drop((established, third));
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn disconnected_client_releases_handshake_capacity() {
        let (acceptor, connector) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_https(
            listener,
            acceptor,
            axum::Router::new(),
            1,
            Duration::from_secs(30),
        ));
        let disconnected = TcpStream::connect(addr).await.unwrap();
        drop(disconnected);

        let stream = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let established = timeout(Duration::from_secs(3), connector.connect(name, stream))
            .await
            .unwrap()
            .unwrap();
        drop(established);
        server.abort();
        let _ = server.await;
    }
}
