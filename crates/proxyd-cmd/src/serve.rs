use std::fs::File;
use std::io::BufReader;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use proxyd_core::Config;
use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;

use crate::error::{AppError, AppResult};
use crate::logging::log_event;

/// Timeout for the first request on a new connection.
pub(crate) const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Request read timeout budget.
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Response write timeout budget.
#[allow(dead_code)]
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// Idle connection budget.
#[allow(dead_code)]
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Serve one HTTP or HTTPS listener and one private metrics listener.
pub(crate) async fn serve(cfg: &Config, app: Router, metrics_app: Router) -> AppResult<()> {
    let listener = StdTcpListener::bind(cfg.effective_listen())?;
    let metrics_listener = StdTcpListener::bind(cfg.effective_metrics_listen())?;
    let bound = listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| cfg.effective_listen().to_string());
    let metrics_bound = metrics_listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| cfg.effective_metrics_listen().to_string());
    log_event(
        "info",
        "listening",
        "proxyd-cmd is listening",
        &[("listen", &bound), ("metrics_listen", &metrics_bound)],
    );
    metrics_listener.set_nonblocking(true)?;
    let metrics_listener = tokio::net::TcpListener::from_std(metrics_listener)?;
    let metrics_fut = async move {
        axum::serve(metrics_listener, metrics_app)
            .await
            .map_err(AppError::from)
    };
    if !cfg.tls_cert_file.is_empty() {
        let tls = tls_config(cfg)?;
        let server = axum_server::from_tcp_rustls(listener, tls)?
            .first_request_timeout(Some(READ_HEADER_TIMEOUT));
        let mcp_fut = async move {
            server
                .serve(app.into_make_service())
                .await
                .map_err(AppError::from)
        };
        tokio::try_join!(mcp_fut, metrics_fut)?;
    } else {
        let server =
            axum_server::from_tcp(listener)?.first_request_timeout(Some(READ_HEADER_TIMEOUT));
        let mcp_fut = async move {
            server
                .serve(app.into_make_service())
                .await
                .map_err(AppError::from)
        };
        tokio::try_join!(mcp_fut, metrics_fut)?;
    }
    Ok(())
}

fn tls_config(cfg: &Config) -> AppResult<RustlsConfig> {
    let cert_file = File::open(&cfg.tls_cert_file)?;
    let certs =
        rustls_pemfile::certs(&mut BufReader::new(cert_file)).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(AppError::Message(
            "tls_cert_file holds no certificate".to_string(),
        ));
    }
    let key_file = File::open(&cfg.tls_key_file)?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(key_file))?
        .ok_or_else(|| AppError::Message("tls_key_file holds no private key".to_string()))?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| AppError::Message(format!("TLS versions failed: {err}")))?;
    let builder = if cfg.client_ca_file.is_empty() {
        builder.with_no_client_auth()
    } else {
        let ca_file = File::open(&cfg.client_ca_file)?;
        let cas =
            rustls_pemfile::certs(&mut BufReader::new(ca_file)).collect::<Result<Vec<_>, _>>()?;
        if cas.is_empty() {
            return Err(AppError::Message(
                "client_ca_file holds no certificate".to_string(),
            ));
        }
        let mut roots = RootCertStore::empty();
        for cert in cas {
            roots.add(cert).map_err(|_| {
                AppError::Message("client_ca_file holds a bad certificate".to_string())
            })?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| AppError::Message("client CA verifier failed".to_string()))?;
        builder.with_client_cert_verifier(verifier)
    };

    let mut config = builder
        .with_single_cert(certs, key)
        .map_err(|err| AppError::Message(format!("TLS config failed: {err}")))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

#[cfg(test)]
pub(crate) fn timeout_constants() -> (Duration, Duration, Duration, Duration) {
    (
        READ_HEADER_TIMEOUT,
        READ_TIMEOUT,
        WRITE_TIMEOUT,
        IDLE_TIMEOUT,
    )
}
