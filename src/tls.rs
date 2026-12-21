use crate::config::TlsConfig;
use anyhow::{anyhow, bail, Context, Result};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

/// Builds a pure-Rust Rustls `TlsAcceptor` with HTTP/2 (`h2`) + `http/1.1` ALPN negotiation.
pub fn build_tls_acceptor(cfg: &TlsConfig) -> Result<TlsAcceptor> {
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());

    let cert_file = File::open(&cfg.cert_file)
        .with_context(|| format!("Failed to open TLS cert_file '{}'", cfg.cert_file))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("Failed to parse PEM certs from '{}'", cfg.cert_file))?;
    if certs.is_empty() {
        bail!("No PEM certificates found in '{}'", cfg.cert_file);
    }

    let key_file = File::open(&cfg.key_file)
        .with_context(|| format!("Failed to open TLS key_file '{}'", cfg.key_file))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| format!("Failed to parse PEM private key from '{}'", cfg.key_file))?
        .ok_or_else(|| anyhow!("No private key found in '{}'", cfg.key_file))?;

    let mut tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Failed to configure TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Failed to initialize Rustls ServerConfig")?;

    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
}
