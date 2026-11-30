// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-Rust (`rustls`) TLS client configuration loader and deterministic
//! `ClientHello` template builder for `sim-client`.

#![forbid(unsafe_code)]

use dst_schema::ClientTlsSpec;
use rustls::client::Resumption;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Per-connection TLS parameters attached to a [`crate::conn::RespConn`].
#[derive(Debug, Clone)]
pub struct TlsConnSpec {
    pub config: Arc<ClientConfig>,
    pub server_name: ServerName<'static>,
}

fn resolve_cert_path(raw: &str, workload_dir: Option<&Path>) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() || p.exists() {
        return p;
    }
    if let Some(dir) = workload_dir {
        let joined = dir.join(&p);
        if joined.exists() {
            return joined;
        }
    }
    p
}

fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let file = File::open(path).map_err(|e| format!("open cert `{}`: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|e| format!("parse cert `{}`: {e}", path.display()))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(format!("no PEM certificates found in `{}`", path.display()));
    }
    Ok(certs)
}

fn load_pem_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let file = File::open(path).map_err(|e| format!("open key `{}`: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| format!("parse key `{}`: {e}", path.display()))?
        .ok_or_else(|| format!("no PEM private key found in `{}`", path.display()))
}

/// Builds a shared `rustls::ClientConfig` from `spec` using the explicit `ring`
/// crypto provider and disabled session resumption for full-handshake coverage
/// and deterministic replay under Shadow.
pub fn build_tls_client_config(
    spec: &ClientTlsSpec,
    workload_dir: Option<&Path>,
) -> Result<Arc<ClientConfig>, String> {
    let ca_path = resolve_cert_path(&spec.ca_cert_path, workload_dir);
    let ca_certs = load_pem_certs(&ca_path)?;
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(ca_certs);
    if added == 0 {
        return Err(format!(
            "failed to add any CA certificate from `{}`",
            ca_path.display()
        ));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol versions: {e}"))?
        .with_root_certificates(roots);

    let mut config = match (&spec.client_cert_path, &spec.client_key_path) {
        (Some(cert_raw), Some(key_raw)) => {
            let cert_path = resolve_cert_path(cert_raw, workload_dir);
            let key_path = resolve_cert_path(key_raw, workload_dir);
            let chain = load_pem_certs(&cert_path)?;
            let key = load_pem_key(&key_path)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| format!("rustls client auth cert: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(
                "tls client_cert_path and client_key_path must both be set or unset".into(),
            );
        }
    };

    // Disable session resumption so every reconnect drives Valkey's full
    // CONN_STATE_ACCEPTING OpenSSL handshake path and avoids internal HashMap
    // session-cache ordering variance under Shadow.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// Resolves the `rustls` [`ServerName`] for connecting to `addr`.
pub fn resolve_server_name(
    spec: &ClientTlsSpec,
    addr: SocketAddr,
) -> Result<ServerName<'static>, String> {
    if let Some(ref name) = spec.server_name {
        ServerName::try_from(name.clone())
            .map_err(|e| format!("invalid tls.server_name `{name}`: {e}"))
    } else {
        Ok(ServerName::IpAddress(addr.ip().into()))
    }
}

/// Produces a syntactically valid TLS 1.3/1.2 `ClientHello` record sequence using
/// `rustls` for adversarial handshake fault injection (`PartialClientHello*` and
/// `FatalAlertMidHandshake`).
pub fn build_client_hello_template(
    existing_cfg: Option<&Arc<ClientConfig>>,
) -> Result<Vec<u8>, String> {
    let cfg = match existing_cfg {
        Some(c) => Arc::clone(c),
        None => {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut c = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("rustls fallback config: {e}"))?
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            c.resumption = Resumption::disabled();
            Arc::new(c)
        }
    };
    let sni = ServerName::try_from("valkey-dst".to_owned())
        .map_err(|e| format!("client_hello sni: {e}"))?;
    let mut conn =
        ClientConnection::new(cfg, sni).map_err(|e| format!("client_hello connection: {e}"))?;
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out)
            .map_err(|e| format!("client_hello write_tls: {e}"))?;
    }
    if out.len() < 40 {
        return Err(format!(
            "unexpected short ClientHello ({} bytes)",
            out.len()
        ));
    }
    Ok(out)
}
