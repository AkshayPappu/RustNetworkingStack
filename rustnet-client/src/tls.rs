//! TLS on top of an already connected byte stream.
//!
//! The TCP handshake is finished before this module runs. `rustls` then
//! agrees session keys and checks the certificate name. The stack still
//! carries opaque bytes.

use std::io::{self, Read, Write};
use std::sync::{Arc, Once};

use rustls::client::ClientConfig;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

static CRYPTO: Once = Once::new();

fn install_crypto() {
    CRYPTO.call_once(|| {
        let _ = rustls::crypto::CryptoProvider::install_default(oxitls_rustcrypto_provider::provider());
    });
}

pub fn default_client_config() -> io::Result<Arc<ClientConfig>> {
    install_crypto();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// A TCP connection whose reads and writes are TLS records.
pub struct TlsStream<S: Read + Write> {
    inner: StreamOwned<ClientConnection, S>,
}

impl<S: Read + Write> TlsStream<S> {
    pub fn get_mut(&mut self) -> &mut S {
        self.inner.get_mut()
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Drive a client handshake on `sock`. `config` supplies the trusted roots.
pub fn wrap_tls<S: Read + Write>(sock: S, server_name: &str, config: Arc<ClientConfig>) -> io::Result<TlsStream<S>> {
    install_crypto();
    let name = ServerName::try_from(server_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid server name"))?
        .to_owned();
    let conn = ClientConnection::new(config, name).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    Ok(TlsStream {
        inner: StreamOwned::new(conn, sock),
    })
}
