use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned, version::TLS13,
};
use subtle::ConstantTimeEq;

pub const INVITATION_TTL: Duration = Duration::from_secs(300);
const SERVER_NAME: &str = "remote-desk.invalid";
const PROTOCOL: &[u8] = b"remote-desk/1";
const PIN_SIZE: usize = 32;
const TOKEN_SIZE: usize = 16;
const CODE_BYTES: usize = PIN_SIZE + TOKEN_SIZE;
const AUTHENTICATED: u8 = 1;

fn provider() -> Arc<CryptoProvider> {
    #[expect(
        deprecated,
        reason = "The Windows GNU build uses ring, which lacks post-quantum key exchange"
    )]
    Arc::new(crypto::ring::default_provider())
}

pub struct Invitation {
    connection: ServerConnection,
    credentials: [u8; CODE_BYTES],
    expires: Instant,
}

impl Invitation {
    pub fn new() -> Result<Self> {
        let identity = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])?;
        let cert = identity.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
        let mut credentials = [0; CODE_BYTES];
        credentials[..PIN_SIZE].copy_from_slice(digest(&SHA256, &cert).as_ref());
        SystemRandom::new()
            .fill(&mut credentials[PIN_SIZE..])
            .map_err(|_| anyhow::anyhow!("Could not generate an invitation token"))?;

        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())?;
        config.send_tls13_tickets = 0;
        config.alpn_protocols = vec![PROTOCOL.to_vec()];
        Ok(Self {
            connection: ServerConnection::new(Arc::new(config))?,
            credentials,
            expires: Instant::now() + INVITATION_TTL,
        })
    }

    pub fn code(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.credentials)
    }

    pub fn accept(self, tcp: TcpStream) -> Result<StreamOwned<ServerConnection, TcpStream>> {
        ensure!(Instant::now() < self.expires, "Invitation expired");
        let mut stream = StreamOwned::new(self.connection, tcp);
        let mut token = [0; TOKEN_SIZE];
        stream
            .read_exact(&mut token)
            .context("Client authentication failed")?;
        ensure!(Instant::now() < self.expires, "Invitation expired");
        ensure!(
            stream.conn.alpn_protocol() == Some(PROTOCOL)
                && bool::from(self.credentials[PIN_SIZE..].ct_eq(&token)),
            "Client sent an invalid invitation token"
        );
        stream.write_all(&[AUTHENTICATED])?;
        stream.flush()?;
        Ok(stream)
    }
}

pub fn connect(tcp: TcpStream, code: &str) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut credentials = [0; CODE_BYTES];
    let len = URL_SAFE_NO_PAD
        .decode_slice(code.trim(), &mut credentials)
        .context("Invalid invitation format")?;
    ensure!(len == CODE_BYTES, "Invalid invitation length");
    let builder =
        ClientConfig::builder_with_provider(provider()).with_protocol_versions(&[&TLS13])?;
    let verifier = PinnedServer {
        provider: builder.crypto_provider().clone(),
        pin: credentials[..PIN_SIZE].try_into()?,
    };
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![PROTOCOL.to_vec()];
    let connection = ClientConnection::new(Arc::new(config), SERVER_NAME.try_into()?)?;
    let mut stream = StreamOwned::new(connection, tcp);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .context("TLS handshake failed")?;
    ensure!(
        stream.conn.alpn_protocol() == Some(PROTOCOL),
        "Unsupported server protocol"
    );
    stream.write_all(&credentials[PIN_SIZE..])?;
    stream.flush()?;
    let mut status = [0];
    stream
        .read_exact(&mut status)
        .context("Server rejected the invitation")?;
    ensure!(status == [AUTHENTICATED], "Server rejected the invitation");
    Ok(stream)
}

#[derive(Debug)]
struct PinnedServer {
    provider: Arc<CryptoProvider>,
    pin: [u8; PIN_SIZE],
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() || digest(&SHA256, leaf).as_ref() != self.pin {
            return Err(Error::General(
                "Server certificate does not match the invitation".into(),
            ));
        }
        // Only the exact certificate pinned by the out-of-band invitation can anchor this session.
        let mut roots = RootCertStore::empty();
        roots.add(leaf.clone())?;
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|e| Error::General(e.to_string()))?
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 required".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn sockets() -> Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        for socket in [&client, &server] {
            socket.set_read_timeout(Some(Duration::from_secs(5)))?;
            socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        }
        Ok((server, client))
    }

    #[test]
    fn authenticated_tls13_carries_data_both_ways() -> Result<()> {
        let (server, client) = sockets()?;
        let invitation = Invitation::new()?;
        let code = invitation.code();
        let peer = thread::spawn(move || -> Result<()> {
            let mut stream = invitation.accept(server)?;
            let mut data = [0; 4];
            stream.read_exact(&mut data)?;
            assert_eq!(&data, b"ping");
            stream.write_all(b"pong")?;
            stream.flush()?;
            Ok(())
        });
        let mut stream = connect(client, &code)?;
        assert_eq!(
            stream.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        stream.write_all(b"ping")?;
        stream.flush()?;
        let mut data = [0; 4];
        stream.read_exact(&mut data)?;
        assert_eq!(&data, b"pong");
        peer.join().unwrap()
    }

    #[test]
    fn rejects_an_incorrect_pin_or_token_on_both_ends() -> Result<()> {
        for index in [0, PIN_SIZE] {
            let (server, client) = sockets()?;
            let invitation = Invitation::new()?;
            let mut modified = invitation.credentials;
            modified[index] ^= 1;
            let peer = thread::spawn(move || invitation.accept(server));
            let client_error = connect(client, &URL_SAFE_NO_PAD.encode(modified)).unwrap_err();
            let server_error = peer.join().unwrap().unwrap_err();
            if index == 0 {
                assert!(format!("{client_error:#}").contains("certificate does not match"));
            } else {
                assert!(
                    server_error
                        .to_string()
                        .contains("invalid invitation token")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_expired_and_truncated_invitations() -> Result<()> {
        let (server, client) = sockets()?;
        let mut invitation = Invitation::new()?;
        invitation.expires = Instant::now();
        let code = invitation.code();
        assert!(
            invitation
                .accept(server)
                .unwrap_err()
                .to_string()
                .contains("expired")
        );
        assert!(
            connect(client, &code[..60])
                .unwrap_err()
                .to_string()
                .contains("length")
        );
        Ok(())
    }
}
