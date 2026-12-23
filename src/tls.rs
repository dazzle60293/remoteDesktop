use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, ServerConfig, ServerConnection,
    SignatureScheme, StreamOwned, version::TLS13,
};

pub const INVITATION_TTL: Duration = Duration::from_secs(300);
const SERVER_NAME: &str = "remote-desk.invalid";
const PROTOCOL: &[u8] = b"remote-desk/1";
const HELLO: u8 = 1;
const AUTHENTICATED: u8 = 1;
const FINGERPRINT_BYTES: usize = 10;

/// Short certificate fingerprint both users compare aloud: five groups of four hex digits.
fn fingerprint_of(cert_hash: &[u8]) -> String {
    cert_hash[..FINGERPRINT_BYTES]
        .chunks(2)
        .map(|pair| format!("{:02X}{:02X}", pair[0], pair[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Two uniform 6-digit operands for the operator's challenge, by rejection sampling.
pub fn operands() -> Result<(u32, u32)> {
    const SPAN: u32 = 900_000;
    let random = SystemRandom::new();
    let draw = || -> Result<u32> {
        loop {
            let mut bytes = [0; 4];
            random
                .fill(&mut bytes)
                .map_err(|_| anyhow::anyhow!("Could not generate a challenge"))?;
            let value = u32::from_be_bytes(bytes);
            if value < u32::MAX / SPAN * SPAN {
                return Ok(100_000 + value % SPAN);
            }
        }
    };
    Ok((draw()?, draw()?))
}

fn provider() -> Arc<CryptoProvider> {
    #[expect(
        deprecated,
        reason = "The Windows GNU build uses ring, which lacks post-quantum key exchange"
    )]
    Arc::new(crypto::ring::default_provider())
}

pub struct Invitation {
    connection: ServerConnection,
    fingerprint: String,
    expires: Instant,
}

impl Invitation {
    pub fn new() -> Result<Self> {
        let identity = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])?;
        let cert = identity.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
        let fingerprint = fingerprint_of(digest(&SHA256, &cert).as_ref());
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())?;
        config.send_tls13_tickets = 0;
        config.alpn_protocols = vec![PROTOCOL.to_vec()];
        Ok(Self {
            connection: ServerConnection::new(Arc::new(config))?,
            fingerprint,
            expires: Instant::now() + INVITATION_TTL,
        })
    }

    /// Both users compare this out loud. It replaces the typed pin: a man in the middle
    /// would have to forge a certificate whose SHA-256 starts with these 80 bits.
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// Completes the TLS handshake. The client is authenticated later by the typed product.
    pub fn accept(self, tcp: TcpStream) -> Result<StreamOwned<ServerConnection, TcpStream>> {
        ensure!(Instant::now() < self.expires, "Invitation expired");
        let mut stream = StreamOwned::new(self.connection, tcp);
        let mut hello = [0];
        stream
            .read_exact(&mut hello)
            .context("TLS handshake failed")?;
        ensure!(Instant::now() < self.expires, "Invitation expired");
        ensure!(
            stream.conn.alpn_protocol() == Some(PROTOCOL) && hello == [HELLO],
            "Client used an unsupported protocol"
        );
        stream.write_all(&[AUTHENTICATED])?;
        stream.flush()?;
        Ok(stream)
    }
}

/// Returns the stream and the server certificate fingerprint to show the user.
pub fn connect(tcp: TcpStream) -> Result<(StreamOwned<ClientConnection, TcpStream>, String)> {
    let builder =
        ClientConfig::builder_with_provider(provider()).with_protocol_versions(&[&TLS13])?;
    let seen = Arc::new(Mutex::new(None));
    let verifier = SeenServer {
        provider: builder.crypto_provider().clone(),
        seen: seen.clone(),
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
    let fingerprint = seen
        .lock()
        .unwrap()
        .take()
        .context("Server sent no certificate")?;
    stream.write_all(&[HELLO])?;
    stream.flush()?;
    let mut status = [0];
    stream
        .read_exact(&mut status)
        .context("Server rejected the connection")?;
    ensure!(status == [AUTHENTICATED], "Server rejected the connection");
    Ok((stream, fingerprint))
}

/// Accepts any certificate, records its fingerprint, and still verifies the TLS 1.3 signature.
/// The users authenticate the server by comparing the fingerprint aloud.
#[derive(Debug)]
struct SeenServer {
    provider: Arc<CryptoProvider>,
    seen: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for SeenServer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::General("Unexpected certificate chain".into()));
        }
        *self.seen.lock().unwrap() = Some(fingerprint_of(digest(&SHA256, leaf).as_ref()));
        Ok(ServerCertVerified::assertion())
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
    fn tls13_carries_data_and_both_ends_see_the_same_fingerprint() -> Result<()> {
        let (server, client) = sockets()?;
        let invitation = Invitation::new()?;
        let shown = invitation.fingerprint();
        assert_eq!(shown.len(), 24);
        let peer = thread::spawn(move || -> Result<()> {
            let mut stream = invitation.accept(server)?;
            let mut data = [0; 4];
            stream.read_exact(&mut data)?;
            assert_eq!(&data, b"ping");
            stream.write_all(b"pong")?;
            stream.flush()?;
            Ok(())
        });
        let (mut stream, seen) = connect(client)?;
        assert_eq!(seen, shown);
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
    fn a_different_server_shows_a_different_fingerprint() -> Result<()> {
        let (server, client) = sockets()?;
        let impostor = Invitation::new()?;
        let genuine = Invitation::new()?.fingerprint();
        let peer = thread::spawn(move || impostor.accept(server).map(|_| ()));
        let (_stream, seen) = connect(client)?;
        peer.join().unwrap()?;
        assert_ne!(seen, genuine);
        Ok(())
    }

    #[test]
    fn operands_are_six_digits() -> Result<()> {
        for _ in 0..2000 {
            let (a, b) = operands()?;
            assert!((100_000..=999_999).contains(&a) && (100_000..=999_999).contains(&b));
        }
        Ok(())
    }

    #[test]
    fn rejects_expired_invitations() -> Result<()> {
        let (server, _client) = sockets()?;
        let mut invitation = Invitation::new()?;
        invitation.expires = Instant::now();
        assert!(
            invitation
                .accept(server)
                .unwrap_err()
                .to_string()
                .contains("expired")
        );
        Ok(())
    }
}
