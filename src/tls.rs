use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use ring::digest::{SHA256, digest};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, ServerConfig, ServerConnection,
    SignatureScheme, StreamOwned, version::TLS13,
};
use subtle::ConstantTimeEq;

pub const INVITATION_TTL: Duration = Duration::from_secs(300);
const SERVER_NAME: &str = "remote-desk.invalid";
/// Bump whenever the bytes on the wire change, so mixed builds fail at the handshake
/// instead of mis-reading each other's frames ("Invalid tile order").
#[cfg(windows)]
pub const VERSION: u8 = 3;
const PROTOCOL: &[u8] = b"remote-desk/3";
const MISMATCH: &str =
    "TLS handshake failed. Both PCs must run the same RemoteDesk build (protocol 3)";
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

pub const OTP_PERIOD: Duration = Duration::from_secs(60);
pub type Secret = [u8; 32];

pub fn random_u64() -> Result<u64> {
    let mut bytes = [0; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("Could not generate a transfer id"))?;
    Ok(u64::from_le_bytes(bytes))
}

pub fn new_secret() -> Result<Secret> {
    let mut secret = [0; 32];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| anyhow::anyhow!("Could not generate a one-time-password secret"))?;
    Ok(secret)
}

/// The 4-byte (8 hex digit) one-time password for one-minute window `counter`: HMAC-SHA256 truncated.
pub fn otp(secret: &Secret, counter: u64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    u32::from_be_bytes(tag.as_ref()[..4].try_into().expect("4 bytes"))
}

/// Index of the current one-minute window since `start`.
pub fn window(start: Instant) -> u64 {
    start.elapsed().as_secs() / OTP_PERIOD.as_secs()
}

/// Seconds until the displayed password changes.
#[cfg(windows)]
pub fn seconds_left(start: Instant) -> u64 {
    OTP_PERIOD.as_secs() - start.elapsed().as_secs() % OTP_PERIOD.as_secs()
}

/// Two groups of four hex digits, e.g. `A1B2 C3D4`.
pub fn show(value: u32) -> String {
    let hex = format!("{value:08X}");
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("hex"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses what the user typed; spaces and dashes are ignored. Exactly 8 hex digits.
pub fn parse(text: &str) -> Result<u32> {
    let digits: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    ensure!(digits.len() == 8, "Enter all 8 hex digits");
    u32::from_str_radix(&digits, 16).context("Use only 0-9 and A-F")
}

/// True if `given` is the current password, or the previous one (clock boundary grace).
pub fn check(secret: &Secret, start: Instant, given: u32) -> bool {
    let now = window(start);
    let mut ok = given.to_be_bytes().ct_eq(&otp(secret, now).to_be_bytes());
    if now > 0 {
        ok |= given
            .to_be_bytes()
            .ct_eq(&otp(secret, now - 1).to_be_bytes());
    }
    bool::from(ok)
}

fn provider() -> Arc<CryptoProvider> {
    #[expect(
        deprecated,
        reason = "The Windows GNU build uses ring, which lacks post-quantum key exchange"
    )]
    Arc::new(crypto::ring::default_provider())
}

pub struct Invitation {
    config: Arc<ServerConfig>,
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
            config: Arc::new(config),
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
    pub fn accept(&self, tcp: TcpStream) -> Result<StreamOwned<ServerConnection, TcpStream>> {
        ensure!(Instant::now() < self.expires, "Invitation expired");
        let mut stream = StreamOwned::new(ServerConnection::new(self.config.clone())?, tcp);
        let mut hello = [0];
        stream.read_exact(&mut hello).context(MISMATCH)?;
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
        .context(MISMATCH)?;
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
    fn otp_is_deterministic_rotates_and_parses() -> Result<()> {
        let secret = new_secret()?;
        assert_eq!(otp(&secret, 7), otp(&secret, 7));
        assert_ne!(otp(&secret, 7), otp(&secret, 8));
        assert_ne!(otp(&secret, 7), otp(&new_secret()?, 7));
        let shown = show(0x00A1_B2C3);
        assert_eq!(shown, "00A1 B2C3");
        assert_eq!(parse(&shown.to_lowercase())?, 0x00A1_B2C3);
        assert_eq!(parse("00a1-b2c3")?, 0x00A1_B2C3);
        assert!(parse("00A1 B2").is_err() && parse("ZZZZ ZZZZ").is_err());
        Ok(())
    }

    #[test]
    fn check_accepts_current_and_previous_window_only() -> Result<()> {
        let secret = new_secret()?;
        let start = Instant::now();
        assert!(check(&secret, start, otp(&secret, 0)));
        assert!(!check(&secret, start, otp(&secret, 0) ^ 1));
        let later = start.checked_sub(Duration::from_secs(61)).unwrap();
        assert!(check(&secret, later, otp(&secret, 1)) && check(&secret, later, otp(&secret, 0)));
        let much_later = start.checked_sub(Duration::from_secs(185)).unwrap();
        assert!(
            check(&secret, much_later, otp(&secret, 3))
                && check(&secret, much_later, otp(&secret, 2))
        );
        assert!(!check(&secret, much_later, otp(&secret, 1)));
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
