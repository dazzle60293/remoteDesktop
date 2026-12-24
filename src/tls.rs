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
/// Both PCs must run exactly this version. It is exchanged right after the TLS handshake.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Bump whenever the bytes on the wire change, so mixed builds fail at the handshake
/// instead of mis-reading each other's frames ("Invalid tile order").
const PROTOCOL: &[u8] = b"remote-desk/7";
const MISMATCH: &str =
    "TLS handshake failed. Both PCs must run the same RemoteDesk version (this one is";
const VERSION_MISMATCH: u8 = 2;

fn mismatch() -> String {
    format!("{MISMATCH} {APP_VERSION})")
}

/// The two PCs run different RemoteDesk versions.
#[derive(Debug)]
pub struct VersionMismatch {
    pub theirs: String,
    pub ours: String,
}

impl std::fmt::Display for VersionMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "version mismatch: the other PC runs RemoteDesk {}, this PC runs {}. Install the same version on both PCs",
            self.theirs, self.ours
        )
    }
}

impl std::error::Error for VersionMismatch {}

fn write_version(w: &mut impl Write, version: &str) -> Result<()> {
    ensure!(version.len() <= 32, "Version string too long");
    w.write_all(&[version.len() as u8])?;
    w.write_all(version.as_bytes())?;
    Ok(())
}

fn read_version(r: &mut impl Read) -> Result<String> {
    let mut len = [0];
    r.read_exact(&mut len)?;
    ensure!(len[0] <= 32, "Version string too long");
    let mut bytes = vec![0; usize::from(len[0])];
    r.read_exact(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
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

/// Proof of an approved session, kept in memory by both ends so a dropped link can resume
/// without a new password. It only ever travels inside the authenticated TLS channel.
pub type Token = [u8; 16];

pub fn new_token() -> Result<Token> {
    let mut token = [0; 16];
    SystemRandom::new()
        .fill(&mut token)
        .map_err(|_| anyhow::anyhow!("Could not generate a resume token"))?;
    Ok(token)
}

/// Constant-time comparison.
pub fn same_token(a: &Token, b: &Token) -> bool {
    a.ct_eq(b).into()
}

pub fn new_secret() -> Result<Secret> {
    let mut secret = [0; 32];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| anyhow::anyhow!("Could not generate a one-time-password secret"))?;
    Ok(secret)
}

/// The 2-byte (4 hex digit) one-time password for one-minute window `counter`.
/// It is short on purpose: the operator allows only three wrong tries and regenerates it
/// after each one.
pub fn otp(secret: &Secret, counter: u64) -> u16 {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    u16::from_be_bytes(tag.as_ref()[..2].try_into().expect("2 bytes"))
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

/// Four hex digits, e.g. `A1B2`.
pub fn show(value: u16) -> String {
    format!("{value:04X}")
}

/// Parses what the user typed; spaces and dashes are ignored. Exactly 4 hex digits.
pub fn parse(text: &str) -> Result<u16> {
    let digits: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    ensure!(digits.len() == 4, "Enter all 4 hex digits");
    u16::from_str_radix(&digits, 16).context("Use only 0-9 and A-F")
}

/// True if `given` is the current password, or the previous one (clock boundary grace).
pub fn check(secret: &Secret, start: Instant, given: u16) -> bool {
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
        self.accept_as(tcp, APP_VERSION)
    }

    fn accept_as(
        &self,
        tcp: TcpStream,
        version: &str,
    ) -> Result<StreamOwned<ServerConnection, TcpStream>> {
        ensure!(Instant::now() < self.expires, "Invitation expired");
        let mut stream = StreamOwned::new(ServerConnection::new(self.config.clone())?, tcp);
        let mut hello = [0];
        stream.read_exact(&mut hello).context(mismatch())?;
        ensure!(Instant::now() < self.expires, "Invitation expired");
        ensure!(
            stream.conn.alpn_protocol() == Some(PROTOCOL) && hello == [HELLO],
            "Client used an unsupported protocol"
        );
        let theirs = read_version(&mut stream).context(mismatch())?;
        if theirs != version {
            stream.write_all(&[VERSION_MISMATCH])?;
            write_version(&mut stream, version)?;
            stream.flush()?;
            return Err(VersionMismatch {
                theirs,
                ours: version.to_owned(),
            }
            .into());
        }
        stream.write_all(&[AUTHENTICATED])?;
        stream.flush()?;
        Ok(stream)
    }
}

/// Returns the stream and the server certificate fingerprint to show the user.
pub fn connect(tcp: TcpStream) -> Result<(StreamOwned<ClientConnection, TcpStream>, String)> {
    connect_as(tcp, APP_VERSION)
}

fn connect_as(
    tcp: TcpStream,
    version: &str,
) -> Result<(StreamOwned<ClientConnection, TcpStream>, String)> {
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
        .context(mismatch())?;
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
    write_version(&mut stream, version)?;
    stream.flush()?;
    let mut status = [0];
    stream
        .read_exact(&mut status)
        .context("Server rejected the connection")?;
    if status == [VERSION_MISMATCH] {
        let theirs = read_version(&mut stream)?;
        return Err(VersionMismatch {
            theirs,
            ours: version.to_owned(),
        }
        .into());
    }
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
    fn different_versions_are_refused_by_both_ends_with_both_numbers() -> Result<()> {
        let (server, client) = sockets()?;
        let invitation = Invitation::new()?;
        let peer = thread::spawn(move || invitation.accept_as(server, "0.3.0").map(|_| ()));
        let client_error = connect_as(client, "0.2.0").map(|_| ()).unwrap_err();
        let server_error = peer.join().unwrap().unwrap_err();
        let on_client = client_error
            .downcast_ref::<VersionMismatch>()
            .expect("typed");
        assert_eq!(
            (on_client.theirs.as_str(), on_client.ours.as_str()),
            ("0.3.0", "0.2.0")
        );
        let on_server = server_error
            .downcast_ref::<VersionMismatch>()
            .expect("typed");
        assert_eq!(
            (on_server.theirs.as_str(), on_server.ours.as_str()),
            ("0.2.0", "0.3.0")
        );
        assert!(format!("{client_error:#}").contains("0.3.0"));
        Ok(())
    }

    #[test]
    fn matching_versions_pass() -> Result<()> {
        let (server, client) = sockets()?;
        let invitation = Invitation::new()?;
        let peer = thread::spawn(move || invitation.accept_as(server, "0.3.0").map(|_| ()));
        connect_as(client, "0.3.0")?;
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
        // Fixed secrets: only 16 bits, so random ones would collide now and then.
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(otp(&a, 7), otp(&a, 7));
        let distinct = (0..8).filter(|c| otp(&a, *c) != otp(&a, c + 1)).count();
        assert!(
            distinct >= 6,
            "consecutive windows should almost always differ"
        );
        assert!((0..8).any(|c| otp(&a, c) != otp(&b, c)));
        assert_eq!(show(0x00A1), "00A1");
        assert_eq!(show(0xA1B2), "A1B2");
        assert_eq!(parse("a1b2")?, 0xA1B2);
        assert_eq!(parse("A1 b2")?, 0xA1B2);
        assert_eq!(parse("00a1")?, 0x00A1);
        assert!(parse("A1B").is_err() && parse("A1B2C").is_err() && parse("ZZZZ").is_err());
        Ok(())
    }

    #[test]
    fn check_accepts_current_and_previous_window_only() -> Result<()> {
        let secret = [3u8; 32];
        // Windows 0..=4 of this secret must be pairwise distinct for the test to mean anything.
        let values: Vec<u16> = (0..5).map(|c| otp(&secret, c)).collect();
        let mut sorted = values.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 5, "pick another fixed secret: {values:?}");
        let start = Instant::now();
        assert!(check(&secret, start, values[0]));
        assert!(!check(&secret, start, values[0] ^ 1));
        let later = start.checked_sub(Duration::from_secs(61)).unwrap();
        assert!(check(&secret, later, values[1]) && check(&secret, later, values[0]));
        let much_later = start.checked_sub(Duration::from_secs(185)).unwrap();
        assert!(check(&secret, much_later, values[3]) && check(&secret, much_later, values[2]));
        assert!(!check(&secret, much_later, values[1]));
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
