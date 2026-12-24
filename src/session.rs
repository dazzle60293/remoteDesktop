use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{BufWriter, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::clip::{self, Clip, Inbox, Outbox};
use crate::protocol::{self, Decoder, Encoder, Input, Monitor, Patch};
use crate::tls::{self, Invitation};
use anyhow::{Context, Result, bail, ensure};
use rustls::{ServerConnection, StreamOwned};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DECISION_TIMEOUT: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_PERIOD: Duration = Duration::from_millis(16);
/// While the sharing PC is locked there is nothing to capture; poll gently.
const LOCKED_PERIOD: Duration = Duration::from_millis(250);
/// A lock that lasts longer than this ends the session.
const LOCK_LIMIT: Duration = Duration::from_secs(30 * 60);
const ACCEPT: u8 = 1;
const PASS_OK: u8 = 1;
const PASS_BAD: u8 = 0;
const FAILURES: u8 = 3;

pub enum Notice {
    /// Operator only: the window derives the rotating password from `secret` and `start`.
    Listening {
        address: SocketAddr,
        fingerprint: String,
        secret: tls::Secret,
        start: Instant,
    },
    /// Operator only: a connection was refused (wrong password or protocol).
    Failed(String),
    /// Operator only: the password was regenerated after a failed attempt.
    Regenerated {
        secret: tls::Secret,
        start: Instant,
    },
    Peer(SocketAddr),
    RequestControl,
    /// Sharing PC: about to share; carries the operator certificate fingerprint.
    RequestShare(String),
    Sharing,
    Viewing(Vec<Monitor>),
    /// Operator only: the sharing PC locked (true) or was unlocked (false).
    Locked(bool),
    Image(Patch),
    Text(String),
    /// The peer copied text and clipboard sync is on.
    ClipText(String),
    /// Progress, completion or failure of a file transfer, in words.
    ClipStatus(String),
    /// Received files are complete in `folder`.
    ClipSaved {
        count: usize,
        folder: PathBuf,
    },
    Ended(String),
}

pub enum Action {
    Approve,
    Input(Vec<Input>),
    Text(String),
    /// New clipboard text to send to the peer.
    ClipText(String),
    /// Files or folders to send to the peer.
    SendFiles(Vec<PathBuf>),
}

#[derive(Clone)]
pub struct Cancel {
    stopped: Arc<AtomicBool>,
    socket: Arc<Mutex<Option<TcpStream>>>,
}

impl Cancel {
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(socket) = self.socket.lock().unwrap().take()
            && let Err(e) = socket.shutdown(Shutdown::Both)
            && e.kind() != std::io::ErrorKind::NotConnected
        {
            eprintln!("Socket shutdown failed: {e}");
        }
    }

    fn check(&self) -> Result<()> {
        ensure!(!self.stopped.load(Ordering::Acquire), "Session stopped");
        Ok(())
    }
}

struct Finish {
    thread: Option<thread::JoinHandle<()>>,
    approved: Cell<bool>,
}

impl Drop for Finish {
    fn drop(&mut self) {
        if self.approved.get()
            && let Some(worker) = self.thread.take()
            && worker.join().is_err()
        {
            eprintln!("Session worker panicked");
        }
    }
}

pub struct Session {
    pub notices: Receiver<Notice>,
    actions: SyncSender<Action>,
    pub cancel: Cancel,
    // Disconnect both channels before waiting for the worker to release held keys.
    finish: Finish,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel.stop();
    }
}

impl Session {
    pub fn send(&self, action: Action) -> Result<()> {
        self.cancel.check()?;
        if matches!(action, Action::Approve) {
            self.finish.approved.set(true);
        }
        self.actions
            .try_send(action)
            .map_err(|e| anyhow::anyhow!("Session cannot process updates: {e}"))
    }

    pub fn listen(ctx: egui::Context, address: SocketAddr, root: PathBuf) -> Result<Self> {
        Self::spawn(ctx, root, move |worker| worker.listen(address))
    }

    pub fn share(
        ctx: egui::Context,
        host: String,
        port: u16,
        password: u16,
        root: PathBuf,
        desktop: impl Desktop + Send + 'static,
    ) -> Result<Self> {
        Self::spawn(ctx, root, move |worker| {
            let addresses = (host.as_str(), port)
                .to_socket_addrs()
                .context("Cannot resolve server address")?;
            let mut last = None;
            for address in addresses.filter(SocketAddr::is_ipv4) {
                worker.cancel.check()?;
                match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                    Ok(tcp) => return worker.share(tcp, password, desktop),
                    Err(error) => last = Some(error),
                }
            }
            Err(last.context("No IPv4 address for server")?)
                .context("Cannot reach server. Check address, port, routing and firewall rules")
        })
    }

    fn spawn(
        ctx: egui::Context,
        root: PathBuf,
        run: impl FnOnce(&Worker) -> Result<()> + Send + 'static,
    ) -> Result<Self> {
        let (tx, notices) = mpsc::sync_channel(40);
        let (actions, rx) = mpsc::sync_channel(128);
        let cancel = Cancel {
            stopped: Arc::new(AtomicBool::new(false)),
            socket: Arc::new(Mutex::new(None)),
        };
        let worker = Worker {
            notices: tx,
            actions: rx,
            cancel: cancel.clone(),
            ctx,
            clip: RefCell::new(ClipState::new(root)),
        };
        let thread = thread::Builder::new()
            .name("desktop-session".into())
            .spawn(move || {
                let outcome = run(&worker);
                worker.cancel.stop();
                let message = match outcome {
                    Err(e) => format!("{e:#}"),
                    Ok(()) => "Session finished".to_owned(),
                };
                if worker.notices.send(Notice::Ended(message)).is_ok() {
                    worker.ctx.request_repaint();
                }
            })?;
        Ok(Self {
            notices,
            actions,
            cancel,
            finish: Finish {
                thread: Some(thread),
                approved: Cell::new(false),
            },
        })
    }
}

pub trait Desktop {
    fn layout(&self) -> Result<Vec<Monitor>>;
    fn capture(&self, m: &Monitor) -> Result<Vec<u8>>;
    fn input(&mut self, event: &Input, monitors: &[Monitor]) -> Result<()>;
    fn release(&mut self) -> Result<()>;
    /// True while Windows shows the lock or sign-in screen: nothing can be captured or controlled.
    fn locked(&self) -> bool;
}

#[cfg(windows)]
impl Desktop for crate::desktop::Controls {
    fn layout(&self) -> Result<Vec<Monitor>> {
        crate::desktop::session_available()?;
        crate::desktop::monitors()
    }
    fn capture(&self, m: &Monitor) -> Result<Vec<u8>> {
        crate::desktop::capture(m)
    }
    fn input(&mut self, event: &Input, monitors: &[Monitor]) -> Result<()> {
        self.apply(event, monitors)
    }
    fn release(&mut self) -> Result<()> {
        self.release()
    }
    fn locked(&self) -> bool {
        crate::desktop::session_available().is_err()
    }
}

struct ClipState {
    outbox: Option<Outbox>,
    inbox: Inbox,
    queue: VecDeque<Clip>,
    text: Option<String>,
    decile: u64,
}

impl ClipState {
    fn new(root: PathBuf) -> Self {
        Self {
            outbox: None,
            inbox: Inbox::new(root),
            queue: VecDeque::new(),
            text: None,
            decile: 0,
        }
    }
}

struct Worker {
    notices: SyncSender<Notice>,
    actions: Receiver<Action>,
    cancel: Cancel,
    ctx: egui::Context,
    clip: RefCell<ClipState>,
}

/// Appends frame timings to `%TEMP%\\RemoteDesk-perf.log` on the sharing PC.
fn perf_log(line: &str) {
    if cfg!(test) {
        return;
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(std::env::temp_dir().join("RemoteDesk-perf.log"))
    {
        let _ = writeln!(file, "{line}");
    }
}

#[derive(Debug)]
struct WrongPassword(SocketAddr);

impl std::fmt::Display for WrongPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wrong or expired password from {}", self.0)
    }
}

impl std::error::Error for WrongPassword {}

/// `YYYY-MM-DDTHH:MM:SSZ` from Unix seconds (proleptic Gregorian, UTC).
fn utc(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Appends a line to `%TEMP%\\RemoteDesk-auth.log`. Never records the password itself.
fn auth_log(event: &str) {
    if cfg!(test) {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(std::env::temp_dir().join("RemoteDesk-auth.log"))
    {
        let _ = writeln!(file, "{} {event}", utc(now));
    }
}

fn timeout(tcp: &TcpStream, timeout: Duration) -> Result<()> {
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    Ok(())
}

impl Worker {
    fn notify(&self, notice: Notice) -> Result<()> {
        self.cancel.check()?;
        self.notices
            .send(notice)
            .map_err(|_| anyhow::anyhow!("Window closed"))?;
        self.ctx.request_repaint();
        Ok(())
    }

    fn prepare(&self, tcp: &TcpStream, announce: bool) -> Result<()> {
        {
            let mut socket = self.cancel.socket.lock().unwrap();
            self.cancel.check()?;
            *socket = Some(tcp.try_clone()?);
        }
        tcp.set_nodelay(true)?;
        timeout(tcp, CONNECT_TIMEOUT)?;
        if announce {
            self.notify(Notice::Peer(tcp.peer_addr()?))?;
        }
        Ok(())
    }

    fn approve(&self, notice: Notice) -> Result<()> {
        self.notify(notice)?;
        let decision = self
            .actions
            .recv_timeout(DECISION_TIMEOUT)
            .context("Session approval ended or timed out")?;
        ensure!(
            matches!(decision, Action::Approve),
            "Expected local approval"
        );
        self.cancel.check()
    }

    /// TLS handshake, then the one-time password. Any failure leaves the listener open.
    fn authenticate(
        &self,
        tcp: TcpStream,
        invite: &Invitation,
        secret: &tls::Secret,
        start: Instant,
    ) -> Result<StreamOwned<ServerConnection, TcpStream>> {
        // Winsock inherits nonblocking mode from the listener. TLS uses blocking I/O.
        tcp.set_nonblocking(false)?;
        self.prepare(&tcp, false)?;
        let peer = tcp.peer_addr()?;
        let mut stream = invite.accept(tcp)?;
        let mut given = [0u8; 2];
        stream
            .read_exact(&mut given)
            .context("No password received")?;
        if !tls::check(secret, start, u16::from_be_bytes(given)) {
            if stream.write_all(&[PASS_BAD]).is_ok() {
                stream.flush().ok();
            }
            return Err(WrongPassword(peer).into());
        }
        stream.write_all(&[PASS_OK])?;
        stream.flush()?;
        self.notify(Notice::Peer(peer))?;
        Ok(stream)
    }

    fn listen(&self, address: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(address).context("Cannot listen on this TCP port")?;
        listener.set_nonblocking(true)?;
        let invite = Invitation::new()?;
        let mut secret = tls::new_secret()?;
        let mut start = Instant::now();
        let expires = start + tls::INVITATION_TTL;
        self.notify(Notice::Listening {
            address: listener.local_addr()?,
            fingerprint: invite.fingerprint(),
            secret,
            start,
        })?;
        let mut failures = 0;
        let mut stream = loop {
            let tcp = loop {
                self.cancel.check()?;
                ensure!(
                    Instant::now() < expires,
                    "Invitation expired. Create a new invitation."
                );
                match listener.accept() {
                    Ok((tcp, _)) => break tcp,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(35))
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            match self.authenticate(tcp, &invite, &secret, start) {
                Ok(stream) => break stream,
                Err(e) => {
                    self.cancel.check()?;
                    auth_log(&format!("refused: {e:#}"));
                    if e.downcast_ref::<tls::VersionMismatch>().is_some() {
                        // Not a guess: a build mix-up. Keep the invitation and the password.
                        self.notify(Notice::Failed(format!("Refused a connection: {e:#}.")))?;
                        continue;
                    }
                    failures += 1;
                    let wrong = e.downcast_ref::<WrongPassword>().is_some();
                    if wrong {
                        // A guess was made, so the old password is burned.
                        secret = tls::new_secret()?;
                        start = Instant::now();
                    }
                    ensure!(
                        failures < FAILURES,
                        "Too many failed connections. Create a new invitation."
                    );
                    self.notify(Notice::Failed(format!(
                        "Refused a connection: {e:#}. {} tries left.{}",
                        FAILURES - failures,
                        if wrong {
                            " A new password was generated."
                        } else {
                            ""
                        }
                    )))?;
                    if wrong {
                        self.notify(Notice::Regenerated { secret, start })?;
                    }
                }
            }
        };
        drop(listener);
        self.approve(Notice::RequestControl)?;
        timeout(&stream.sock, DECISION_TIMEOUT + CONNECT_TIMEOUT)?;
        stream.write_all(&[ACCEPT])?;
        stream.flush()?;
        let monitors =
            protocol::read_layout(&mut stream).context("Sharing PC did not grant access")?;
        timeout(&stream.sock, IO_TIMEOUT)?;
        let mut decoder = Decoder::new(&monitors);
        self.notify(Notice::Viewing(monitors))?;
        let mut was_locked = false;
        loop {
            self.cancel.check()?;
            let (events, text, clip) = self.outgoing()?;
            let mut request = Vec::with_capacity(events.len() * 8 + text.len() + 4);
            protocol::write_input(&mut request, &events)?;
            protocol::write_text(&mut request, &text)?;
            clip::write_clip(&mut request, clip.as_ref())?;
            stream.write_all(&request)?;
            stream.flush()?;
            self.receive_text(&mut stream)?;
            self.receive_clip(&mut stream)?;
            let mut flag = [0u8];
            stream.read_exact(&mut flag)?;
            ensure!(flag[0] <= 1, "Invalid lock state");
            let locked = flag[0] == 1;
            if locked != was_locked {
                was_locked = locked;
                self.notify(Notice::Locked(locked))?;
            }
            if !locked {
                decoder.frame(&mut stream, |patch| self.notify(Notice::Image(patch)))?;
            }
        }
    }

    fn share(&self, tcp: TcpStream, password: u16, mut desktop: impl Desktop) -> Result<()> {
        self.prepare(&tcp, true)?;
        let (mut stream, fingerprint) = tls::connect(tcp)?;
        stream.write_all(&password.to_be_bytes())?;
        stream.flush()?;
        timeout(&stream.sock, IO_TIMEOUT)?;
        let mut status = [0];
        stream
            .read_exact(&mut status)
            .context("Operator closed the connection")?;
        ensure!(
            status == [PASS_OK],
            "Wrong or expired password. Ask the operator for the current one."
        );
        timeout(&stream.sock, DECISION_TIMEOUT + CONNECT_TIMEOUT)?;
        let mut response = [0u8];
        stream
            .read_exact(&mut response)
            .context("Operator did not accept")?;
        ensure!(response == [ACCEPT], "Access denied");
        let monitors = desktop.layout()?;
        protocol::check_layout(&monitors)?;
        self.approve(Notice::RequestShare(fingerprint))?;
        timeout(&stream.sock, IO_TIMEOUT)?;
        self.notify(Notice::Sharing)?;
        protocol::write_layout(&mut stream, &monitors)?;
        let result = self.stream(&mut stream, &mut desktop, &monitors);
        desktop
            .release()
            .context("Failed to release remote input")?;
        result
    }

    fn stream(
        &self,
        stream: &mut (impl Read + Write),
        desktop: &mut impl Desktop,
        monitors: &[Monitor],
    ) -> Result<()> {
        let mut encoder = Encoder::new(monitors);
        let mut locked_since: Option<Instant> = None;
        loop {
            self.cancel.check()?;
            let events = protocol::read_input(stream, monitors)?;
            self.receive_text(stream)?;
            self.receive_clip(stream)?;
            let start = Instant::now();
            // A lock can strike between any two calls, so a failure while locked means "paused".
            let mut locked = desktop.locked();
            if !locked {
                match desktop.layout() {
                    Ok(now) => ensure!(
                        now == monitors,
                        "Display layout changed. Reconnect to approve the new displays."
                    ),
                    Err(e) if !desktop.locked() => return Err(e),
                    Err(_) => locked = true,
                }
            }
            if !locked {
                for event in &events {
                    self.cancel.check()?;
                    match desktop.input(event, monitors) {
                        Err(e) if !desktop.locked() => return Err(e),
                        Err(_) => {
                            locked = true;
                            break;
                        }
                        Ok(()) => {}
                    }
                }
            }
            let (events, text, clip) = self.outgoing()?;
            ensure!(events.is_empty(), "Only the operator can send input");
            // Encode into memory first so a lock during capture cannot leave half a frame on the wire.
            let mut frame = Vec::new();
            if !locked {
                let sent = encoder.frame(&mut frame, monitors, |m| {
                    self.cancel.check()?;
                    desktop.capture(m)
                });
                match sent {
                    Err(e) if !desktop.locked() => return Err(e),
                    Err(_) => {
                        frame.clear();
                        locked = true;
                    }
                    Ok(()) => {}
                }
            }
            if locked {
                let since = *locked_since.get_or_insert_with(|| {
                    // The picture will have changed by the time the user returns.
                    encoder.refresh();
                    Instant::now()
                });
                ensure!(
                    since.elapsed() < LOCK_LIMIT,
                    "The sharing PC stayed locked too long. Share again after unlocking."
                );
            } else if locked_since.take().is_some()
                && let Err(error) = desktop.release()
            {
                eprintln!("Could not release remote input after unlock: {error:#}");
            }
            {
                let mut writer = BufWriter::with_capacity(64 * 1024, &mut *stream);
                protocol::write_text(&mut writer, &text)?;
                clip::write_clip(&mut writer, clip.as_ref())?;
                writer.write_all(&[u8::from(locked)])?;
                writer.write_all(&frame)?;
                writer.flush()?;
            }
            if let Some(line) = encoder.stats.report() {
                perf_log(&line);
            }
            let period = if locked { LOCKED_PERIOD } else { MIN_PERIOD };
            thread::sleep(period.saturating_sub(start.elapsed()));
        }
    }

    fn receive_text(&self, r: &mut impl Read) -> Result<()> {
        let text = protocol::read_text(r)?;
        if !text.is_empty() {
            self.notify(Notice::Text(text))?;
        }
        Ok(())
    }

    fn status(&self, text: impl Into<String>) -> Result<()> {
        self.notify(Notice::ClipStatus(text.into()))
    }

    fn start_send(&self, paths: &[PathBuf]) -> Result<()> {
        let id = tls::random_u64()?;
        match Outbox::new(id, paths) {
            Ok(outbox) => {
                let message = format!(
                    "Sending {} file(s), {}…",
                    outbox.count(),
                    clip::human(outbox.total())
                );
                {
                    let mut state = self.clip.borrow_mut();
                    if let Some(old) = state.outbox.replace(outbox) {
                        state.queue.push_back(Clip::Cancel { id: old.id() });
                    }
                    state.decile = 0;
                }
                self.status(message)
            }
            Err(e) => self.status(format!("Cannot send: {e:#}")),
        }
    }

    /// At most one clipboard message per frame: queued replies, then text, then file data.
    fn next_clip(&self) -> Result<Option<Clip>> {
        let mut state = self.clip.borrow_mut();
        if let Some(queued) = state.queue.pop_front() {
            return Ok(Some(queued));
        }
        if let Some(text) = state.text.take() {
            return Ok(Some(Clip::Text(text)));
        }
        let Some(mut outbox) = state.outbox.take() else {
            return Ok(None);
        };
        let id = outbox.id();
        match outbox.next() {
            Ok(Some(clip)) => {
                let percent = outbox.sent() * 100 / outbox.total().max(1);
                let count = outbox.count();
                let progressed = percent / 10 > state.decile;
                state.decile = state.decile.max(percent / 10);
                state.outbox = Some(outbox);
                drop(state);
                if progressed {
                    self.status(format!("Sending {count} file(s): {percent}%"))?;
                }
                Ok(Some(clip))
            }
            Ok(None) => {
                let count = outbox.count();
                drop(state);
                self.status(format!("Sent {count} file(s)"))?;
                Ok(None)
            }
            Err(e) => {
                drop(state);
                self.status(format!("Send failed: {e:#}"))?;
                Ok(Some(Clip::Cancel { id }))
            }
        }
    }

    fn receive_clip(&self, r: &mut impl Read) -> Result<()> {
        let Some(message) = clip::read_clip(r)? else {
            return Ok(());
        };
        let id = match &message {
            Clip::Text(text) => return self.notify(Notice::ClipText(text.clone())),
            Clip::Begin { id, .. } | Clip::Chunk { id, .. } | Clip::Cancel { id } => *id,
        };
        let outcome = self.clip.borrow_mut().inbox.handle(message);
        match outcome {
            Ok(Some(clip::Event::Started { count, total })) => self.status(format!(
                "Receiving {count} file(s), {}…",
                clip::human(total)
            )),
            Ok(Some(clip::Event::Progress { done, total })) => {
                self.status(format!("Receiving: {}%", done * 100 / total.max(1)))
            }
            Ok(Some(clip::Event::Finished { count, root })) => self.notify(Notice::ClipSaved {
                count,
                folder: root,
            }),
            Ok(Some(clip::Event::Cancelled)) => {
                self.status("The other side cancelled the transfer")
            }
            Ok(None) => Ok(()),
            Err(e) => {
                let mut state = self.clip.borrow_mut();
                state.inbox.abort();
                state.queue.push_back(Clip::Cancel { id });
                drop(state);
                self.status(format!("Receive failed: {e:#}"))
            }
        }
    }

    fn outgoing(&self) -> Result<(Vec<Input>, String, Option<Clip>)> {
        let mut events = Vec::new();
        let mut text = String::new();
        while let Ok(action) = self.actions.try_recv() {
            match action {
                Action::Approve => bail!("Unexpected approval"),
                Action::ClipText(text) => {
                    if text.len() <= clip::MAX_CLIP_TEXT && !text.contains('\0') {
                        self.clip.borrow_mut().text = Some(text);
                    }
                }
                Action::SendFiles(paths) => self.start_send(&paths)?,
                Action::Input(batch) => {
                    for e in batch {
                        if matches!(
                            (&e, events.last()),
                            (Input::Move { .. }, Some(Input::Move { .. }))
                        ) {
                            events.pop();
                        }
                        ensure!(
                            events.len() < protocol::MAX_EVENTS,
                            "Input backlog. Reconnect to continue."
                        );
                        events.push(e);
                    }
                }
                Action::Text(message) => {
                    text = message;
                    break;
                }
            }
        }
        Ok((events, text, self.next_clip()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicUsize;
    const LEFT: Monitor = Monitor {
        x: -16,
        y: 0,
        width: 16,
        height: 10,
    };
    const RIGHT: Monitor = Monitor {
        x: 0,
        y: 0,
        width: 32,
        height: 24,
    };

    #[derive(Clone, Default)]
    struct FakeDesktop {
        captures: Arc<AtomicUsize>,
        events: Arc<Mutex<Vec<Input>>>,
        released: Arc<AtomicBool>,
        changed: Arc<AtomicBool>,
        locked: Arc<AtomicBool>,
    }

    impl Desktop for FakeDesktop {
        fn layout(&self) -> Result<Vec<Monitor>> {
            if self.changed.load(Ordering::SeqCst) {
                Ok(vec![RIGHT])
            } else {
                Ok(vec![LEFT, RIGHT])
            }
        }
        fn locked(&self) -> bool {
            self.locked.load(Ordering::SeqCst)
        }
        fn capture(&self, m: &Monitor) -> Result<Vec<u8>> {
            self.captures.fetch_add(1, Ordering::SeqCst);
            Ok(vec![100; (m.width * m.height * 3) as usize])
        }
        fn input(&mut self, event: &Input, _: &[Monitor]) -> Result<()> {
            self.events.lock().unwrap().push(*event);
            Ok(())
        }
        fn release(&mut self) -> Result<()> {
            self.released.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn next(s: &Session) -> Result<Notice> {
        Ok(s.notices.recv_timeout(Duration::from_secs(4))?)
    }
    fn scratch(label: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        std::env::temp_dir().join(format!(
            "remote-desk-session-{}-{}-{label}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ))
    }

    struct Invite {
        operator: Session,
        address: SocketAddr,
        fingerprint: String,
        secret: tls::Secret,
        start: Instant,
    }

    impl Invite {
        fn new(root: PathBuf) -> Result<Self> {
            let operator = Session::listen(egui::Context::default(), "127.0.0.1:0".parse()?, root)?;
            let Notice::Listening {
                address,
                fingerprint,
                secret,
                start,
            } = next(&operator)?
            else {
                bail!("Missing invitation")
            };
            Ok(Self {
                operator,
                address,
                fingerprint,
                secret,
                start,
            })
        }

        fn password(&self) -> u16 {
            tls::otp(&self.secret, tls::window(self.start))
        }

        fn join(&self, password: u16, client: &FakeDesktop, root: PathBuf) -> Result<Session> {
            Session::share(
                egui::Context::default(),
                self.address.ip().to_string(),
                self.address.port(),
                password,
                root,
                client.clone(),
            )
        }
    }

    fn pair(client: FakeDesktop) -> Result<(Session, Session)> {
        pair_in(client, scratch("operator"), scratch("sharing"))
    }

    fn pair_in(
        client: FakeDesktop,
        operator: PathBuf,
        sharing: PathBuf,
    ) -> Result<(Session, Session)> {
        let invite = Invite::new(operator)?;
        let user = invite.join(invite.password(), &client, sharing)?;
        let Notice::Peer(operator_address) = next(&user)? else {
            bail!("Missing server address")
        };
        assert_eq!(operator_address, invite.address);
        assert!(matches!(next(&invite.operator)?, Notice::Peer(_)));
        match next(&invite.operator)? {
            Notice::RequestControl => {}
            Notice::Ended(message) => bail!("Operator authentication failed: {message}"),
            _ => bail!("No control request"),
        }
        assert_eq!(client.captures.load(Ordering::SeqCst), 0);
        invite.operator.send(Action::Approve)?;
        let Notice::RequestShare(seen) = next(&user)? else {
            bail!("Missing approval step")
        };
        assert_eq!(seen, invite.fingerprint);
        assert_eq!(client.captures.load(Ordering::SeqCst), 0);
        Ok((invite.operator, user))
    }

    #[test]
    fn wrong_password_is_refused_but_the_invitation_survives() -> Result<()> {
        let client = FakeDesktop::default();
        let invite = Invite::new(scratch("operator"))?;
        let bad = invite.join(invite.password() ^ 1, &client, scratch("sharing"))?;
        assert!(matches!(next(&bad)?, Notice::Peer(_)));
        let Notice::Ended(reason) = next(&bad)? else {
            bail!("Wrong password was accepted")
        };
        assert!(reason.contains("Wrong or expired password"));
        let Notice::Failed(message) = next(&invite.operator)? else {
            bail!("Operator did not report the refusal")
        };
        assert!(message.contains("2 tries left") && message.contains("new password"));
        let Notice::Regenerated { secret, start } = next(&invite.operator)? else {
            bail!("Password was not regenerated")
        };
        assert_ne!(secret, invite.secret);
        let fresh = tls::otp(&secret, tls::window(start));
        let good = invite.join(fresh, &client, scratch("sharing"))?;
        assert!(matches!(next(&good)?, Notice::Peer(_)));
        assert!(matches!(next(&invite.operator)?, Notice::Peer(_)));
        assert!(matches!(next(&invite.operator)?, Notice::RequestControl));
        assert_eq!(client.captures.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn three_failed_connections_end_the_invitation() -> Result<()> {
        let client = FakeDesktop::default();
        let invite = Invite::new(scratch("operator"))?;
        let (mut secret, mut start) = (invite.secret, invite.start);
        for round in 0..3 {
            // A password that is certainly wrong for the secret currently in force.
            let wrong = tls::otp(&secret, tls::window(start)) ^ 1;
            let user = invite.join(wrong, &client, scratch("sharing"))?;
            assert!(matches!(next(&user)?, Notice::Peer(_)));
            assert!(matches!(next(&user)?, Notice::Ended(_)));
            if round < 2 {
                assert!(matches!(next(&invite.operator)?, Notice::Failed(_)));
                let Notice::Regenerated {
                    secret: s,
                    start: t,
                } = next(&invite.operator)?
                else {
                    bail!("Password was not regenerated")
                };
                (secret, start) = (s, t);
            } else {
                let Notice::Ended(reason) = next(&invite.operator)? else {
                    bail!("Operator kept listening after three failures")
                };
                assert!(reason.contains("Too many failed connections"));
            }
        }
        assert_eq!(client.captures.load(Ordering::SeqCst), 0);
        Ok(())
    }

    fn wait_for<T>(s: &Session, mut pick: impl FnMut(Notice) -> Option<T>) -> Result<T> {
        for _ in 0..600 {
            if let Some(found) = pick(next(s)?) {
                return Ok(found);
            }
        }
        bail!("Expected notice never arrived")
    }

    fn live(client: &FakeDesktop) -> Result<(Session, Session, PathBuf, PathBuf)> {
        let (operator_root, sharing_root) = (scratch("operator-recv"), scratch("sharing-recv"));
        let (operator, user) =
            pair_in(client.clone(), operator_root.clone(), sharing_root.clone())?;
        user.send(Action::Approve)?;
        assert!(matches!(next(&user)?, Notice::Sharing));
        assert!(matches!(next(&operator)?, Notice::Viewing(_)));
        Ok((operator, user, operator_root, sharing_root))
    }

    #[test]
    fn clipboard_text_flows_both_ways() -> Result<()> {
        let client = FakeDesktop::default();
        let (operator, user, _, _) = live(&client)?;
        operator.send(Action::ClipText("from operator é".into()))?;
        let got = wait_for(&user, |n| match n {
            Notice::ClipText(t) => Some(t),
            _ => None,
        })?;
        assert_eq!(got, "from operator é");
        user.send(Action::ClipText("from sharing".into()))?;
        let got = wait_for(&operator, |n| match n {
            Notice::ClipText(t) => Some(t),
            _ => None,
        })?;
        assert_eq!(got, "from sharing");
        Ok(())
    }

    #[test]
    fn files_transfer_in_both_directions_through_the_session() -> Result<()> {
        let client = FakeDesktop::default();
        let (operator, user, operator_root, sharing_root) = live(&client)?;
        let src = scratch("files");
        fs::create_dir_all(src.join("folder"))?;
        let big: Vec<u8> = (0..clip::CHUNK * 2 + 777)
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(src.join("big.bin"), &big)?;
        fs::write(src.join("folder/inner.txt"), "inside")?;
        operator.send(Action::SendFiles(vec![
            src.join("big.bin"),
            src.join("folder"),
        ]))?;
        let saved = wait_for(&user, |n| match n {
            Notice::ClipSaved { count, folder } => Some((count, folder)),
            _ => None,
        })?;
        assert_eq!(saved, (2, sharing_root.clone()));
        assert_eq!(fs::read(sharing_root.join("big.bin"))?, big);
        assert_eq!(fs::read(sharing_root.join("folder/inner.txt"))?, b"inside");
        fs::write(src.join("reply.txt"), "back")?;
        user.send(Action::SendFiles(vec![src.join("reply.txt")]))?;
        let saved = wait_for(&operator, |n| match n {
            Notice::ClipSaved { count, folder } => Some((count, folder)),
            _ => None,
        })?;
        assert_eq!(saved, (1, operator_root.clone()));
        assert_eq!(fs::read(operator_root.join("reply.txt"))?, b"back");
        Ok(())
    }

    #[test]
    fn an_unsendable_selection_reports_and_keeps_the_session_alive() -> Result<()> {
        let client = FakeDesktop::default();
        let (operator, user, _, _) = live(&client)?;
        operator.send(Action::SendFiles(vec![PathBuf::from(
            "/definitely/not/here",
        )]))?;
        let status = wait_for(&operator, |n| match n {
            Notice::ClipStatus(s) => Some(s),
            _ => None,
        })?;
        assert!(status.starts_with("Cannot send"));
        operator.send(Action::Text("still alive".into()))?;
        assert!(wait_for(&user, |n| matches!(n, Notice::Text(_)).then_some(())).is_ok());
        Ok(())
    }

    #[test]
    fn utc_formats_known_instants() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(1_798_071_062), "2026-12-24T00:11:02Z");
    }

    #[test]
    fn rejection_never_captures_or_controls() -> Result<()> {
        let client = FakeDesktop::default();
        let (operator, user) = pair(client.clone())?;
        drop(user);
        let Notice::Ended(reason) = next(&operator)? else {
            bail!("Session continued after denial")
        };
        assert!(reason.contains("did not grant"));
        assert_eq!(client.captures.load(Ordering::SeqCst), 0);
        assert!(client.events.lock().unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn two_displays_input_text_layout_change_and_release() -> Result<()> {
        let client = FakeDesktop::default();
        let (operator, user) = pair(client.clone())?;
        user.send(Action::Approve)?;
        assert!(matches!(next(&user)?, Notice::Sharing));
        let Notice::Viewing(displays) = next(&operator)? else {
            bail!("No monitors")
        };
        assert_eq!(displays, [LEFT, RIGHT]);
        for (index, monitor) in displays.iter().enumerate() {
            let Notice::Image(patch) = next(&operator)? else {
                bail!("No desktop image")
            };
            assert_eq!(patch.monitor, index);
            assert_eq!(patch.position, [0, 0]);
            assert_eq!(
                patch.image.size,
                [monitor.width as usize, monitor.height as usize]
            );
        }
        let events = vec![
            Input::Move { x: -10, y: 5 },
            Input::Key { vk: 65, down: true },
        ];
        operator.send(Action::Input(events.clone()))?;
        operator.send(Action::Text("from viewer".into()))?;
        assert!(matches!(next(&user)?,Notice::Text(t) if t=="from viewer"));
        user.send(Action::Text("from client".into()))?;
        assert!(matches!(next(&operator)?,Notice::Text(t) if t=="from client"));
        assert_eq!(*client.events.lock().unwrap(), events);
        client.changed.store(true, Ordering::SeqCst);
        assert!(matches!(next(&user)?,Notice::Ended(t) if t.contains("layout changed")));
        assert!(client.released.load(Ordering::SeqCst));
        Ok(())
    }

    #[test]
    fn closing_window_releases_input_before_returning() -> Result<()> {
        let client = FakeDesktop::default();
        let (operator, user) = pair(client.clone())?;
        user.send(Action::Approve)?;
        assert!(matches!(next(&user)?, Notice::Sharing));
        assert!(matches!(next(&operator)?, Notice::Viewing(_)));
        operator.send(Action::Input(vec![Input::Button {
            button: 0,
            down: true,
        }]))?;
        operator.send(Action::Text("input delivered".into()))?;
        assert!(matches!(next(&user)?, Notice::Text(_)));
        user.send(Action::Text("ack".into()))?;
        for _ in 0..3 {
            if matches!(next(&operator)?, Notice::Text(_)) {
                break;
            }
        }
        assert_eq!(client.events.lock().unwrap().len(), 1);
        drop(user);
        assert!(client.released.load(Ordering::SeqCst));
        Ok(())
    }

    #[test]
    fn lock_pauses_and_unlock_resumes_with_a_full_refresh() -> Result<()> {
        let client = FakeDesktop::default();
        let (operator, user, _, _) = live(&client)?;
        // Drain the first full frame (one patch per tile grid cell; the monitors are tiny).
        wait_for(&operator, |n| matches!(n, Notice::Image(_)).then_some(()))?;
        client.locked.store(true, Ordering::SeqCst);
        wait_for(&operator, |n| {
            matches!(n, Notice::Locked(true)).then_some(())
        })?;
        let captured = client.captures.load(Ordering::SeqCst);
        let events = client.events.lock().unwrap().len();
        operator.send(Action::Input(vec![Input::Key { vk: 65, down: true }]))?;
        thread::sleep(Duration::from_millis(900));
        assert_eq!(
            client.captures.load(Ordering::SeqCst),
            captured,
            "captured while locked"
        );
        assert_eq!(
            client.events.lock().unwrap().len(),
            events,
            "input reached a locked PC"
        );
        // Still connected: text crosses while locked.
        user.send(Action::Text("while locked".into()))?;
        wait_for(&operator, |n| {
            matches!(&n, Notice::Text(t) if t == "while locked").then_some(())
        })?;
        client.locked.store(false, Ordering::SeqCst);
        wait_for(&operator, |n| {
            matches!(n, Notice::Locked(false)).then_some(())
        })?;
        // Every monitor is redrawn in full, although the fake screen never changed.
        let mut seen = [false; 2];
        wait_for(&operator, |n| {
            if let Notice::Image(p) = n {
                seen[p.monitor] = true;
            }
            seen.iter().all(|s| *s).then_some(())
        })?;
        assert!(
            client.released.load(Ordering::SeqCst),
            "held keys not released after unlock"
        );
        user.cancel.stop();
        Ok(())
    }

    #[test]
    fn hotkey_cancels_live_io() -> Result<()> {
        let client = FakeDesktop::default();
        let (operator, user) = pair(client.clone())?;
        user.send(Action::Approve)?;
        assert!(matches!(next(&user)?, Notice::Sharing));
        assert!(matches!(next(&operator)?, Notice::Viewing(_)));
        assert!(matches!(next(&operator)?, Notice::Image(_)));
        user.cancel.stop();
        assert!(matches!(next(&user)?, Notice::Ended(_)));
        assert!(client.released.load(Ordering::SeqCst));
        Ok(())
    }
}
