use std::cell::Cell;
use std::io::{BufWriter, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::protocol::{self, Decoder, Encoder, Input, Monitor, Patch};
use crate::tls::{self, Invitation};
use anyhow::{Context, Result, bail, ensure};
use subtle::ConstantTimeEq;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DECISION_TIMEOUT: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_PERIOD: Duration = Duration::from_millis(40);
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(120);
const ACCEPT: u8 = 1;
const DENIED: u8 = 0;

pub enum Notice {
    Listening {
        address: SocketAddr,
        fingerprint: String,
    },
    /// Operator only: tell these two numbers to the sharing user.
    Challenge {
        a: u32,
        b: u32,
    },
    /// Sharing PC only: compare the fingerprint, then type a * b.
    NeedProduct {
        fingerprint: String,
    },
    Peer(SocketAddr),
    RequestControl,
    RequestShare(Vec<Monitor>),
    Sharing,
    Viewing(Vec<Monitor>),
    Image(Patch),
    Text(String),
    Ended(String),
}

pub enum Action {
    Approve,
    Product(u64),
    Input(Vec<Input>),
    Text(String),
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

    pub fn listen(ctx: egui::Context, address: SocketAddr) -> Result<Self> {
        Self::spawn(ctx, move |worker| worker.listen(address))
    }

    pub fn share(
        ctx: egui::Context,
        host: String,
        port: u16,
        desktop: impl Desktop + Send + 'static,
    ) -> Result<Self> {
        Self::spawn(ctx, move |worker| {
            let addresses = (host.as_str(), port)
                .to_socket_addrs()
                .context("Cannot resolve server address")?;
            let mut last = None;
            for address in addresses.filter(SocketAddr::is_ipv4) {
                worker.cancel.check()?;
                match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                    Ok(tcp) => return worker.share(tcp, desktop),
                    Err(error) => last = Some(error),
                }
            }
            Err(last.context("No IPv4 address for server")?)
                .context("Cannot reach server. Check address, port, routing and firewall rules")
        })
    }

    fn spawn(
        ctx: egui::Context,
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
}

struct Worker {
    notices: SyncSender<Notice>,
    actions: Receiver<Action>,
    cancel: Cancel,
    ctx: egui::Context,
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

    fn prepare(&self, tcp: &TcpStream) -> Result<()> {
        {
            let mut socket = self.cancel.socket.lock().unwrap();
            self.cancel.check()?;
            *socket = Some(tcp.try_clone()?);
        }
        tcp.set_nodelay(true)?;
        timeout(tcp, CONNECT_TIMEOUT)?;
        self.notify(Notice::Peer(tcp.peer_addr()?))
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

    fn listen(&self, address: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(address).context("Cannot listen on this TCP port")?;
        listener.set_nonblocking(true)?;
        let invite = Invitation::new()?;
        let expires = Instant::now() + tls::INVITATION_TTL;
        self.notify(Notice::Listening {
            address: listener.local_addr()?,
            fingerprint: invite.fingerprint(),
        })?;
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
        drop(listener);
        // Winsock inherits nonblocking mode from the listener. TLS uses blocking I/O.
        tcp.set_nonblocking(false)?;
        self.prepare(&tcp)?;
        let mut stream = invite.accept(tcp)?;
        let (a, b) = tls::operands()?;
        self.notify(Notice::Challenge { a, b })?;
        timeout(&stream.sock, CHALLENGE_TIMEOUT)?;
        let mut given = [0u8; 8];
        stream
            .read_exact(&mut given)
            .context("Sharing PC did not send the product")?;
        let expected = (u64::from(a) * u64::from(b)).to_be_bytes();
        if !bool::from(expected.ct_eq(&given)) {
            // One attempt only: the listener is already closed.
            if stream.write_all(&[DENIED]).is_ok() {
                stream.flush().ok();
            }
            bail!("Wrong product. Create a new invitation.");
        }
        self.approve(Notice::RequestControl)?;
        timeout(&stream.sock, DECISION_TIMEOUT + CONNECT_TIMEOUT)?;
        stream.write_all(&[ACCEPT])?;
        stream.flush()?;
        let monitors =
            protocol::read_layout(&mut stream).context("Sharing PC did not grant access")?;
        timeout(&stream.sock, IO_TIMEOUT)?;
        let mut decoder = Decoder::new(&monitors);
        self.notify(Notice::Viewing(monitors))?;
        loop {
            self.cancel.check()?;
            let (events, text) = self.outgoing()?;
            let mut request = Vec::with_capacity(events.len() * 8 + text.len() + 4);
            protocol::write_input(&mut request, &events)?;
            protocol::write_text(&mut request, &text)?;
            stream.write_all(&request)?;
            stream.flush()?;
            self.receive_text(&mut stream)?;
            decoder.frame(&mut stream, |patch| self.notify(Notice::Image(patch)))?;
        }
    }

    fn share(&self, tcp: TcpStream, mut desktop: impl Desktop) -> Result<()> {
        self.prepare(&tcp)?;
        let (mut stream, fingerprint) = tls::connect(tcp)?;
        self.notify(Notice::NeedProduct { fingerprint })?;
        let Action::Product(product) = self
            .actions
            .recv_timeout(CHALLENGE_TIMEOUT)
            .context("Product entry ended or timed out")?
        else {
            bail!("Expected the product")
        };
        self.cancel.check()?;
        stream.write_all(&product.to_be_bytes())?;
        stream.flush()?;
        timeout(&stream.sock, DECISION_TIMEOUT + CONNECT_TIMEOUT)?;
        let mut response = [0u8];
        stream
            .read_exact(&mut response)
            .context("Operator did not accept")?;
        ensure!(response == [ACCEPT], "Access denied");
        let monitors = desktop.layout()?;
        protocol::check_layout(&monitors)?;
        self.approve(Notice::RequestShare(monitors.clone()))?;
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
        loop {
            self.cancel.check()?;
            let events = protocol::read_input(stream, monitors)?;
            self.receive_text(stream)?;
            let start = Instant::now();
            ensure!(
                desktop.layout()? == monitors,
                "Display layout changed. Reconnect to approve the new displays."
            );
            for event in &events {
                self.cancel.check()?;
                desktop.input(event, monitors)?;
            }
            let (events, text) = self.outgoing()?;
            ensure!(events.is_empty(), "Only the operator can send input");
            {
                let mut writer = BufWriter::with_capacity(64 * 1024, &mut *stream);
                protocol::write_text(&mut writer, &text)?;
                encoder.frame(&mut writer, monitors, |m| {
                    self.cancel.check()?;
                    desktop.capture(m)
                })?;
            }
            thread::sleep(MIN_PERIOD.saturating_sub(start.elapsed()));
        }
    }

    fn receive_text(&self, r: &mut impl Read) -> Result<()> {
        let text = protocol::read_text(r)?;
        if !text.is_empty() {
            self.notify(Notice::Text(text))?;
        }
        Ok(())
    }

    fn outgoing(&self) -> Result<(Vec<Input>, String)> {
        let mut events = Vec::new();
        let mut text = String::new();
        while let Ok(action) = self.actions.try_recv() {
            match action {
                Action::Approve | Action::Product(_) => bail!("Unexpected action"),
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
        Ok((events, text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    }

    impl Desktop for FakeDesktop {
        fn layout(&self) -> Result<Vec<Monitor>> {
            if self.changed.load(Ordering::SeqCst) {
                Ok(vec![RIGHT])
            } else {
                Ok(vec![LEFT, RIGHT])
            }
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
    fn pair(client: FakeDesktop) -> Result<(Session, Session)> {
        let operator = Session::listen(egui::Context::default(), "127.0.0.1:0".parse()?)?;
        let Notice::Listening {
            address,
            fingerprint,
        } = next(&operator)?
        else {
            bail!("Missing invitation")
        };
        let user = Session::share(
            egui::Context::default(),
            address.ip().to_string(),
            address.port(),
            client.clone(),
        )?;
        let Notice::Peer(operator_address) = next(&user)? else {
            bail!("Missing server address")
        };
        assert_eq!(operator_address, address);
        assert!(matches!(next(&operator)?, Notice::Peer(_)));
        let Notice::Challenge { a, b } = next(&operator)? else {
            bail!("No challenge")
        };
        assert!((100_000..=999_999).contains(&a) && (100_000..=999_999).contains(&b));
        let Notice::NeedProduct { fingerprint: seen } = next(&user)? else {
            bail!("No product request")
        };
        assert_eq!(seen, fingerprint);
        user.send(Action::Product(u64::from(a) * u64::from(b)))?;
        match next(&operator)? {
            Notice::RequestControl => {}
            Notice::Ended(message) => bail!("Operator authentication failed: {message}"),
            _ => bail!("No control request"),
        }
        assert_eq!(client.captures.load(Ordering::SeqCst), 0);
        operator.send(Action::Approve)?;
        let Notice::RequestShare(displays) = next(&user)? else {
            bail!("Missing approval step")
        };
        assert_eq!(displays, [LEFT, RIGHT]);
        assert_eq!(client.captures.load(Ordering::SeqCst), 0);
        Ok((operator, user))
    }

    #[test]
    fn wrong_product_is_denied_with_one_attempt_and_never_captures() -> Result<()> {
        let client = FakeDesktop::default();
        let operator = Session::listen(egui::Context::default(), "127.0.0.1:0".parse()?)?;
        let Notice::Listening { address, .. } = next(&operator)? else {
            bail!("Missing invitation")
        };
        let user = Session::share(
            egui::Context::default(),
            address.ip().to_string(),
            address.port(),
            client.clone(),
        )?;
        assert!(matches!(next(&user)?, Notice::Peer(_)));
        assert!(matches!(next(&operator)?, Notice::Peer(_)));
        let Notice::Challenge { a, b } = next(&operator)? else {
            bail!("No challenge")
        };
        assert!(matches!(next(&user)?, Notice::NeedProduct { .. }));
        user.send(Action::Product(u64::from(a) * u64::from(b) + 1))?;
        let Notice::Ended(reason) = next(&operator)? else {
            bail!("Operator continued after a wrong product")
        };
        assert!(reason.contains("Wrong product"));
        let Notice::Ended(reason) = next(&user)? else {
            bail!("Sharing PC continued after denial")
        };
        assert!(reason.contains("Access denied"));
        assert_eq!(client.captures.load(Ordering::SeqCst), 0);
        Ok(())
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
