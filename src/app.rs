use std::net::SocketAddr;
use std::sync::mpsc::TryRecvError;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use egui::{
    self, Button, Color32, Context, RichText, TextEdit, Ui, ViewportCommand as Cmd, WindowLevel,
    vec2,
};

use crate::session::{Action, Notice, Session};
use crate::viewer::{Viewer, show_bars};
use crate::winclip;
use crate::{clip, desktop, hotkey, protocol::MAX_TEXT, tls};

const NAVY: Color32 = Color32::from_rgb(21, 36, 61);
const BLUE: Color32 = Color32::from_rgb(28, 84, 198);
const RED: Color32 = Color32::from_rgb(174, 41, 49);
const GREEN: Color32 = Color32::from_rgb(9, 118, 94);
const HOME: [f32; 2] = [568., 438.];

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(HOME)
            .with_min_inner_size([480., 400.]),
        centered: true,
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(
        "RemoteDesk",
        options,
        Box::new(|cc| {
            let ctx = &cc.egui_ctx;
            ctx.set_theme(egui::Theme::Light);
            ctx.options_mut(|opts| opts.zoom_with_keyboard = false);
            ctx.style_mut(|s| {
                s.spacing.item_spacing = vec2(9., 9.);
                s.spacing.button_padding = vec2(12., 7.);
                s.spacing.interact_size.y = 32.;

                s.text_styles
                    .insert(egui::TextStyle::Body, egui::FontId::proportional(14.));
                s.text_styles
                    .insert(egui::TextStyle::Button, egui::FontId::proportional(14.));
                s.visuals.widgets.inactive.bg_stroke =
                    egui::Stroke::new(1_f32, Color32::from_rgb(201, 211, 226));
                s.visuals.panel_fill = Color32::from_rgb(245, 248, 252);
                s.visuals.widgets.inactive.bg_fill = Color32::from_rgb(226, 233, 244);
                s.visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(226, 233, 244);
                s.visuals.selection.bg_fill = Color32::from_rgb(184, 211, 255);
                s.visuals.selection.stroke.color = NAVY;
            });
            Ok(Box::new(App::new()))
        }),
    )
}

enum Screen {
    Home,
    Wait(&'static str),
    Invite {
        address: SocketAddr,
        fingerprint: String,
        expires: Instant,
    },
    Sharing,
    Viewing(Viewer),
}

#[derive(PartialEq, Eq)]
enum Role {
    Share,
    Control,
}

struct App {
    screen: Screen,
    role: Role,
    server: String,
    port: String,
    product: String,
    fingerprint: String,
    sync_clip: bool,
    clip_seen: u32,
    clip_status: String,
    saved_folder: Option<std::path::PathBuf>,
    otp: Option<(tls::Secret, Instant)>,
    session: Option<Session>,
    stop_key: Option<hotkey::Hotkey>,
    peer: String,
    feedback: String,
    text_open: bool,
    draft: String,
    received: String,
    lost: bool,
}

const DEFAULT_PORT: u16 = 45880;

fn button(ui: &mut Ui, label: &str, fill: Color32) -> bool {
    ui.add(
        Button::new(RichText::new(label).strong().color(Color32::WHITE))
            .fill(fill)
            .min_size(vec2(104., 35.)),
    )
    .clicked()
}

fn window(ctx: &Context, screen: &Screen) {
    let share = matches!(screen, Screen::Sharing);
    ctx.send_viewport_cmd(Cmd::WindowLevel(WindowLevel::Normal));
    ctx.send_viewport_cmd(Cmd::EnableButtons {
        close: true,
        minimized: true,
        maximize: !share,
    });
    ctx.send_viewport_cmd(Cmd::Fullscreen(false));
    ctx.send_viewport_cmd(Cmd::Maximized(false));
    ctx.send_viewport_cmd(Cmd::Minimized(false));
    let (min, size, title) = match screen {
        Screen::Sharing => (
            [510., 110.],
            [550., 122.],
            "RemoteDesk  |  Sharing all monitors",
        ),
        Screen::Viewing(_) => ([500., 340.], [1024., 680.], "RemoteDesk  |  Control"),
        _ => ([480., 400.], HOME, "RemoteDesk"),
    };
    ctx.send_viewport_cmd(Cmd::Title(title.into()));
    ctx.send_viewport_cmd(Cmd::MinInnerSize(min.into()));
    ctx.send_viewport_cmd(Cmd::InnerSize(size.into()));
}

impl App {
    fn new() -> Self {
        Self {
            screen: Screen::Home,
            role: Role::Share,
            server: String::new(),
            port: DEFAULT_PORT.to_string(),
            product: String::new(),
            fingerprint: String::new(),
            sync_clip: true,
            clip_seen: 0,
            clip_status: String::new(),
            lost: false,
            saved_folder: None,
            otp: None,
            session: None,
            stop_key: None,
            peer: String::new(),
            feedback: String::new(),
            text_open: false,
            draft: String::new(),
            received: String::new(),
        }
    }

    fn stop(&mut self, ctx: &Context, reason: String) {
        self.session = None;
        self.stop_key = None;
        self.screen = Screen::Home;
        self.peer.clear();
        self.product.clear();
        self.fingerprint.clear();
        self.clip_status.clear();
        self.saved_folder = None;
        self.otp = None;
        self.draft.clear();
        self.received.clear();
        self.text_open = false;
        self.feedback = reason;
        window(ctx, &self.screen);
        ctx.request_repaint();
    }

    fn session(&self) -> Result<&Session> {
        self.session.as_ref().context("Session unavailable")
    }

    fn poll(&mut self, ctx: &Context) -> Result<()> {
        for _ in 0..24 {
            let notice = match self.session()?.notices.try_recv() {
                Ok(n) => n,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => bail!("The session worker stopped unexpectedly"),
            };
            match notice {
                Notice::Listening {
                    address,
                    fingerprint,
                    secret,
                    start,
                } => {
                    self.otp = Some((secret, start));
                    self.screen = Screen::Invite {
                        address,
                        fingerprint,
                        expires: Instant::now() + tls::INVITATION_TTL,
                    };
                }
                Notice::Peer(peer) => {
                    self.peer = peer.to_string();
                    self.screen = Screen::Wait("Checking the invitation…");
                }
                Notice::Failed(message) => self.feedback = message,
                Notice::Regenerated { secret, start } => self.otp = Some((secret, start)),
                Notice::ClipText(text) => {
                    if self.sync_clip && winclip::set_text(&text) {
                        // Our own write must not be sent straight back.
                        self.clip_seen = winclip::sequence();
                    }
                }
                Notice::ClipStatus(status) => self.clip_status = status,
                Notice::ClipSaved { count, folder } => {
                    self.clip_status = format!("Received {count} file(s) in {}", folder.display());
                    self.saved_folder = Some(folder);
                }
                Notice::RequestControl => {
                    // The sharing user already proved themselves with the one-time password.
                    self.session()?.send(Action::Approve)?;
                    self.screen = Screen::Wait("Starting remote control…");
                }
                Notice::RequestShare(fingerprint) => {
                    // Typing the host and one-time password is the consent. The stop key must
                    // be registered before the worker may capture anything.
                    let stop = self.session()?.cancel.clone();
                    self.stop_key = Some(hotkey::register(move || stop.stop())?);
                    self.session()?.send(Action::Approve)?;
                    self.fingerprint = fingerprint;
                    // Only text copied after connecting is ever sent.
                    self.clip_seen = winclip::sequence();
                    self.lost = false;
                    self.screen = Screen::Sharing;
                    window(ctx, &self.screen);
                }
                Notice::Sharing => ensure!(self.stop_key.is_some(), "Missing local stop shortcut"),
                Notice::Viewing(monitors) => {
                    let max = ctx.input(|i| i.max_texture_side) as u32;
                    ensure!(
                        monitors.iter().all(|m| m.width <= max && m.height <= max),
                        "Your graphics driver limits display textures to {max} pixels per side"
                    );
                    self.clip_seen = winclip::sequence();
                    self.lost = false;
                    self.screen = Screen::Viewing(Viewer::new(monitors));
                    window(ctx, &self.screen);
                }
                Notice::Lost(lost) => {
                    self.lost = lost;
                    if let Screen::Viewing(viewer) = &mut self.screen {
                        viewer.set_lost(lost);
                    }
                }
                Notice::Locked(locked) => {
                    let Screen::Viewing(viewer) = &mut self.screen else {
                        bail!("Unexpected lock notice")
                    };
                    viewer.set_locked(locked);
                }
                Notice::Image(patch) => {
                    let Screen::Viewing(viewer) = &mut self.screen else {
                        bail!("Unexpected screen update")
                    };
                    viewer.update(ctx, patch.monitor, patch.position, patch.image);
                }
                Notice::Text(text) => self.received = text,
                Notice::Ended(message) => bail!("{message}"),
            }
        }
        ctx.request_repaint();
        Ok(())
    }

    fn start(&mut self, ctx: &Context) -> Result<()> {
        let session = match self.role {
            Role::Share => {
                let text = self.server.trim();
                ensure!(
                    !text.is_empty(),
                    "Enter the operator’s address, like 192.168.1.23:28000"
                );
                let (host, port) = match text.rsplit_once(':') {
                    Some((host, port)) => (
                        host,
                        port.parse::<u16>().context(
                            "Enter the address as host:port, with a port from 1 to 65535",
                        )?,
                    ),
                    None => (text, DEFAULT_PORT),
                };
                ensure!(
                    !host.is_empty() && port != 0,
                    "Enter a host and a port from 1 to 65535"
                );
                let password = tls::parse(&self.product)?;
                self.product.clear();
                Session::share(
                    ctx.clone(),
                    host.into(),
                    port,
                    password,
                    clip::default_root(),
                    desktop::Controls::new(),
                )?
            }
            Role::Control => {
                let port = self
                    .port
                    .trim()
                    .parse::<u16>()
                    .context("Enter a port between 1 and 65535")?;
                ensure!(port != 0, "The port must be between 1 and 65535");
                Session::listen(
                    ctx.clone(),
                    SocketAddr::from(([0, 0, 0, 0], port)),
                    clip::default_root(),
                )?
            }
        };
        self.feedback.clear();
        self.session = Some(session);
        self.screen = Screen::Wait("Preparing the connection…");
        Ok(())
    }

    fn home(&mut self, ui: &mut Ui) -> Result<()> {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.role, Role::Share, "Share this PC");
            ui.selectable_value(&mut self.role, Role::Control, "Control another PC");
        });
        ui.add_space(4.);
        if self.role == Role::Share {
            ui.heading("Connect to an operator");
            ui.label("Enter the operator's address and the one-time password shown on the operator PC. Connecting starts sharing all your displays with control; use only on a private network.");
            ui.label("Server (host:port)");
            ui.add(
                TextEdit::singleline(&mut self.server)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(f32::INFINITY)
                    .hint_text("192.168.1.23:28000")
                    .char_limit(260),
            );
            ui.label("One-time password");
            ui.add(
                TextEdit::singleline(&mut self.product)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(f32::INFINITY)
                    .hint_text("A1B2")
                    .char_limit(8),
            );
            if button(ui, "Connect", BLUE) {
                self.start(ui.ctx())?;
            }
        } else {
            ui.heading("Invite someone to share");
            ui.label("This PC will accept one incoming connection from someone who types the password shown here.");
            port_field(ui, &mut self.port);
            ui.label("Use a permitted TCP port on the LAN or over a VPN. RemoteDesk never changes your firewall settings.");
            if button(ui, "Create invitation", BLUE) {
                self.start(ui.ctx())?;
            }
        }
        if !self.feedback.is_empty() {
            ui.separator();
            ui.label(&self.feedback);
        }
        Ok(())
    }

    fn show_password(&self, ui: &mut Ui) {
        let Some((secret, start)) = &self.otp else {
            return;
        };
        ui.add_space(4.);
        ui.label("One-time password, 4 hex characters:");
        let code = tls::show(tls::otp(secret, tls::window(*start)));
        ui.label(RichText::new(code).monospace().size(30.));
        ui.weak(format!(
            "Changes in {} s. Read it only to the sharing user, by voice. Three wrong tries end this invitation.",
            tls::seconds_left(*start)
        ));
        ui.ctx().request_repaint_after(Duration::from_millis(500));
    }

    fn setup(&mut self, ui: &mut Ui) -> Result<()> {
        let ctx = ui.ctx().clone();
        match &self.screen {
            Screen::Home => self.home(ui)?,
            Screen::Wait(message) => {
                ui.spinner();
                ui.heading(*message);
                ui.label(&self.peer);
                if self.role == Role::Share {
                    ui.label("Your desktop stays private until you approve access.");
                }
            }
            Screen::Invite {
                address,
                fingerprint,
                expires,
            } => {
                ui.heading("Waiting for the sharing PC");
                let secs = expires.saturating_duration_since(Instant::now()).as_secs();
                ui.label(format!(
                    "TCP port {}     ·     Expires in {}:{:02}",
                    address.port(),
                    secs / 60,
                    secs % 60
                ));
                ui.label("Tell the person you trust your reachable IPv4 address or host name and port. Then read them this certificate fingerprint:");
                ui.add_space(4.);
                ui.monospace(fingerprint);
                ui.weak("The sharing user can compare this fingerprint with the one shown in their sharing window.");
                self.show_password(ui);
                if !self.feedback.is_empty() {
                    ui.colored_label(RED, &self.feedback);
                }
                ctx.request_repaint_after(Duration::from_secs(1));
            }
            _ => bail!("Unexpected connection screen"),
        }
        if self.session.is_some() && !matches!(self.screen, Screen::Sharing) {
            ui.add_space(4.);
            if ui.button("Cancel").clicked() {
                self.stop(&ctx, "Connection cancelled.".into());
            }
        }
        Ok(())
    }

    fn exchange_text(&mut self, ui: &mut Ui) -> Result<()> {
        ui.heading("Send text");
        ui.label("Paste or type text below. Clipboard contents are never sent automatically.");
        ui.add(
            TextEdit::multiline(&mut self.draft)
                .desired_rows(4)
                .char_limit(MAX_TEXT)
                .desired_width(f32::INFINITY),
        );
        let len = self.draft.len();
        ui.horizontal(|ui| -> Result<()> {
            if ui
                .add_enabled(
                    len > 0 && len <= MAX_TEXT && !self.draft.contains('\0'),
                    Button::new("Send text"),
                )
                .clicked()
            {
                self.session()?.send(Action::Text(self.draft.clone()))?;
                self.draft.clear();
            }
            ui.weak(format!("{len} / {MAX_TEXT} bytes"));
            Ok(())
        })
        .inner?;
        ui.separator();
        ui.heading("Received text");
        if self.received.is_empty() {
            ui.weak("No text received.");
        } else {
            ui.add(
                TextEdit::multiline(&mut self.received.as_str())
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            );
            if ui.button("Copy received text").clicked() {
                ui.ctx().copy_text(self.received.clone());
            }
        }
        Ok(())
    }

    /// Sends newly copied text and any files dropped on the window.
    fn sync(&mut self, ctx: &Context) -> Result<()> {
        if self.sync_clip {
            let seen = winclip::sequence();
            if seen != self.clip_seen {
                self.clip_seen = seen;
                if let Some(text) = winclip::read_text()
                    && !text.is_empty()
                    && text.len() <= clip::MAX_CLIP_TEXT
                    && !text.contains('\0')
                {
                    self.session()?.send(Action::ClipText(text))?;
                }
            }
        }
        let dropped: Vec<_> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|file| file.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            self.session()?.send(Action::SendFiles(dropped))?;
        }
        Ok(())
    }

    fn active(&mut self, ctx: &Context) -> Result<()> {
        let sharing = matches!(self.screen, Screen::Sharing);
        let mut stop = false;
        let mut pick = false;
        egui::TopBottomPanel::top("session").show_animated(ctx, show_bars(ctx), |ui| {
            ui.horizontal_wrapped(|ui| {
                let label = if sharing {
                    "Stop sharing"
                } else {
                    "Disconnect"
                };
                stop = button(ui, label, RED);
                if sharing {
                    ui.colored_label(RED, RichText::new("SHARING").strong());
                } else {
                    ui.colored_label(GREEN, RichText::new("CONTROL").strong());
                }
                ui.monospace(&self.peer);
                ui.weak(format!("v{}", tls::APP_VERSION));
                if self.lost {
                    ui.colored_label(
                        Color32::from_rgb(230, 150, 0),
                        RichText::new("CONNECTION LOST, reconnecting").strong(),
                    );
                }
                let text = if self.text_open {
                    "Back"
                } else if self.received.is_empty() {
                    "Text"
                } else {
                    "Text •"
                };
                ui.checkbox(&mut self.sync_clip, "Sync clipboard")
                    .on_hover_text("Text you copy after connecting is sent to the other PC.");
                if ui
                    .button("Send file…")
                    .on_hover_text("Or drop files or folders onto this window.")
                    .clicked()
                {
                    pick = true;
                }
                if let Some(folder) = &self.saved_folder
                    && ui.button("Open folder").clicked()
                {
                    let _ = std::process::Command::new("explorer").arg(folder).spawn();
                }
                if ui.button(text).clicked() {
                    self.text_open = !self.text_open;
                    if sharing {
                        let size = if self.text_open {
                            vec2(550., 540.)
                        } else {
                            vec2(550., 122.)
                        };
                        ctx.send_viewport_cmd(Cmd::InnerSize(size));
                    }
                }
            });
            if sharing {
                ui.strong("All displays shared     ·     Ctrl+Shift+F8 to stop");
                ui.weak(format!("Operator fingerprint {}", self.fingerprint));
            }
            if !self.clip_status.is_empty() {
                ui.weak(&self.clip_status);
            }
        });
        if pick {
            let files = winclip::pick_files();
            if !files.is_empty() {
                self.session()?.send(Action::SendFiles(files))?;
            }
        }
        if stop {
            self.stop(ctx, "Disconnected.".into());
            return Ok(());
        }
        if let Screen::Viewing(viewer) = &mut self.screen {
            let events = if self.text_open {
                viewer.pause()
            } else {
                viewer.show(ctx)
            };
            if !events.is_empty() {
                self.session()?.send(Action::Input(events))?;
            }
        }
        if self.text_open {
            egui::CentralPanel::default()
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .show(ui, |ui| self.exchange_text(ui))
                        .inner
                })
                .inner?;
        }
        Ok(())
    }

    fn draw(&mut self, ctx: &Context) -> Result<()> {
        if self.session.is_some() {
            self.poll(ctx)?;
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if matches!(self.screen, Screen::Sharing | Screen::Viewing(_)) {
            self.sync(ctx)?;
            return self.active(ctx);
        }
        egui::TopBottomPanel::top("header")
            .frame(egui::Frame::new().fill(NAVY).inner_margin(18))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (icon, _) = ui.allocate_exact_size(vec2(31., 27.), egui::Sense::hover());
                    for offset in [vec2(0., 0.), vec2(8., 7.)] {
                        let rect = egui::Rect::from_min_size(icon.min + offset, vec2(22., 16.));
                        ui.painter().rect(
                            rect,
                            3.,
                            NAVY,
                            egui::Stroke::new(2_f32, Color32::from_rgb(148, 204, 255)),
                            egui::StrokeKind::Inside,
                        );
                    }
                    ui.painter().line_segment(
                        [icon.min + vec2(14., 26.), icon.min + vec2(24., 26.)],
                        egui::Stroke::new(2_f32, Color32::WHITE),
                    );
                    ui.label(
                        RichText::new("RemoteDesk")
                            .color(Color32::WHITE)
                            .strong()
                            .size(22.),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "Direct TCP  /  TLS 1.3  /  v{}",
                                tls::APP_VERSION
                            ))
                            .color(Color32::from_rgb(174, 212, 246)),
                        );
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(245, 248, 252))
                    .inner_margin(20),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .show(ui, |ui| self.setup(ui))
                    .inner
            })
            .inner
    }
}

fn port_field(ui: &mut Ui, port: &mut String) {
    ui.vertical(|ui| {
        ui.label("TCP port");
        ui.add(
            TextEdit::singleline(port)
                .margin(egui::Margin::symmetric(8, 7))
                .desired_width(86.)
                .char_limit(5),
        );
    });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        if let Err(e) = self.draw(ctx) {
            self.stop(ctx, format!("{e:#}"));
        }
    }
}
