use std::net::SocketAddr;
use std::sync::mpsc::TryRecvError;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use egui::{
    self, Button, Color32, Context, RichText, TextEdit, Ui, ViewportCommand as Cmd, WindowLevel,
    vec2,
};

use crate::session::{Action, Notice, Session};
use crate::viewer::Viewer;
use crate::{desktop, hotkey, protocol::MAX_TEXT, tls};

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
    /// Operator: a sharing PC connected; keep showing the rotating password.
    Challenge,
    /// Sharing PC: compare the fingerprint, then type the operator's password.
    Password {
        fingerprint: String,
        left: u8,
    },
    ApproveControl,
    ApproveShare(usize),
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
    otp: Option<(tls::Secret, Instant)>,
    session: Option<Session>,
    stop_key: Option<hotkey::Hotkey>,
    peer: String,
    feedback: String,
    text_open: bool,
    draft: String,
    received: String,
}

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
            [510., 66.],
            [550., 78.],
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
            port: "45880".into(),
            product: String::new(),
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
                Notice::Challenge => self.screen = Screen::Challenge,
                Notice::NeedPassword { fingerprint, left } => {
                    self.product.clear();
                    self.screen = Screen::Password { fingerprint, left }
                }
                Notice::RequestControl => self.screen = Screen::ApproveControl,
                Notice::RequestShare(monitors) => {
                    self.screen = Screen::ApproveShare(monitors.len())
                }
                Notice::Sharing => ensure!(self.stop_key.is_some(), "Missing local stop shortcut"),
                Notice::Viewing(monitors) => {
                    let max = ctx.input(|i| i.max_texture_side) as u32;
                    ensure!(
                        monitors.iter().all(|m| m.width <= max && m.height <= max),
                        "Your graphics driver limits display textures to {max} pixels per side"
                    );
                    self.screen = Screen::Viewing(Viewer::new(monitors));
                    window(ctx, &self.screen);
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
        let port = self
            .port
            .trim()
            .parse::<u16>()
            .context("Enter a port between 1 and 65535")?;
        ensure!(port != 0, "The port must be between 1 and 65535");
        let session = match self.role {
            Role::Share => {
                ensure!(
                    !self.server.trim().is_empty(),
                    "Enter the operator’s IPv4 address or host name"
                );
                Session::share(
                    ctx.clone(),
                    self.server.trim().into(),
                    port,
                    desktop::Controls::new(),
                )?
            }
            Role::Control => Session::listen(ctx.clone(), SocketAddr::from(([0, 0, 0, 0], port)))?,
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
            ui.label("The operator can see your displays only after you approve. You will type an 8-digit password shown on the operator PC.");
            let width = (ui.available_width() - 129.).max(200.);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label("Server address");
                    ui.add(
                        TextEdit::singleline(&mut self.server)
                            .margin(egui::Margin::symmetric(8, 7))
                            .desired_width(width)
                            .hint_text("IPv4 address or host name")
                            .char_limit(253),
                    );
                });
                port_field(ui, &mut self.port);
            });
            if button(ui, "Connect", BLUE) {
                self.start(ui.ctx())?;
            }
        } else {
            ui.heading("Invite someone to share");
            ui.label("This PC will accept one incoming connection.");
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
        ui.label("One-time password, 4 bytes:");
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
                ui.weak("They must see the same fingerprint before typing anything. Only the first connection attempt can use this invitation.");
                self.show_password(ui);
                ctx.request_repaint_after(Duration::from_secs(1));
            }
            Screen::Challenge => {
                ui.heading("Read the password to the sharing user");
                self.show_password(ui);
                ui.monospace(&self.peer);
            }
            Screen::Password { fingerprint, left } => {
                ui.heading("Verify the operator");
                ui.label("The operator's screen must show exactly this fingerprint:");
                ui.monospace(fingerprint);
                ui.add_space(6.);
                ui.label(format!(
                    "Type the 8-digit password the operator reads to you. It changes every minute. Tries left: {left}."
                ));
                ui.add(
                    TextEdit::singleline(&mut self.product)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY)
                        .hint_text("A1B2 C3D4")
                        .char_limit(16),
                );
                let parsed = tls::parse(&self.product);
                if ui
                    .add_enabled(parsed.is_ok(), Button::new("Send password"))
                    .clicked()
                {
                    self.session()?.send(Action::Password(parsed?))?;
                    self.product.clear();
                    self.screen = Screen::Wait("Waiting for the operator…");
                }
            }
            Screen::ApproveControl => {
                ui.heading("Accept this connection?");
                ui.monospace(&self.peer);
                ui.label("Confirm this address belongs to the person you invited. They must still approve screen sharing.");
                if button(ui, "Accept connection", BLUE) {
                    self.session()?.send(Action::Approve)?;
                    self.screen = Screen::Wait("Waiting for sharing approval…");
                }
            }
            Screen::ApproveShare(count) => {
                ui.heading("Allow remote control?");
                ui.monospace(&self.peer);
                let displays = if *count == 1 {
                    "your display".to_owned()
                } else {
                    format!("all {count} displays")
                };
                ui.label(format!(
                    "The operator will see {displays} and can use your keyboard and mouse."
                ));
                ui.label("Close private windows first. Only continue if you trust the operator.");
                ui.strong("Press Ctrl+Shift+F8 at any time to stop sharing.");
                if button(ui, "Share all displays and allow control", RED) {
                    let stop = self.session()?.cancel.clone();
                    self.stop_key = Some(hotkey::register(move || stop.stop())?);
                    self.session()?.send(Action::Approve)?;
                    self.screen = Screen::Sharing;
                    window(&ctx, &self.screen);
                    ctx.request_repaint();
                }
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

    fn active(&mut self, ctx: &Context) -> Result<()> {
        let sharing = matches!(self.screen, Screen::Sharing);
        let mut stop = false;
        egui::TopBottomPanel::top("session").show(ctx, |ui| {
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
                let text = if self.text_open {
                    "Back"
                } else if self.received.is_empty() {
                    "Text"
                } else {
                    "Text •"
                };
                if ui.button(text).clicked() {
                    self.text_open = !self.text_open;
                    if sharing {
                        let size = if self.text_open {
                            vec2(550., 540.)
                        } else {
                            vec2(550., 78.)
                        };
                        ctx.send_viewport_cmd(Cmd::InnerSize(size));
                    }
                }
            });
            if sharing {
                ui.strong("All displays shared     ·     Ctrl+Shift+F8 to stop");
            }
        });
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
                            RichText::new("Direct TCP   /   TLS 1.3")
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
