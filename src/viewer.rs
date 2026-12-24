use crate::protocol::{Input, Monitor};
use egui::{
    Color32, ColorImage, Context, Event, Key, Modifiers, MouseWheelUnit, PointerButton, Pos2, Rect,
    TextureHandle, TextureOptions, Vec2, ViewportId, pos2, vec2,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Combined,
    Single(usize),
    Separate,
}

struct Screen {
    monitor: Monitor,
    texture: Option<TextureHandle>,
    ready: bool,
}

impl Screen {
    fn rect(&self) -> Rect {
        let m = self.monitor;
        Rect::from_min_size(
            pos2(m.x as f32, m.y as f32),
            vec2(m.width as f32, m.height as f32),
        )
    }

    fn patch(&mut self, ctx: &Context, pos: [usize; 2], image: ColorImage) {
        let size = [self.monitor.width as usize, self.monitor.height as usize];
        let texture = self.texture.get_or_insert_with(|| {
            ctx.load_texture(
                "Remote monitor",
                ColorImage::new(size, Color32::BLACK),
                TextureOptions::LINEAR,
            )
        });
        // The first frame arrives in row-major order.
        self.ready |= pos[0] + image.size[0] == size[0] && pos[1] + image.size[1] == size[1];
        texture.set_partial(pos, image, TextureOptions::LINEAR);
    }
}

/// False in full screen unless the pointer touches the top edge, so the picture can fill
/// the display. Esc always leaves full screen.
pub fn show_bars(ctx: &Context) -> bool {
    if ctx.input(|i| i.viewport().fullscreen != Some(true)) {
        return true;
    }
    let id = egui::Id::new("remote-desk-bars");
    let was = ctx.data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    let y = ctx.input(|i| i.pointer.hover_pos().map(|p| p.y));
    let now = y.is_some_and(|y| y <= 4.0 || (was && y <= 90.0));
    ctx.data_mut(|d| d.insert_temp(id, now));
    now
}

pub struct Viewer {
    screens: Vec<Screen>,
    view: View,
    zoom: Zoom,
    controls: Controls,
    locked: bool,
    lost: bool,
}

impl Viewer {
    pub fn new(monitors: Vec<Monitor>) -> Self {
        assert!(!monitors.is_empty());
        Self {
            screens: monitors
                .into_iter()
                .map(|monitor| Screen {
                    monitor,
                    texture: None,
                    ready: false,
                })
                .collect(),
            view: View::Combined,
            zoom: Zoom::fit(),
            controls: Controls::default(),
            locked: false,
            lost: false,
        }
    }

    /// The sharing PC locked or unlocked; while locked the picture is the last one received.
    /// The link dropped; the picture is the last one received until the sharing PC returns.
    #[cfg(windows)]
    pub fn set_lost(&mut self, lost: bool) {
        self.lost = lost;
    }

    #[cfg(windows)]
    pub fn set_locked(&mut self, locked: bool) {
        self.locked = locked;
    }

    pub fn update(&mut self, ctx: &Context, monitor: usize, pos: [usize; 2], image: ColorImage) {
        self.screens[monitor].patch(ctx, pos, image);
    }

    pub fn pause(&mut self) -> Vec<Input> {
        let mut events = Vec::new();
        self.controls.release(&mut events);
        events
    }

    pub fn show(&mut self, ctx: &Context) -> Vec<Input> {
        let mut events = Vec::new();
        let previous = self.view;
        let bars = show_bars(ctx);
        egui::TopBottomPanel::top("screens")
            .show_animated(ctx, bars, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.view, View::Combined, "All monitors");
                if self.screens.len() > 1 {
                    for (idx, screen) in self.screens.iter().enumerate() {
                        ui.selectable_value(&mut self.view, View::Single(idx), format!("{}", idx + 1))
                            .on_hover_text(format!("Monitor {}  ·  {} × {}", idx + 1, screen.monitor.width, screen.monitor.height));
                    }
                    ui.add_enabled_ui(!ctx.embed_viewports(), |ui| {
                        ui.selectable_value(&mut self.view, View::Separate, "Separate windows")
                            .on_hover_text("Move each window to the display you want. Close a secondary window to regroup.");
                    });
                }
                ui.separator();
                if self.view != View::Separate {
                    self.zoom.toolbar(ui);
                } else {
                    ui.label("Monitor 1");
                }
                fullscreen_button(ui);
                ui.weak(if self.controls.active.is_some() { "Control active" } else { "Click a screen to control" });
            });
        });
        if self.view != previous {
            self.zoom.reset();
            self.controls.release(&mut events);
        }
        let screens = match self.view {
            View::Combined => &self.screens[..],
            View::Single(i) => &self.screens[i..=i],
            View::Separate => &self.screens[..1],
        };
        self.controls
            .canvas(ctx, screens, &mut self.zoom, &mut events);
        if self.locked || self.lost {
            let (title, body) = if self.lost {
                (
                    "Connection lost",
                    "Waiting for the sharing PC to reconnect (up to 24 hours). No new password is needed.",
                )
            } else {
                (
                    "Remote PC is locked",
                    "Waiting for someone to sign in there. The session resumes by itself.",
                )
            };
            egui::Area::new(egui::Id::new("remote-locked"))
                .anchor(egui::Align2::CENTER_TOP, [0.0, 40.0])
                .interactable(false)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.heading(title);
                        ui.label(body);
                    });
                });
        }
        if self.view == View::Separate {
            for (idx, screen) in self.screens.iter().enumerate().skip(1) {
                let title = format!("RemoteDesk  ·  Monitor {}", idx + 1);
                let viewport = egui::ViewportBuilder::default()
                    .with_title(&title)
                    .with_inner_size([800.0, 500.0])
                    .with_min_inner_size([280.0, 180.0]);
                let close = ctx.show_viewport_immediate(
                    ViewportId::from_hash_of(("remote-display", idx)),
                    viewport,
                    |child, _| {
                        egui::TopBottomPanel::top("display").show(child, |ui| {
                            ui.horizontal(|ui| {
                                ui.strong(&title);
                                fullscreen_button(ui);
                            });
                        });
                        self.controls.canvas(
                            child,
                            std::slice::from_ref(screen),
                            &mut Zoom::fit(),
                            &mut events,
                        );
                        child.input(|i| i.viewport().close_requested())
                    },
                );
                if close {
                    self.controls.release(&mut events);
                    self.view = View::Combined;
                    ctx.request_repaint();
                    break;
                }
            }
        }
        events
    }
}

fn fullscreen_button(ui: &mut egui::Ui) {
    let fullscreen = ui.input(|i| i.viewport().fullscreen == Some(true));
    let label = if fullscreen {
        "Exit full screen  Esc"
    } else {
        "Full screen"
    };
    if ui.button(label).clicked() || (fullscreen && ui.input(|i| i.key_pressed(Key::Escape))) {
        ui.ctx()
            .send_viewport_cmd(egui::ViewportCommand::Fullscreen(!fullscreen));
    }
}

struct Zoom {
    factor: f32,
    offset: Vec2,
    panning: bool,
    /// Stretch the remote screen to the whole canvas, like RDP smart sizing.
    stretch: bool,
}

impl Zoom {
    fn fit() -> Self {
        Self {
            factor: 1.0,
            offset: Vec2::ZERO,
            panning: false,
            stretch: false,
        }
    }

    /// Back to fit, keeping the Fill choice.
    fn reset(&mut self) {
        let stretch = self.stretch;
        *self = Self::fit();
        self.stretch = stretch;
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        if ui.button("Fit").clicked() {
            self.reset();
        }
        ui.toggle_value(&mut self.stretch, "Fill").on_hover_text(
            "Stretch the remote screen to fill the window, like RDP. Removes the black bars; \
             the picture is slightly distorted when the aspect ratios differ.",
        );
        ui.add(
            egui::Slider::new(&mut self.factor, 1.0..=5.0)
                .suffix("×")
                .fixed_decimals(1),
        );
        if self.factor == 1.0 {
            self.reset();
        } else {
            ui.toggle_value(&mut self.panning, "Pan")
                .on_hover_text("Drag the view. Turn Pan off to resume control.");
        }
    }

    fn transform(&mut self, canvas: Rect, screens: &[Screen]) -> egui::emath::RectTransform {
        let bounds = screens
            .iter()
            .fold(Rect::NOTHING, |r, screen| r.union(screen.rect()));
        if self.stretch {
            return egui::emath::RectTransform::from_to(bounds, canvas);
        }
        let fit = (canvas.width() / bounds.width()).min(canvas.height() / bounds.height());
        let size = bounds.size() * fit * self.factor;
        let limit = ((size - canvas.size()) * 0.5).max(Vec2::ZERO);
        self.offset = self.offset.clamp(-limit, limit);
        let destination = Rect::from_center_size(canvas.center() + self.offset, size);
        egui::emath::RectTransform::from_to(bounds, destination)
    }
}

struct Layout<'a> {
    screens: &'a [Screen],
    canvas: Rect,
    transform: egui::emath::RectTransform,
}

impl Layout<'_> {
    fn paint(&self, painter: &egui::Painter) {
        for screen in self.screens {
            let rect = self.transform.transform_rect(screen.rect());
            if let Some(texture) = &screen.texture {
                let uv = Rect::from_min_max(Pos2::ZERO, pos2(1.0, 1.0));
                painter.image(texture.id(), rect, uv, Color32::WHITE);
            }
            if !screen.ready {
                painter.rect_filled(rect, 0.0, Color32::from_rgb(24, 32, 43));
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Receiving screen…",
                    egui::FontId::proportional(15.0),
                    Color32::LIGHT_GRAY,
                );
            }
        }
    }

    fn hit(&self, pos: Pos2) -> Option<Input> {
        if !self.canvas.contains(pos) {
            return None;
        }
        let remote = self.transform.inverse().transform_pos(pos).floor();
        // Half-open edges ensure a shared boundary belongs to exactly one monitor.
        self.screens
            .iter()
            .any(|screen| {
                let rect = screen.rect();
                screen.ready
                    && rect.contains(remote)
                    && remote.x < rect.max.x
                    && remote.y < rect.max.y
            })
            .then_some(Input::Move {
                x: remote.x as i32,
                y: remote.y as i32,
            })
    }
}

#[derive(Default)]
struct Controls {
    active: Option<ViewportId>,
    modifiers: Modifiers,
}

impl Controls {
    fn release(&mut self, events: &mut Vec<Input>) {
        if self.active.take().is_some() {
            events.push(Input::Release);
            self.modifiers = Modifiers::NONE;
        }
    }

    fn canvas(
        &mut self,
        ctx: &Context,
        screens: &[Screen],
        zoom: &mut Zoom,
        events: &mut Vec<Input>,
    ) {
        let id = ctx.viewport_id();
        let frame = egui::Frame::NONE.fill(Color32::from_rgb(9, 13, 19));
        egui::CentralPanel::default().frame(frame).show(ctx, |ui| {
            let response = ui.allocate_response(ui.available_size(), egui::Sense::click_and_drag());
            if self.active == Some(id)
                && (!response.has_focus() || zoom.panning || !response.rect.is_positive())
            {
                self.release(events);
            }
            if !response.rect.is_positive() {
                return;
            }
            if zoom.panning {
                zoom.offset += response.drag_delta();
            }
            let layout = Layout {
                screens,
                canvas: response.rect,
                transform: zoom.transform(response.rect, screens),
            };
            layout.paint(ui.painter());
            if zoom.panning {
                response.on_hover_cursor(egui::CursorIcon::Grab);
                return;
            }
            ctx.input(|i| self.forward(id, i, &layout, events));
            if self.active == Some(id) {
                response.request_focus();
                ui.memory_mut(|m| {
                    m.set_focus_lock_filter(
                        response.id,
                        egui::EventFilter {
                            tab: true,
                            horizontal_arrows: true,
                            vertical_arrows: true,
                            escape: true,
                        },
                    )
                });
            }
        });
    }

    fn forward(
        &mut self,
        id: ViewportId,
        input: &egui::InputState,
        layout: &Layout<'_>,
        out: &mut Vec<Input>,
    ) {
        if !input.focused {
            if self.active == Some(id) {
                self.release(out);
            }
            return;
        }
        for event in &input.events {
            if let Event::PointerButton {
                pos,
                button,
                pressed: true,
                modifiers,
            } = *event
            {
                let Some(button) = button_number(button) else {
                    continue;
                };
                let Some(position) = layout.hit(pos) else {
                    self.release(out);
                    continue;
                };
                if self.active != Some(id) {
                    self.release(out);
                    self.active = Some(id);
                }
                self.sync_modifiers(modifiers, out);
                move_pointer(out, position);
                out.push(Input::Button { button, down: true });
                continue;
            }
            if self.active != Some(id) {
                continue;
            }
            match *event {
                Event::PointerMoved(pos) => {
                    if let Some(position) = layout.hit(pos) {
                        move_pointer(out, position);
                    } else if !layout.canvas.contains(pos) {
                        self.release(out);
                    }
                }
                Event::PointerButton {
                    pos,
                    button,
                    pressed: false,
                    ..
                } => {
                    if let Some(button) = button_number(button) {
                        if let Some(position) = layout.hit(pos) {
                            move_pointer(out, position);
                        }
                        out.push(Input::Button {
                            button,
                            down: false,
                        });
                    }
                }
                Event::MouseWheel {
                    unit,
                    delta,
                    modifiers,
                } => {
                    if let Some(position) =
                        input.pointer.hover_pos().and_then(|pos| layout.hit(pos))
                    {
                        self.sync_modifiers(modifiers, out);
                        move_pointer(out, position);
                        let units = match unit {
                            MouseWheelUnit::Line => 120.0,
                            MouseWheelUnit::Page => 360.0,
                            MouseWheelUnit::Point => 3.0,
                        };
                        let delta = (delta.y * units).round().clamp(-1200.0, 1200.0) as i32;
                        if delta != 0 {
                            out.push(Input::Wheel { delta });
                        }
                    }
                }
                Event::Key {
                    key: Key::Escape, ..
                } if input.viewport().fullscreen == Some(true) => self.release(out),
                Event::Key {
                    key,
                    physical_key,
                    pressed,
                    modifiers,
                    ..
                } => {
                    if let Some(vk) = virtual_key(physical_key.unwrap_or(key)) {
                        self.sync_modifiers(modifiers, out);
                        out.push(Input::Key { vk, down: pressed });
                    }
                }
                Event::Copy | Event::Cut | Event::Paste(_) => {
                    // Egui replaces the original shortcut with a semantic event.
                    let vk = match event {
                        Event::Copy => b'C',
                        Event::Cut => b'X',
                        _ => b'V',
                    } as u16;
                    self.sync_modifiers(Modifiers::CTRL, out);
                    out.push(Input::Key { vk, down: true });
                    out.push(Input::Key { vk, down: false });
                }
                Event::PointerGone | Event::WindowFocused(false) => self.release(out),
                _ => {}
            }
        }
        if self.active == Some(id) {
            self.sync_modifiers(input.modifiers, out);
        }
    }

    fn sync_modifiers(&mut self, modifiers: Modifiers, out: &mut Vec<Input>) {
        for (vk, old, down) in [
            (0x10, self.modifiers.shift, modifiers.shift),
            (0x11, self.modifiers.ctrl, modifiers.ctrl),
            (0x12, self.modifiers.alt, modifiers.alt),
        ] {
            if old != down {
                out.push(Input::Key { vk, down });
            }
        }
        self.modifiers = modifiers;
    }
}

fn move_pointer(out: &mut Vec<Input>, movement: Input) {
    if let Some(last @ Input::Move { .. }) = out.last_mut() {
        *last = movement;
    } else {
        out.push(movement);
    }
}

fn button_number(button: PointerButton) -> Option<u8> {
    match button {
        PointerButton::Primary => Some(0),
        PointerButton::Secondary => Some(1),
        PointerButton::Middle => Some(2),
        _ => None,
    }
}

fn virtual_key(key: Key) -> Option<u16> {
    Some(match key {
        Key::Backspace => 0x08,
        Key::Tab => 0x09,
        Key::Enter => 0x0d,
        Key::Escape => 0x1b,
        Key::Space => 0x20,
        Key::PageUp => 0x21,
        Key::PageDown => 0x22,
        Key::End => 0x23,
        Key::Home => 0x24,
        Key::ArrowLeft => 0x25,
        Key::ArrowUp => 0x26,
        Key::ArrowRight => 0x27,
        Key::ArrowDown => 0x28,
        Key::Insert => 0x2d,
        Key::Delete => 0x2e,
        Key::Semicolon | Key::Colon => 0xba,
        Key::Equals | Key::Plus => 0xbb,
        Key::Comma => 0xbc,
        Key::Minus => 0xbd,
        Key::Period => 0xbe,
        Key::Slash | Key::Questionmark => 0xbf,
        Key::Backtick => 0xc0,
        Key::OpenBracket | Key::OpenCurlyBracket => 0xdb,
        Key::Backslash | Key::Pipe => 0xdc,
        Key::CloseBracket | Key::CloseCurlyBracket => 0xdd,
        Key::Quote => 0xde,
        k if (Key::A..=Key::Z).contains(&k) => 0x41 + k as u16 - Key::A as u16,
        k if (Key::Num0..=Key::Num9).contains(&k) => 0x30 + k as u16 - Key::Num0 as u16,
        k if (Key::F1..=Key::F24).contains(&k) => 0x70 + k as u16 - Key::F1 as u16,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_test_respects_negative_origins_gaps_and_local_scaling() {
        let mut viewer = Viewer::new(vec![
            Monitor {
                x: -1600,
                y: -200,
                width: 1600,
                height: 1200,
            },
            Monitor {
                x: 0,
                y: 0,
                width: 1600,
                height: 900,
            },
        ]);
        for screen in &mut viewer.screens {
            screen.ready = true;
        }
        let screens = &viewer.screens;
        for scale in [1.0, 1.25, 2.0] {
            let canvas = Rect::from_min_size(Pos2::ZERO, vec2(1600.0, 800.0) / scale);
            let layout = Layout {
                screens,
                canvas,
                transform: Zoom::fit().transform(canvas, screens),
            };
            let hit = |x, y| layout.hit(pos2(x / scale, y / scale));
            assert_eq!(hit(400.0, 400.0), Some(Input::Move { x: -800, y: 400 }));
            assert_eq!(hit(800.0, 400.0), Some(Input::Move { x: 0, y: 400 }));
            assert_eq!(hit(1200.0, 400.0), Some(Input::Move { x: 800, y: 400 }));
            assert_eq!(hit(1200.0, 150.0), None);
            assert_eq!(hit(1600.0, 400.0), None);
            assert_eq!(hit(10.0, 80.0), None);
        }
    }

    #[test]
    fn focused_input_requires_completed_screen_and_releases_on_blur() {
        let ctx = Context::default();
        let mut viewer = Viewer::new(vec![Monitor {
            x: 0,
            y: 0,
            width: 8,
            height: 4,
        }]);
        let frame = |viewer: &mut Viewer, focused, events| {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 600.0))),
                focused,
                events,
                ..Default::default()
            };
            let mut result = Vec::new();
            let _ = ctx.run(raw, |ctx| result.extend(viewer.show(ctx)));
            result
        };
        let button = |pressed| Event::PointerButton {
            pos: pos2(500.0, 300.0),
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        let press = Event::Key {
            key: Key::Z,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::CTRL,
        };
        let patch = ColorImage::new([4, 4], Color32::RED);
        viewer.update(&ctx, 0, [0, 0], patch.clone());
        assert!(frame(&mut viewer, true, vec![button(true), button(false)]).is_empty());
        viewer.update(&ctx, 0, [4, 0], patch);
        assert!(frame(&mut viewer, true, vec![press.clone()]).is_empty());
        let click = frame(&mut viewer, true, vec![button(true)]);
        assert!(matches!(
            click.as_slice(),
            [
                Input::Move { .. },
                Input::Button {
                    button: 0,
                    down: true
                }
            ]
        ));
        let keys = frame(&mut viewer, true, vec![press.clone()]);
        assert!(keys.starts_with(&[
            Input::Key {
                vk: 0x11,
                down: true
            },
            Input::Key {
                vk: 0x5a,
                down: true
            }
        ]));
        assert_eq!(frame(&mut viewer, false, vec![]), vec![Input::Release]);
        assert!(frame(&mut viewer, true, vec![press]).is_empty());
        frame(&mut viewer, true, vec![button(true)]);
        assert_eq!(viewer.pause(), vec![Input::Release]);
        assert!(viewer.pause().is_empty());
    }
}
