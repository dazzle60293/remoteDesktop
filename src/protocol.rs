use std::io::{Read, Write};

use anyhow::{Context, Result, bail, ensure};
use egui::ColorImage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Monitor {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Move { x: i32, y: i32 },
    Button { button: u8, down: bool },
    Wheel { delta: i32 },
    Key { vk: u16, down: bool },
    Release,
}

pub const MAX_EVENTS: usize = 512;
pub const MAX_TEXT: usize = 16 * 1024;
const MAX_MONITORS: usize = 12;
const MAX_PIXELS: u64 = 36_000_000;
const TILE: usize = 384;
const MAX_JPEG: usize = 1 << 20;
const MAX_UPDATE: usize = 96 << 20;
const END_FRAME: u16 = u16::MAX;

fn bytes<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut buf = [0; N];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn byte(r: &mut impl Read) -> Result<u8> {
    Ok(bytes::<1>(r)?[0])
}

fn flag(r: &mut impl Read) -> Result<bool> {
    match byte(r)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => bail!("Invalid boolean in input event"),
    }
}

fn read_i32(r: &mut impl Read) -> Result<i32> {
    Ok(i32::from_le_bytes(bytes(r)?))
}

fn read_u16(r: &mut impl Read) -> Result<u16> {
    Ok(u16::from_le_bytes(bytes(r)?))
}

pub fn check_layout(monitors: &[Monitor]) -> Result<()> {
    ensure!(
        (1..=MAX_MONITORS).contains(&monitors.len()),
        "Need 1 to {MAX_MONITORS} displays"
    );
    let mut pixels = 0;
    for m in monitors {
        ensure!(
            (1..=8192).contains(&m.width) && (1..=8192).contains(&m.height),
            "Unsupported monitor dimensions"
        );
        ensure!(
            m.x.unsigned_abs() <= 65536 && m.y.unsigned_abs() <= 65536,
            "Invalid display origin"
        );
        pixels += u64::from(m.width) * u64::from(m.height);
    }
    ensure!(
        pixels <= MAX_PIXELS,
        "Combined desktop exceeds 36 megapixels"
    );
    Ok(())
}

pub fn write_layout(w: &mut impl Write, monitors: &[Monitor]) -> Result<()> {
    check_layout(monitors)?;
    w.write_all(&[monitors.len() as u8])?;
    for m in monitors {
        w.write_all(&m.x.to_le_bytes())?;
        w.write_all(&m.y.to_le_bytes())?;
        w.write_all(&(m.width as u16).to_le_bytes())?;
        w.write_all(&(m.height as u16).to_le_bytes())?;
    }
    w.flush()?;
    Ok(())
}

pub fn read_layout(r: &mut impl Read) -> Result<Vec<Monitor>> {
    let count = usize::from(byte(r)?);
    ensure!((1..=MAX_MONITORS).contains(&count), "Invalid monitor count");
    let mut monitors = Vec::with_capacity(count);
    for _ in 0..count {
        monitors.push(Monitor {
            x: read_i32(r)?,
            y: read_i32(r)?,
            width: read_u16(r)?.into(),
            height: read_u16(r)?.into(),
        });
    }
    check_layout(&monitors)?;
    Ok(monitors)
}

pub fn write_text(w: &mut impl Write, text: &str) -> Result<()> {
    ensure!(
        text.len() <= MAX_TEXT && !text.contains('\0'),
        "Clipboard text exceeds 16 KiB or includes NUL"
    );
    w.write_all(&(text.len() as u16).to_le_bytes())?;
    w.write_all(text.as_bytes())?;
    Ok(())
}

pub fn read_text(r: &mut impl Read) -> Result<String> {
    let len = usize::from(read_u16(r)?);
    ensure!(len <= MAX_TEXT, "Clipboard text exceeds 16 KiB");
    let mut text = vec![0; len];
    r.read_exact(&mut text)?;
    ensure!(!text.contains(&0), "Invalid clipboard text");
    Ok(String::from_utf8(text)?)
}

pub fn write_input(w: &mut impl Write, events: &[Input]) -> Result<()> {
    ensure!(events.len() <= MAX_EVENTS, "Too many input events");
    w.write_all(&(events.len() as u16).to_le_bytes())?;
    for event in events {
        match *event {
            Input::Move { x, y } => {
                w.write_all(&[0])?;
                w.write_all(&x.to_le_bytes())?;
                w.write_all(&y.to_le_bytes())?;
            }
            Input::Button { button, down } => w.write_all(&[1, button, down as u8])?,
            Input::Wheel { delta } => {
                w.write_all(&[2])?;
                w.write_all(&delta.to_le_bytes())?;
            }
            Input::Key { vk, down } => {
                w.write_all(&[3])?;
                w.write_all(&vk.to_le_bytes())?;
                w.write_all(&[down as u8])?;
            }
            Input::Release => w.write_all(&[4])?,
        }
    }
    Ok(())
}

pub fn read_input(r: &mut impl Read, monitors: &[Monitor]) -> Result<Vec<Input>> {
    let count = usize::from(read_u16(r)?);
    ensure!(count <= MAX_EVENTS, "Input limit exceeded");
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        events.push(match byte(r)? {
            0 => {
                let x = read_i32(r)?;
                let y = read_i32(r)?;
                ensure!(
                    monitors.iter().any(|m| {
                        (m.x..m.x + m.width as i32).contains(&x)
                            && (m.y..m.y + m.height as i32).contains(&y)
                    }),
                    "Pointer outside shared desktop"
                );
                Input::Move { x, y }
            }
            1 => {
                let button = byte(r)?;
                ensure!(button <= 2, "Invalid mouse button");
                Input::Button {
                    button,
                    down: flag(r)?,
                }
            }
            2 => {
                let delta = read_i32(r)?;
                ensure!(delta.unsigned_abs() <= 12000, "Invalid wheel movement");
                Input::Wheel { delta }
            }
            3 => {
                let vk = read_u16(r)?;
                ensure!(
                    (8..=254).contains(&vk) && !matches!(vk, 0xe5 | 0xe7),
                    "Invalid virtual key"
                );
                Input::Key { vk, down: flag(r)? }
            }
            4 => Input::Release,
            _ => bail!("Unknown input type"),
        });
    }
    Ok(events)
}

#[derive(Clone, Copy)]
struct Tile {
    monitor: usize,
    x: usize,
    y: usize,
    width: usize,
    height: usize,
}

fn tiles(monitors: &[Monitor]) -> Vec<Tile> {
    let mut tiles = Vec::new();
    for (monitor, m) in monitors.iter().enumerate() {
        for y in (0..m.height as usize).step_by(TILE) {
            for x in (0..m.width as usize).step_by(TILE) {
                tiles.push(Tile {
                    monitor,
                    x,
                    y,
                    width: TILE.min(m.width as usize - x),
                    height: TILE.min(m.height as usize - y),
                });
            }
        }
    }
    tiles
}

pub struct Encoder {
    layout: Vec<Monitor>,
    grid: Vec<Tile>,
    previous: Vec<Vec<u8>>,
    rgb: Vec<u8>,
    jpeg: Vec<u8>,
}

impl Encoder {
    pub fn new(monitors: &[Monitor]) -> Self {
        Self {
            layout: monitors.to_vec(),
            grid: tiles(monitors),
            previous: vec![Vec::new(); monitors.len()],
            rgb: Vec::with_capacity(TILE * TILE * 3),
            jpeg: Vec::with_capacity(MAX_JPEG),
        }
    }

    pub fn frame(
        &mut self,
        w: &mut impl Write,
        monitors: &[Monitor],
        mut capture: impl FnMut(&Monitor) -> Result<Vec<u8>>,
    ) -> Result<()> {
        ensure!(monitors == self.layout, "Capture layout changed");
        let mut next = 0;
        let mut size = 0;
        for (idx, m) in monitors.iter().enumerate() {
            let image = capture(m)?;
            let stride = m.width as usize * 3;
            ensure!(
                image.len() == stride * m.height as usize,
                "Incomplete capture"
            );
            let prev = &self.previous[idx];
            while next < self.grid.len() && self.grid[next].monitor == idx {
                let tile = self.grid[next];
                let index = next;
                next += 1;
                let rows = (tile.y..tile.y + tile.height).map(|y| {
                    let offset = y * stride + tile.x * 3;
                    offset..offset + tile.width * 3
                });
                if !prev.is_empty() && rows.clone().all(|row| image[row.clone()] == prev[row]) {
                    continue;
                }
                self.rgb.clear();
                for row in rows {
                    self.rgb.extend_from_slice(&image[row]);
                }
                self.jpeg.clear();
                let mut encoder = jpeg_encoder::Encoder::new(&mut self.jpeg, 85);
                encoder.set_sampling_factor(jpeg_encoder::SamplingFactor::F_1_1);
                encoder.encode(
                    &self.rgb,
                    tile.width as u16,
                    tile.height as u16,
                    jpeg_encoder::ColorType::Rgb,
                )?;
                size += self.jpeg.len();
                ensure!(
                    self.jpeg.len() <= MAX_JPEG && size <= MAX_UPDATE,
                    "Encoded desktop update too large"
                );
                w.write_all(&(index as u16).to_le_bytes())?;
                w.write_all(&(self.jpeg.len() as u32).to_le_bytes())?;
                w.write_all(&self.jpeg)?;
            }
            self.previous[idx] = image;
        }
        w.write_all(&END_FRAME.to_le_bytes())?;
        w.flush()?;
        Ok(())
    }
}

pub struct Patch {
    pub monitor: usize,
    pub position: [usize; 2],
    pub image: ColorImage,
}

pub struct Decoder {
    grid: Vec<Tile>,
    first: bool,
    jpeg: Vec<u8>,
}

impl Decoder {
    pub fn new(monitors: &[Monitor]) -> Self {
        Self {
            grid: tiles(monitors),
            first: true,
            jpeg: Vec::new(),
        }
    }

    pub fn frame(
        &mut self,
        r: &mut impl Read,
        mut draw: impl FnMut(Patch) -> Result<()>,
    ) -> Result<()> {
        let mut next = 0;
        let mut size = 0;
        loop {
            let id = read_u16(r)?;
            if id == END_FRAME {
                ensure!(
                    !self.first || next == self.grid.len(),
                    "Incomplete first frame"
                );
                self.first = false;
                return Ok(());
            }
            let id = usize::from(id);
            ensure!(
                id >= next && (!self.first || id == next),
                "Invalid tile order"
            );
            next = id + 1;
            let t = self.grid.get(id).context("Invalid tile number")?;
            let len = u32::from_le_bytes(bytes(r)?) as usize;
            ensure!((1..=MAX_JPEG).contains(&len), "Invalid JPEG size");
            size += len;
            ensure!(size <= MAX_UPDATE, "Desktop update too large");
            self.jpeg.resize(len, 0);
            r.read_exact(&mut self.jpeg)?;
            let mut decoder = jpeg_decoder::Decoder::new(self.jpeg.as_slice());
            decoder.set_max_decoding_buffer_size(TILE * TILE * 4);
            decoder.read_info()?;
            let info = decoder.info().context("Missing JPEG header")?;
            ensure!(
                usize::from(info.width) == t.width
                    && usize::from(info.height) == t.height
                    && info.pixel_format == jpeg_decoder::PixelFormat::RGB24,
                "Invalid JPEG dimensions or color format"
            );
            let pixels = decoder.decode()?;
            ensure!(
                pixels.len() == t.width * t.height * 3,
                "Wrong decoded buffer size"
            );
            draw(Patch {
                monitor: t.monitor,
                position: [t.x, t.y],
                image: ColorImage::from_rgb([t.width, t.height], &pixels),
            })?;
        }
    }
}
