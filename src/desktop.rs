use std::io::Error;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use anyhow::{Context, Result, ensure};
use windows_sys::Win32::Foundation::{LPARAM, RECT};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSActive, WTSConnectState, WTSFreeMemory,
    WTSQuerySessionInformationW,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_READOBJECTS, GetThreadDesktop, GetUserObjectInformationW, HDESK,
    OpenInputDesktop, UOI_NAME,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::protocol::{Input, Monitor};

fn check(ok: i32, operation: &'static str) -> Result<()> {
    if ok == 0 {
        return Err(Error::last_os_error()).context(operation);
    }
    Ok(())
}

fn check_normal_desktop(desktop: HDESK) -> Result<()> {
    let mut name = [0u16; 256];
    check(
        unsafe {
            GetUserObjectInformationW(
                desktop,
                UOI_NAME,
                name.as_mut_ptr().cast(),
                size_of_val(&name) as u32,
                null_mut(),
            )
        },
        "Cannot identify the interactive desktop",
    )?;
    let end = name
        .iter()
        .position(|v| *v == 0)
        .context("Invalid desktop name")?;
    ensure!(
        String::from_utf16(&name[..end])?.eq_ignore_ascii_case("Default"),
        "Windows locked or switched desktops"
    );
    Ok(())
}

pub fn session_available() -> Result<()> {
    let current = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    ensure!(!current.is_null(), "No desktop is attached to this thread");
    check_normal_desktop(current)?;
    let active = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    ensure!(
        !active.is_null(),
        "The input desktop is unavailable or locked"
    );
    let _close = Cleanup("CloseDesktop", || unsafe { CloseDesktop(active) });
    check_normal_desktop(active)
}

fn check_connected() -> Result<()> {
    // A disconnected session can still report its last input desktop.
    let mut buffer = null_mut();
    let mut size = 0;
    check(
        unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                WTS_CURRENT_SESSION,
                WTSConnectState,
                &mut buffer,
                &mut size,
            )
        },
        "Cannot check Windows session state",
    )?;
    ensure!(!buffer.is_null(), "Missing Windows session state");
    let _cleanup = Cleanup("WTSFreeMemory", || {
        unsafe { WTSFreeMemory(buffer.cast()) };
        1
    });
    ensure!(
        size as usize >= size_of::<i32>()
            && unsafe { buffer.cast::<i32>().read_unaligned() } == WTSActive,
        "Windows session disconnected"
    );
    Ok(())
}

pub fn monitors() -> Result<Vec<Monitor>> {
    check_connected()?;
    unsafe extern "system" fn collect(_: HMONITOR, _: HDC, bounds: *mut RECT, data: LPARAM) -> i32 {
        // EnumDisplayMonitors invokes this callback synchronously for each visible rectangle.
        unsafe { (*(data as *mut Vec<RECT>)).push(*bounds) };
        1
    }

    let mut bounds = Vec::<RECT>::new();
    check(
        unsafe {
            EnumDisplayMonitors(
                null_mut(),
                null(),
                Some(collect),
                (&raw mut bounds) as LPARAM,
            )
        },
        "Cannot enumerate Windows displays",
    )?;
    ensure!(!bounds.is_empty(), "No displays are attached");
    bounds.sort_by_key(|r| ((r.left, r.top) != (0, 0), r.top, r.left));
    bounds
        .into_iter()
        .map(|r| {
            ensure!(
                r.right > r.left && r.bottom > r.top,
                "Empty display rectangle"
            );
            Ok(Monitor {
                x: r.left,
                y: r.top,
                width: r.right.abs_diff(r.left),
                height: r.bottom.abs_diff(r.top),
            })
        })
        .collect()
}

struct Cleanup<F: FnMut() -> i32>(&'static str, F);

impl<F: FnMut() -> i32> Drop for Cleanup<F> {
    fn drop(&mut self) {
        if let Err(error) = check((self.1)(), self.0) {
            eprintln!("{error:#}");
        }
    }
}

fn draw_cursor(dc: HDC, monitor: &Monitor) -> Result<()> {
    let mut cursor = CURSORINFO {
        cbSize: size_of::<CURSORINFO>() as u32,
        ..Default::default()
    };
    check(
        unsafe { GetCursorInfo(&mut cursor) },
        "Cannot query the cursor",
    )?;
    if cursor.flags & CURSOR_SHOWING == 0 || cursor.hCursor.is_null() {
        return Ok(());
    }
    let icon = unsafe { CopyIcon(cursor.hCursor) };
    ensure!(!icon.is_null(), "Cannot copy the cursor");
    let _icon = Cleanup("DestroyIcon", || unsafe { DestroyIcon(icon) });
    let mut info = ICONINFO::default();
    check(
        unsafe { GetIconInfo(icon, &mut info) },
        "Cannot query the cursor hotspot",
    )?;
    let _mask = Cleanup("Delete cursor mask", || unsafe {
        DeleteObject(info.hbmMask)
    });
    let _color = (!info.hbmColor.is_null()).then(|| {
        Cleanup("Delete cursor color bitmap", || unsafe {
            DeleteObject(info.hbmColor)
        })
    });
    let x = cursor.ptScreenPos.x - monitor.x - info.xHotspot as i32;
    let y = cursor.ptScreenPos.y - monitor.y - info.yHotspot as i32;
    check(
        unsafe { DrawIconEx(dc, x, y, icon, 0, 0, 0, null_mut(), DI_NORMAL) },
        "Cannot draw the cursor",
    )
}

/// A reusable top-down 32-bit DIB section selected into a memory DC.
struct Surface {
    dc: HDC,
    bitmap: HBITMAP,
    prior: HGDIOBJ,
    bits: *const u8,
    width: i32,
    height: i32,
}

impl Surface {
    fn new(screen: HDC, width: i32, height: i32) -> Result<Self> {
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = null_mut();
        let bitmap =
            unsafe { CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0) };
        ensure!(
            !bitmap.is_null() && !bits.is_null(),
            "Cannot allocate the display bitmap"
        );
        let dc = unsafe { CreateCompatibleDC(screen) };
        if dc.is_null() {
            unsafe { DeleteObject(bitmap) };
            return Err(Error::last_os_error()).context("Cannot create a capture device context");
        }
        let prior = unsafe { SelectObject(dc, bitmap) };
        if prior.is_null() {
            unsafe {
                DeleteDC(dc);
                DeleteObject(bitmap);
            }
            return Err(Error::last_os_error()).context("Cannot select the display bitmap");
        }
        Ok(Self {
            dc,
            bitmap,
            prior,
            bits: bits.cast(),
            width,
            height,
        })
    }
}

impl Drop for Surface {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.prior);
            DeleteDC(self.dc);
            DeleteObject(self.bitmap);
        }
    }
}

thread_local! {
    // Allocating a screen-sized bitmap every frame dominated capture time.
    static SURFACES: std::cell::RefCell<Vec<Surface>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Converts GDI's BGRX rows to packed RGB.
fn bgrx_to_rgb(src: &[u8], out: &mut [u8]) {
    for (rgb, bgrx) in out
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .zip(src.as_chunks::<4>().0)
    {
        *rgb = [bgrx[2], bgrx[1], bgrx[0]];
    }
}

pub fn capture(monitor: &Monitor) -> Result<Vec<u8>> {
    session_available()?;
    let width = i32::try_from(monitor.width)?;
    let height = i32::try_from(monitor.height)?;
    ensure!(width > 0 && height > 0, "Empty capture region");
    let screen = unsafe { GetDC(null_mut()) };
    ensure!(!screen.is_null(), "No screen device context");
    let _screen = Cleanup("ReleaseDC", || unsafe { ReleaseDC(null_mut(), screen) });
    let pixels = width as usize * height as usize;
    let mut rgb = vec![0; pixels * 3];
    SURFACES.with(|cell| -> Result<()> {
        let mut surfaces = cell.borrow_mut();
        let index = match surfaces
            .iter()
            .position(|s| s.width == width && s.height == height)
        {
            Some(index) => index,
            None => {
                surfaces.push(Surface::new(screen, width, height)?);
                surfaces.len() - 1
            }
        };
        let surface = &surfaces[index];
        check(
            unsafe {
                BitBlt(
                    surface.dc,
                    0,
                    0,
                    width,
                    height,
                    screen,
                    monitor.x,
                    monitor.y,
                    SRCCOPY | CAPTUREBLT,
                )
            },
            "Windows cannot capture this display",
        )?;
        draw_cursor(surface.dc, monitor)?;
        // The DIB memory is only coherent once GDI's batched drawing has finished.
        unsafe { GdiFlush() };
        let source = unsafe { std::slice::from_raw_parts(surface.bits, pixels * 4) };
        bgrx_to_rgb(source, &mut rgb);
        Ok(())
    })?;
    session_available()?;
    Ok(rgb)
}

fn absolute_axis(point: i32, origin: i32, extent: i32) -> Result<i32> {
    let offset = i64::from(point) - i64::from(origin);
    ensure!(
        (0..i64::from(extent)).contains(&offset),
        "Pointer outside virtual desktop"
    );
    // Aim at the center of a pixel's interval in the 16-bit absolute coordinate space.
    Ok(((offset * 65536 + 32768) / i64::from(extent)) as i32)
}

fn mouse(dw_flags: MOUSE_EVENT_FLAGS, dx: i32, dy: i32, data: u32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: data,
                dwFlags: dw_flags,
                ..Default::default()
            },
        },
    }
}

fn move_pointer(x: i32, y: i32, monitors: &[Monitor]) -> Result<INPUT> {
    ensure!(
        monitors.iter().any(|m| x >= m.x
            && x.abs_diff(m.x) < m.width
            && y >= m.y
            && y.abs_diff(m.y) < m.height),
        "Pointer outside the shared monitors"
    );
    let metric = |idx| unsafe { GetSystemMetrics(idx) };
    let dx = absolute_axis(x, metric(SM_XVIRTUALSCREEN), metric(SM_CXVIRTUALSCREEN))?;
    let dy = absolute_axis(y, metric(SM_YVIRTUALSCREEN), metric(SM_CYVIRTUALSCREEN))?;
    Ok(mouse(
        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        dx,
        dy,
        0,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Key(u16),
    Button(u8),
}

enum Edge {
    Press,
    Release,
}

impl Held {
    fn input(self, edge: Edge) -> Result<INPUT> {
        match self {
            Self::Button(button) => {
                let flags = match (button, edge) {
                    (0, Edge::Press) => MOUSEEVENTF_LEFTDOWN,
                    (0, Edge::Release) => MOUSEEVENTF_LEFTUP,
                    (1, Edge::Press) => MOUSEEVENTF_RIGHTDOWN,
                    (1, Edge::Release) => MOUSEEVENTF_RIGHTUP,
                    (2, Edge::Press) => MOUSEEVENTF_MIDDLEDOWN,
                    (2, Edge::Release) => MOUSEEVENTF_MIDDLEUP,
                    _ => anyhow::bail!("Invalid mouse button"),
                };
                Ok(mouse(flags, 0, 0, 0))
            }
            Self::Key(vk) => {
                ensure!(
                    (VK_BACK..=VK_OEM_CLEAR).contains(&vk)
                        && !matches!(vk, VK_PACKET | VK_PROCESSKEY),
                    "Invalid virtual key"
                );
                let mut flags = match edge {
                    Edge::Press => 0,
                    Edge::Release => KEYEVENTF_KEYUP,
                };
                if matches!(
                    vk,
                    VK_PRIOR
                        ..=VK_DOWN
                            | VK_SNAPSHOT
                            | VK_INSERT
                            | VK_DELETE
                            | VK_LWIN
                            | VK_RWIN
                            | VK_APPS
                            | VK_DIVIDE
                            | VK_NUMLOCK
                            | VK_RCONTROL
                            | VK_RMENU
                ) {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                Ok(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: vk,
                            dwFlags: flags,
                            ..Default::default()
                        },
                    },
                })
            }
        }
    }
}

fn send(input: INPUT) -> Result<()> {
    ensure!(
        unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) } == 1,
        "Windows refused input. Check the desktop and application permissions."
    );
    Ok(())
}

pub struct Controls {
    held: Vec<Held>,
}

impl Default for Controls {
    fn default() -> Self {
        Self::new()
    }
}

impl Controls {
    pub fn new() -> Self {
        Self {
            held: Vec::with_capacity(16),
        }
    }

    pub fn apply(&mut self, event: &Input, monitors: &[Monitor]) -> Result<()> {
        session_available()?;
        let (button, down) = match *event {
            Input::Move { x, y } => return send(move_pointer(x, y, monitors)?),
            Input::Wheel { delta } => return send(mouse(MOUSEEVENTF_WHEEL, 0, 0, delta as u32)),
            Input::Release => return self.release(),
            Input::Key { vk, down } => (Held::Key(vk), down),
            Input::Button { button, down } => (Held::Button(button), down),
        };
        let held = self.held.iter().position(|key| *key == button);
        if down {
            send(button.input(Edge::Press)?)?;
            if held.is_none() {
                self.held.push(button);
            }
        } else if let Some(index) = held {
            // A stray up event must not release a key held by the local user.
            send(button.input(Edge::Release)?)?;
            self.held.remove(index);
        }
        Ok(())
    }

    pub fn release(&mut self) -> Result<()> {
        while let Some(button) = self.held.last() {
            session_available()?;
            send(button.input(Edge::Release)?)?;
            self.held.pop();
        }
        Ok(())
    }
}

impl Drop for Controls {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            eprintln!("Could not release remote input: {error:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_pointer_round_trips_across_negative_display_origins() -> Result<()> {
        let left = -3840;
        for width in [5760, 6399, 7680, 11520] {
            for x in left..left + width {
                let encoded = absolute_axis(x, left, width)?;
                assert_eq!(left + encoded * width / 65536, x);
            }
            assert!(absolute_axis(left - 1, left, width).is_err());
            assert!(absolute_axis(left + width, left, width).is_err());
        }
        Ok(())
    }

    #[test]
    fn bgrx_rows_become_packed_rgb_without_the_padding_byte() {
        let source = [3, 2, 1, 255, 6, 5, 4, 0, 9, 8, 7, 7, 12, 11, 10, 1];
        let mut out = [0; 12];
        bgrx_to_rgb(&source, &mut out);
        assert_eq!(out, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    }

    /// Run with `--ignored --nocapture`. Captures the live screen into memory and prints timings.
    #[test]
    #[ignore = "benchmark of the live screen"]
    fn bench_capture_and_encode() -> Result<()> {
        use crate::protocol::Encoder;
        use std::time::Instant;
        let monitors = monitors()?;
        for m in &monitors {
            println!("monitor {}x{} at ({},{})", m.width, m.height, m.x, m.y);
            capture(m)?;
            let start = Instant::now();
            for _ in 0..20 {
                capture(m)?;
            }
            println!(
                "  capture: {:.1} ms/frame",
                start.elapsed().as_secs_f64() * 50.0
            );
        }
        let mut encoder = Encoder::new(&monitors);
        for label in ["first (full) frame", "second (unchanged) frame"] {
            let mut sink = Vec::new();
            let start = Instant::now();
            encoder.frame(&mut sink, &monitors, capture)?;
            println!(
                "{label}: {:.1} ms total, {} KB, {}",
                start.elapsed().as_secs_f64() * 1000.0,
                sink.len() / 1024,
                encoder.stats.report().unwrap_or_default()
            );
        }
        Ok(())
    }
}
