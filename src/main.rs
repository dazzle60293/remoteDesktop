#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app;
#[cfg(any(windows, test))]
mod clip;
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod hotkey;
#[cfg(any(windows, test))]
mod protocol;
#[cfg(test)]
mod protocol_tests;
#[cfg(any(windows, test))]
mod session;
#[cfg(any(windows, test))]
mod tls;
#[cfg(any(windows, test))]
mod viewer;
#[cfg(windows)]
mod winclip;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    if let Err(e) = app::run() {
        let message: Vec<u16> = format!("RemoteDesk cannot open its window.\n{e}")
            .encode_utf16()
            .chain([0])
            .collect();
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                message.as_ptr(),
                windows_sys::w!("RemoteDesk"),
                MB_OK | MB_ICONERROR,
            )
        };
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn main() {
    eprintln!("RemoteDesk needs Windows. Use cargo test on Linux.");
    std::process::exit(1);
}
