//! Windows clipboard text and the "Send file" picker.

use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::thread::sleep;
use std::time::Duration;

use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
    IsClipboardFormatAvailable, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_ALLOWMULTISELECT, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

const CF_UNICODETEXT: u32 = 13;

/// Changes whenever any program changes the clipboard.
pub fn sequence() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

fn open() -> bool {
    // Another program may hold the clipboard for a few milliseconds.
    for _ in 0..8 {
        if unsafe { OpenClipboard(null_mut()) } != 0 {
            return true;
        }
        sleep(Duration::from_millis(10));
    }
    false
}

pub fn read_text() -> Option<String> {
    if !open() {
        return None;
    }
    let text = (|| {
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
            return None;
        }
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if handle.is_null() {
            return None;
        }
        let chars = unsafe { GlobalSize(handle) } / 2;
        let pointer = unsafe { GlobalLock(handle) }.cast::<u16>();
        if pointer.is_null() {
            return None;
        }
        let wide = unsafe { std::slice::from_raw_parts(pointer, chars) };
        let end = wide.iter().position(|c| *c == 0).unwrap_or(wide.len());
        let text = String::from_utf16_lossy(&wide[..end]);
        unsafe { GlobalUnlock(handle) };
        Some(text)
    })();
    unsafe { CloseClipboard() };
    text
}

pub fn set_text(text: &str) -> bool {
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let bytes = wide.len() * 2;
    let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) };
    if memory.is_null() {
        return false;
    }
    let pointer = unsafe { GlobalLock(memory) }.cast::<u16>();
    if pointer.is_null() {
        unsafe { GlobalFree(memory) };
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), pointer, wide.len());
        GlobalUnlock(memory);
    }
    if !open() {
        unsafe { GlobalFree(memory) };
        return false;
    }
    unsafe { EmptyClipboard() };
    let stored = unsafe { SetClipboardData(CF_UNICODETEXT, memory) };
    if stored.is_null() {
        // Ownership moves to the clipboard only on success.
        unsafe { GlobalFree(memory) };
    }
    unsafe { CloseClipboard() };
    !stored.is_null()
}

/// Shows the Windows "Open" dialog and returns the chosen files; empty if cancelled.
pub fn pick_files() -> Vec<PathBuf> {
    let mut buffer = vec![0u16; 64 * 1024];
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        lpstrFile: buffer.as_mut_ptr(),
        nMaxFile: buffer.len() as u32,
        lpstrTitle: windows_sys::w!("Choose files to send"),
        lpstrFilter: null(),
        Flags: OFN_ALLOWMULTISELECT
            | OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_HIDEREADONLY,
        ..unsafe { std::mem::zeroed() }
    };
    if unsafe { GetOpenFileNameW(&mut dialog) } == 0 {
        return Vec::new();
    }
    parse_selection(&buffer)
}

/// One path, or `directory\0name1\0name2\0\0` for several.
fn parse_selection(buffer: &[u16]) -> Vec<PathBuf> {
    let mut parts = buffer
        .split(|c| *c == 0)
        .take_while(|part| !part.is_empty())
        .map(String::from_utf16_lossy);
    let Some(first) = parts.next() else {
        return Vec::new();
    };
    let directory = PathBuf::from(first);
    let names: Vec<String> = parts.collect();
    if names.is_empty() {
        vec![directory]
    } else {
        names.into_iter().map(|n| directory.join(n)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(parts: &[&str]) -> Vec<u16> {
        let mut out: Vec<u16> = Vec::new();
        for part in parts {
            out.extend(part.encode_utf16());
            out.push(0);
        }
        out.push(0);
        out.resize(out.len() + 8, 0);
        out
    }

    #[test]
    fn the_dialog_buffer_gives_one_or_many_paths() {
        assert_eq!(
            parse_selection(&wide(&[r"C:\a\b.txt"])),
            [PathBuf::from(r"C:\a\b.txt")]
        );
        assert_eq!(
            parse_selection(&wide(&[r"C:\dir", "x.txt", "y z.bin"])),
            [
                PathBuf::from(r"C:\dir").join("x.txt"),
                PathBuf::from(r"C:\dir").join("y z.bin")
            ]
        );
        assert!(parse_selection(&wide(&[])).is_empty());
    }
}
