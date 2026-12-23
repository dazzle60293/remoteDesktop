use std::io::Error;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result, anyhow, bail, ensure};
use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, RegisterHotKey, UnregisterHotKey, VK_F8,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MSG, MWMO_INPUTAVAILABLE, MsgWaitForMultipleObjectsEx, PM_REMOVE, PeekMessageW, QS_HOTKEY,
    WM_HOTKEY,
};

const STOP: i32 = 1;

enum Wake {
    Cancel,
    Press,
}

fn wait(cancel: &OwnedHandle) -> Result<Wake> {
    let handle = cancel.as_raw_handle();
    let mut message = MSG::default();
    loop {
        let status = unsafe {
            MsgWaitForMultipleObjectsEx(1, &handle, INFINITE, QS_HOTKEY, MWMO_INPUTAVAILABLE)
        };
        if status == WAIT_OBJECT_0 {
            return Ok(Wake::Cancel);
        }
        if status == WAIT_FAILED {
            return Err(Error::last_os_error()).context("Cannot wait for Ctrl+Shift+F8");
        }
        ensure!(
            status == WAIT_OBJECT_0 + 1,
            "Unexpected hotkey wait status {status}"
        );
        // Windows can wake a thread for system events without delivering a hotkey.
        if unsafe { PeekMessageW(&mut message, null_mut(), WM_HOTKEY, WM_HOTKEY, PM_REMOVE) } != 0 {
            ensure!(
                message.message == WM_HOTKEY && message.wParam == STOP as usize,
                "The emergency key listener was interrupted"
            );
            return Ok(Wake::Press);
        }
    }
}

pub struct Hotkey {
    cancel: OwnedHandle,
    worker: Option<JoinHandle<Result<()>>>,
}

fn join(worker: JoinHandle<Result<()>>) -> Result<()> {
    worker
        .join()
        .map_err(|_| anyhow!("The emergency key listener crashed"))?
}

impl Drop for Hotkey {
    fn drop(&mut self) {
        if unsafe { SetEvent(self.cancel.as_raw_handle()) } == 0 {
            eprintln!(
                "Cannot cancel the emergency key listener: {}",
                Error::last_os_error()
            );
            return;
        }
        if let Some(worker) = self.worker.take()
            && worker.thread().id() != thread::current().id()
            && let Err(error) = join(worker)
        {
            eprintln!("{error:#}");
        }
    }
}

pub fn register(stop: impl FnOnce() + Send + 'static) -> Result<Hotkey> {
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return Err(Error::last_os_error()).context("Cannot create the hotkey shutdown event");
    }
    let cancel = unsafe { OwnedHandle::from_raw_handle(event) };
    let listener = cancel.try_clone()?;
    let (ready, started) = mpsc::sync_channel(0);
    let worker = thread::Builder::new()
        .name("emergency-stop".into())
        .spawn(move || {
            let modifiers = MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT;
            if unsafe { RegisterHotKey(null_mut(), STOP, modifiers, VK_F8.into()) } == 0 {
                return Err(Error::last_os_error()).context("Cannot reserve Ctrl+Shift+F8");
            }

            let wake = ready
                .send(())
                .context("The sharing session ended")
                .and_then(|()| wait(&listener));
            let removed = unsafe { UnregisterHotKey(null_mut(), STOP) };
            if !matches!(wake, Ok(Wake::Cancel)) {
                stop();
            }
            wake?;
            ensure!(removed != 0, "Cannot unregister Ctrl+Shift+F8");
            Ok(())
        })?;

    // Never let the caller approve sharing until the key is reserved.
    if started.recv().is_err() {
        join(worker)?;
        bail!("The emergency key listener stopped before registration");
    }
    Ok(Hotkey {
        cancel,
        worker: Some(worker),
    })
}
