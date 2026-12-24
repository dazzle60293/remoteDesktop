# RemoteDesk

- Run the same portable `RemoteDesk.exe` on both Windows x64 PCs. The client initiates the connection. The operator accepts it.
- The client shares the signed-in user's desktop and all active monitors. Both people see the same session.
- **On the client, press Ctrl+Shift+F8 or choose Stop sharing to disconnect.**

## Connect

Use this only on a private, trusted LAN or WLAN or a VPN. Connecting starts sharing immediately.

1. On the operator PC, choose **Control another PC** and **Create invitation**. The window shows the listening port, a certificate fingerprint and a **one-time password**: 4 hex characters like `A1B2`, changing every minute.
2. On the client PC, choose **Share this PC**. Enter the operator address as `host:port` (for example `192.168.1.23:28000`; the port defaults to 45880) and the current password, then click **Connect**.
3. A correct password starts sharing all displays with remote control at once. There are no approval buttons. The sharing window shows the operator fingerprint, the **Stop sharing** button and the Ctrl+Shift+F8 stop key, and it can be minimized.

Operator view: **Fill** stretches the remote screen to the whole window (like RDP smart sizing); in full screen the toolbars appear only when the pointer touches the top edge, and Esc leaves full screen.
The sharing PC appends frame timings (fps, capture, diff, encode, KB/s) to `%TEMP%\RemoteDesk-perf.log` about every two seconds.

Clipboard and files (either direction, while connected):
- **Sync clipboard** (toolbar, on by default) sends text you copy after connecting to the other PC's clipboard, up to 256 KB. Text copied before connecting is never sent.
- **Send file…** or drag files or folders onto the window. They arrive in `Downloads\RemoteDesk` on the other PC; **Open folder** shows them. Limits: 10,000 files and 512 MB per transfer. Names are validated (no `..`, drive letters or reserved Windows names), existing files are never overwritten (a ` (1)` suffix is added), and symlinks are skipped.
- Automatic Explorer-style Ctrl+C / Ctrl+V of files is not implemented.

Both PCs must run the same RemoteDesk version (shown as `vX.Y.Z` on the home screen and in the session bar). A mismatch is refused with both versions named, and does not count against the invitation.
A wrong or expired password is refused, logged to `%TEMP%\RemoteDesk-auth.log` (time, peer address; never the password) and replaced by a newly generated password at once. Three refused connections end the invitation. Unused invitations expire after five minutes.
Each invitation uses a new TLS 1.3 certificate. The client does not pin it, so the 32-bit password proves only that the client saw the operator's screen. Compare the two fingerprints to rule out a man in the middle, and do not use this on an untrusted network.

The operator listens on all IPv4 interfaces for one connection. Use a permitted LAN or VPN route to the listening port.
Direct WAN access also requires a reachable operator address and port. This build has no relay or NAT traversal.
Windows may prompt on the listening PC. RemoteDesk never changes firewall rules, installs a service or requests elevation.
The client needs outbound TCP access. Both PCs need a working OpenGL graphics driver. This build is unsigned.

## Work with displays

| Action | How |
| --- | --- |
| See the desktop layout | Select **All monitors**. The primary display is number 1. |
| Focus on one display | Choose its number and click inside the display to send keyboard and mouse input. |
| Use several local screens | Select **Separate windows**. Move each window to a local display and select **Full screen**. Close a secondary window to regroup. |
| Magnify details | Use the zoom slider. Enable **Pan** to drag the view. **Fit** restores the whole image. |
| Leave full screen | Press **Esc**. Use **Disconnect** to end the session. |
| Transfer text | Choose **Text**, paste or type up to 16 KiB, and select **Send text**. The other person selects **Copy received text**. |

Selecting a monitor changes the operator's view only. The client continues to share all monitors. Operating-system shortcuts may stay local.
The client shares ordinary applications. Elevated applications, the sign-in screen and secure desktop prompts require local interaction.

**Locking the sharing PC does not end the session.** While Windows shows the lock or sign-in screen the sharing PC pauses: it stops capturing, drops the operator's input and keeps the connection open, and the operator sees a "Remote PC is locked" banner over the last picture. Sign in again and the session resumes by itself with a full redraw, with no new password. A lock that lasts more than 24 hours ends the session. The operator cannot unlock the PC remotely (that needs a SYSTEM service; not built).

**A dropped connection resumes by itself.** Sleep, a Wi-Fi roam, a router blip or any stall longer than 15 seconds breaks the link. The operator keeps listening and shows "Connection lost"; the sharing PC retries (250 ms, doubling to 30 s) for up to 24 hours. No password is typed again, because the operator gave the sharing PC a random 128-bit resume token inside the encrypted channel when access was granted. The token lives only in memory on both PCs. The sharing PC sends it only after checking that the operator's certificate fingerprint is the one it saw the first time, so a different server on the same address never receives it. The operator accepts it only on the same TLS identity, compares it in constant time, and refuses a different display layout.

How an ending is classified:
- **Link broke** (timeout, reset, unexpected close): both sides wait and resume.
- **The sharing PC ends on purpose** because of a logic condition (display layout changed, lock over 24 hours): it says goodbye first, and the operator ends at once with "The sharing PC ended the session".
- **The operator closes its window or disconnects:** the sharing PC retries; after 4 "connection refused" answers in a row (about 2 seconds) it concludes the operator is gone and ends.
- **Known gap:** if the sharing PC is stopped with the hotkey or **Stop sharing**, the socket is cut at once without a goodbye, so the operator shows "Connection lost" and waits (up to 24 hours) until you press **Disconnect**.
A desktop switch, lock, display layout change or connection loss ends sharing. Review the new layout before reconnecting.

## Scope of this build

One operator and one client per session. The app uses GDI capture and sends changed 384-pixel JPEG tiles over TCP.
The capture loop caps updates at 25 per second. Frame rate depends on the desktop, CPU, bandwidth and round-trip latency.
The app supports up to 12 displays, 36 million total pixels and 8192 pixels per side, subject to the operator's graphics limits.
The session uses its own protocol. Windows Remote Desktop clients cannot connect to it.

## Build from Linux

Use stable Rust with the Windows GNU target and an x64 MinGW-w64 toolchain.
See the [Rust Windows GNU toolchain requirements](https://doc.rust-lang.org/rustc/platform-support/windows-gnu.html).
Run these commands from this directory on a development host with Rust and MinGW-w64 already available.

```bash
rustup target add x86_64-pc-windows-gnu
cargo test --locked
cargo build --release --locked --target x86_64-pc-windows-gnu
x86_64-w64-mingw32-objdump -p "${CARGO_TARGET_DIR:-target}/x86_64-pc-windows-gnu/release/RemoteDesk.exe" | grep 'DLL Name'
```

Copy only the resulting executable. No external codec, Rust runtime or VC++ redistributable is packaged.

## Verify on two Windows PCs

- Run the client as a standard user. Decline the first session and confirm the operator receives no image.
- Reconnect. Check click positions at each corner of mixed-DPI monitors, including a monitor left of the primary.
- Drag a window across displays, switch between views, type into a scratch document and test the text exchange.
- Press Ctrl+Shift+F8 on the client. Confirm input stops and held buttons release. Reconnect to check lock and display changes.
