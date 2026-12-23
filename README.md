# RemoteDesk

- Run the same portable `RemoteDesk.exe` on both Windows x64 PCs. The client initiates the connection. The operator accepts it.
- The client shares the signed-in user's desktop and all active monitors. Both people see the same session.
- **On the client, press Ctrl+Shift+F8 or choose Stop sharing to disconnect.**

## Connect

1. On the operator PC, choose **Control another PC** and **Create invitation**. The default TCP port is 45880. The window shows a certificate fingerprint (five groups of four hex digits).
2. Tell the client user the operator's reachable IPv4 address or DNS name and port. No long code is typed.
3. On the client, choose **Share this PC**, enter the address and port, and click **Connect**.
4. The client window shows the fingerprint it received. **Both users compare it aloud; they must match exactly.** Stop if they differ.
5. The operator window shows a one-time password: 4 bytes, eight hex digits like `A1B2 C3D4`, that changes every minute. The operator reads it to the client user by voice.
6. The client user types it. A typo is allowed; three wrong tries end the invitation.
7. The operator checks the client address and selects **Accept connection**.
8. The client closes private windows and selects **Share all displays and allow control**.

Each invitation uses a new TLS 1.3 certificate. The fingerprint comparison authenticates the operator and stops a man in the middle.
The password authenticates the client: an attacker who cannot see the operator's screen cannot guess it. It has 32 bits, rotates every minute (the previous minute's value is also accepted at the boundary) and allows three tries per invitation.
A connection attempt consumes the invitation. Unused invitations expire after five minutes. The client has 120 seconds to enter the password.
Each person has one minute to approve. If either declines or the connection fails, start again with a new invitation.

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
