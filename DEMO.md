# RemoteDesk demo walkthrough

Invitation codes are single-use secrets. The code below is a placeholder.

1. **Operator PC:** start `RemoteDesk.exe` → **Control another PC**. Keep port `45880` or pick another.
   Allow it inbound (admin PowerShell):
   `New-NetFirewallRule -DisplayName "RemoteDesk 45880" -Direction Inbound -Protocol TCP -LocalPort 45880 -RemoteAddress <sharing-PC-IP> -Program "<path>\RemoteDesk.exe" -Profile Private -Action Allow`
2. The operator window shows an invitation, for example:
   `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` (placeholder)
3. Send address, port and invitation to the sharing user over a private channel.
4. **Sharing PC:** start `RemoteDesk.exe` → **Share this PC** → enter `<operator-IP>`, `45880`, the invitation.
5. Both users approve. The sharing bar stays on top. Stop with **Ctrl+Shift+F8**.

Troubleshooting:
- **10048 "address in use":** another process holds the port. Run `netstat -ano | findstr :45880`, or pick another port.
- **Cannot reach server:** check the firewall rule and run `Test-NetConnection <operator-IP> -Port 45880`.
- **Invitation fails after a retry:** the first connection consumes it. Generate a new one.
