# RemoteDesk demo walkthrough

The fingerprint and numbers below are placeholders.

1. **Operator PC:** start `RemoteDesk.exe` → **Control another PC** → **Create invitation**. Keep port `45880` or pick another.
   Allow it inbound (admin PowerShell):
   `New-NetFirewallRule -DisplayName "RemoteDesk 45880" -Direction Inbound -Protocol TCP -LocalPort 45880 -RemoteAddress <sharing-PC-IP> -Program "<path>\RemoteDesk.exe" -Profile Private -Action Allow`
2. The operator window shows a fingerprint and a rotating password, e.g. `A1B2 C3D4` (placeholder), changing every minute.
3. **Sharing PC:** **Share this PC** → server `<operator-IP>:45880` and the current password → **Connect**. Sharing starts at once; the window shows the operator fingerprint.
4. Stop with **Stop sharing** or **Ctrl+Shift+F8**.

Troubleshooting:
- **10048 "address in use":** another process holds the port. Run `netstat -ano | findstr :45880`, or pick another port.
- **Cannot reach server:** check the firewall rule and run `Test-NetConnection <operator-IP> -Port 45880`.
- **Wrong or expired password:** refused; the operator keeps listening. Three refusals end the invitation.
