# RemoteDesk demo walkthrough

The fingerprint and numbers below are placeholders.

1. **Operator PC:** start `RemoteDesk.exe` → **Control another PC**. Keep port `45880` or pick another.
   Allow it inbound (admin PowerShell):
   `New-NetFirewallRule -DisplayName "RemoteDesk 45880" -Direction Inbound -Protocol TCP -LocalPort 45880 -RemoteAddress <sharing-PC-IP> -Program "<path>\RemoteDesk.exe" -Profile Private -Action Allow`
2. The operator window shows a fingerprint, e.g. `0A1B 2C3D 4E5F 6071 8293` (placeholder). Tell the sharing user the operator IP and port.
3. **Sharing PC:** **Share this PC** → enter `<operator-IP>`, `45880` → **Connect**. Its window shows a fingerprint; both users must read the same digits.
4. The operator window now shows `A × B` (two random six-digit numbers). Read them to the sharing user, who types the product (one try).
5. Both users approve. The sharing bar stays on top. Stop with **Ctrl+Shift+F8**.

Troubleshooting:
- **10048 "address in use":** another process holds the port. Run `netstat -ano | findstr :45880`, or pick another port.
- **Cannot reach server:** check the firewall rule and run `Test-NetConnection <operator-IP> -Port 45880`.
- **Wrong product or any failed attempt:** the invitation is consumed. Create a new one.
