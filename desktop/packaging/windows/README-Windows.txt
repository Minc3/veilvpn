VeilVPN Desktop for Windows (x64)
=================================

Supports WireGuard + HTTPS/443 (VeilTLS v1) stealth VPN, Port-Based Routing
(e.g. route only SSH port 22 through VPN), IP/CIDR Split Routing, DNS Routing,
Temporary Full Route override, Trusted Wi-Fi Auto-Pause/Auto-Switch, and
portable Config Download/Import across Android, Linux, and Windows.

Quick Start:
1. Extract this entire ZIP folder somewhere permanent (e.g. C:\Tools\VeilVPN\).
   IMPORTANT: Keep `wintun.dll` in the same folder as `VeilVPN.exe`.
2. Double-click `Start-VeilVPN-Admin.bat` (or right-click `VeilVPN.exe` ->
   "Run as administrator"). Administrator privileges are required to create
   the Wintun VPN adapter, configure routes, and apply DNS settings.
3. Click "Import Config" to import a `.veilvpn.json` bundle downloaded from
   your VeilVPN Android or Linux app, a WireGuard `.conf`, or a `veiltls://` URI.
4. To route only specific ports (such as SSH port 22) over VPN:
   Edit a profile -> Port-Based Routing -> choose "Only Selected Ports" (or
   "Selected Ports + Included IP CIDRs") -> click "+ SSH (tcp/22)" -> Save.
5. To copy your config to another device, click the download button on any
   profile card or "Download All" in the top bar.

CLI Usage (from Administrator PowerShell / Command Prompt):
  VeilVPN.exe gui
  VeilVPN.exe import my-config.veilvpn.json
  VeilVPN.exe list
  VeilVPN.exe up --profile "My VPN"
  VeilVPN.exe export all --out backup.veilvpn.json

Bundled Wintun Driver:
  Official signed Wintun 0.14.1 (amd64) by WireGuard LLC (https://www.wintun.net).
