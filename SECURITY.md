# Security

## Reporting a vulnerability
Please open a [GitHub issue](https://github.com/benda1313/Netip/issues) titled **"Security"** without exploit details, and we'll arrange a private channel. You can expect a reply within a few days.

## How NetIP Pro handles your data
- **No telemetry, no account, no cloud.** Data is stored only in `%APPDATA%\NetIP Pro` on your PC. The only automatic network download is a browser driver for auto-login (Microsoft / Google, once a day when online, no data sent; can be turned off in Settings).
- **Network access only when you act:** scans, camera discovery and monitoring talk only to the networks you point them at. The update check contacts `raw.githubusercontent.com` only when you click *Check for updates*.
- **Switches and routers are read-only:** SNMP is used for reading tables only. NetIP never writes configuration to network devices.
- **Password vault:** encrypted with Windows DPAPI, bound to your Windows user.
- **Firewall:** one inbound rule, UDP only, scoped to the NetIP executable (needed for camera discovery replies).

## Verifying the download
Compare the SHA-256 shown on the [download page](https://benda1313.github.io/Netip/) with your file:

```powershell
Get-FileHash .\NetIP-Pro.exe
```

## Known limitations
- The EXE is not yet code-signed, so Windows SmartScreen may warn on first run.
- "Start with Windows" uses a scheduled task that runs NetIP with admin rights at logon. If you enable it, keep the EXE in a folder only admins can write to (for example `C:\Program Files\NetIP Pro`).
