# Changelog

## 10.0 — Production release
- Windows version information embedded in the EXE (Properties → Details).
- Reproducible builds: isolated build environment with pinned PySide6-Essentials 6.8.3, psutil 6.1.1, PyInstaller 6.11.1.
- Settings → **Check for updates** (runs only when clicked), **About**, **Open data folder**.
- Error log with timestamp and version, rotates above 1 MB.
- Static security scan (Bandit): all findings fixed or reviewed; SQL column whitelist; SHA-1 marked protocol-only (ONVIF WS-Security); no literal bidirectional control characters in source.

## 9.7
- Calculators removed to keep the tool focused.
- Firewall rule narrowed to inbound UDP for the program only (old all-protocol rule is removed automatically).
- Admin CMD hardened against command injection through site or adapter names; temporary script has a random name and deletes itself.
- Excel/CSV exports protected against formula injection.
- Atomic save of sites and settings; an unreadable vault is backed up instead of overwritten.
- Temporary LLDP / pktmon capture files are always deleted; camera HTTP responses are size-capped.

## 9.6
- Full English interface (Settings → Language / שפה).

## 9.5
- Uptime monitoring (ping / port / web / RTSP) with history, charts and Excel export.
- Camera discovery on other VLANs: scan through the router and read the router's ARP/MAC tables over SNMP.
