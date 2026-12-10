# Changelog

## 11.0
- New "control center" main window: tool rail on the left, one search box (site name or IP), "connected now" card with a live gateway ping, Quick IP card (ping / browser / auto-login / identify), sites as cards. Dark by default, light in Settings.
- Responsive: in a narrow window the cards stack, sites drop to 2 / 1 columns and the rail shows icons only (down to 480 px).
- Side bar docked to the screen edge (switch site, Quick IP, all tools); can be turned off in Settings.
- Auto-login works offline with no driver: falls back to the browser's built-in DevTools interface. When online, a matching driver is prepared once a day (Settings can turn this off). Browser windows close after each login unless "keep open" is on.
- Camera discovery: bigger receive buffer (dozens of cameras answering at once), repeated probe rounds, ONVIF probe types, ports 8899 / 9008, unidentified devices kept in the list.
- 423 automated tests, including real Edge / Chrome on a clean Windows machine.

## 10.8
- Dark mode; NetLogin tab for quick sign-in to device web interfaces (Chrome / Edge / IE).
- Window fits the screen (also 1366x768 / 125%) and remembers its size and position.
- Renaming a site keeps its vault passwords; a failed site switch restores the previous settings.

## 10.6 – 10.7
- New look: dark-blue "network tester" display for the current address, one accent colour per site, short toast messages.
- Passwords: SSH and cameras use only the active site's passwords; ONVIF sends a password only to the camera's own address; no retries after a wrong password (prevents lockouts); read-only SSH cannot be bypassed.
- Data: a damaged sites / settings / map file is kept (copied) instead of overwritten; atomic writes; CSV export works while the file is open in Excel.
- Batch camera IP change stays inside the segment and validates the mask; one failing camera does not stop the rest.

## 10.5
- Cameras across VLANs: direct identification through the router (Web / ONVIF / RTSP), router ARP over SNMP (3 MIB layouts), direct sweep fallback.
- Automatic identification never sends a password as plain text (Digest only) and tries it once.
- Huge ranges (e.g. 10.0.0.0/8) are refused instantly instead of freezing; malformed DHCP packets are ignored.
- Automated tests on every build (326 in 10.8).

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
