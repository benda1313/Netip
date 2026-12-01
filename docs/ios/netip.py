#!/usr/bin/env python3
# NetIP Mobile for iPhone (runs in the free a-Shell app)
# Scans the Wi-Fi network: open ports, Hikvision / Dahua / ONVIF cameras, web page vendor.
# Usage:  python netip.py            -> scans the /24 of this phone
#         python netip.py 10.0.20    -> scans 10.0.20.1-254 (another VLAN, if routed)
import json
import re
import socket
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

PORTS = (80, 554, 8000, 37777, 443, 8080)
CAM_WORDS = ("hikvision", "dahua", "axis", "uniview", "hanwha", "wisenet", "milesight", "ezviz",
             "imou", "reolink", "vivotek", "bosch", "provision", "tiandy", "hilook", "annke")
lock = threading.Lock()
found = {}


def dev(ip):
    with lock:
        return found.setdefault(ip, {"ip": ip, "ports": set(), "vendor": "", "model": "", "mac": "",
                                     "via": set(), "title": "", "web": 0, "active": None})


def my_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))     # no packet is sent; picks the LAN interface
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def tag(x, name):
    m = re.search(r"<(?:\w+:)?%s[^>]*>(.*?)</(?:\w+:)?%s>" % (name, name), x, re.S | re.I)
    return m.group(1).strip() if m else ""


def mac_fmt(m):
    h = re.sub(r"[^0-9A-Fa-f]", "", m or "").upper()
    return "-".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else ""


# ------------------------------------------------------------------ TCP ports
def probe(ip):
    for p in PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.35)
        try:
            if s.connect_ex((ip, p)) == 0:
                dev(ip)["ports"].add(p)
        except OSError:
            pass
        finally:
            s.close()


# ------------------------------------------------------------------ camera probes (unicast UDP)
def sadp_pkt():
    return ('<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><Types>inquiry</Types></Probe>'
            % str(uuid.uuid4()).upper()).encode()


def dahua_pkt():
    body = json.dumps({"method": "DHDiscover.search", "params": {"mac": "", "uni": 1}}).encode()
    return struct.pack("<I", 0x20) + b"DHIP" + struct.pack("<IIIIII", 0, 0, len(body), 0, len(body), 0) + body


def onvif_pkt():
    return ('<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
            'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
            '<e:Header><w:MessageID>uuid:%s</w:MessageID>'
            '<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
            '<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
            '</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>'
            % uuid.uuid4()).encode()


def parse(data, ip):
    x = data.decode("utf-8", "ignore")
    if "<ProbeMatch" in x and "IPv4Address" in x:                       # Hikvision SADP
        d = dev(tag(x, "IPv4Address") or ip)
        d["vendor"], d["model"] = "Hikvision", tag(x, "DeviceDescription")
        d["mac"] = mac_fmt(tag(x, "MAC")) or d["mac"]
        act = tag(x, "Activated").lower()
        d["active"] = None if not act else act == "true"
        d["web"] = int(tag(x, "HttpPort") or 0)
        d["via"].add("SADP")
    elif data[4:8] == b"DHIP":                                           # Dahua
        j = data[32:]
        try:
            msg = json.loads(j[:j.rfind(b"}") + 1].decode("utf-8", "ignore"))
        except ValueError:
            return
        di = (msg.get("params") or {}).get("deviceInfo") or {}
        if not di:
            return
        d = dev((di.get("IPv4Address") or {}).get("IPAddress") or ip)
        d["vendor"] = di.get("Vendor") or "Dahua"
        d["model"] = di.get("DeviceType", "")
        d["mac"] = mac_fmt(di.get("Mac", "")) or d["mac"]
        d["via"].add("Dahua")
    elif "ProbeMatch" in x:                                              # ONVIF
        d = dev(ip)
        sc = {}
        for part in tag(x, "Scopes").split():
            m = re.match(r"onvif://www\.onvif\.org/(\w+)/(.+)", part)
            if m:
                sc.setdefault(m.group(1).lower(), urllib.parse.unquote(m.group(2)))
        d["vendor"] = d["vendor"] or sc.get("mfr") or sc.get("name", "").split("_")[0]
        d["model"] = d["model"] or sc.get("hardware", "")
        d["via"].add("ONVIF")


def udp_probes(targets, seconds=3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.3)
    pk = ((sadp_pkt(), 37020), (dahua_pkt(), 37810), (onvif_pkt(), 3702))
    for _ in range(2):
        for ip in targets:
            for pkt, port in pk:
                try:
                    s.sendto(pkt, (ip, port))
                except OSError:
                    pass
        time.sleep(0.1)
    end = time.time() + seconds
    while time.time() < end:
        try:
            data, addr = s.recvfrom(65535)
        except (socket.timeout, OSError):
            continue
        try:
            parse(data, addr[0])
        except Exception:
            pass
    s.close()


# ------------------------------------------------------------------ web page vendor
def fingerprint(d):
    port = d["web"] or (80 if 80 in d["ports"] else 8080 if 8080 in d["ports"] else 0)
    if not port:
        return
    try:
        r = urllib.request.urlopen("http://%s:%d/" % (d["ip"], port), timeout=2)
        server = r.headers.get("Server", "")
        body = r.read(65536).decode("utf-8", "ignore")
    except Exception as e:
        server = getattr(getattr(e, "headers", None), "get", lambda *_: "")("Server") or ""
        body = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    d["title"] = (m.group(1).strip() if m else "")[:40]
    s = (server + " " + body[:4000]).lower()
    if not d["vendor"]:
        for word, name in (("hikvision", "Hikvision"), ("app-webs", "Hikvision"), ("doc/page/login", "Hikvision"),
                           ("dahua", "Dahua"), ("webs/3.0", "Dahua"), ("axis", "Axis"), ("uniview", "Uniview"),
                           ("wisenet", "Hanwha"), ("milesight", "Milesight"), ("mikrotik", "MikroTik"),
                           ("unifi", "Ubiquiti"), ("tp-link", "TP-Link"), ("omada", "TP-Link"), ("cisco", "Cisco")):
            if word in s:
                d["vendor"] = name
                break


def is_cam(d):
    if d["via"] or {554, 8000, 37777} & d["ports"]:
        return True
    return any(w in (d["vendor"] + d["model"]).lower() for w in CAM_WORDS)


def main():
    me = my_ip()
    base = sys.argv[1].strip(".") if len(sys.argv) > 1 else ".".join(me.split(".")[:3])
    if not re.fullmatch(r"\d+\.\d+\.\d+", base):
        print("Not connected to Wi-Fi. / לא מחובר ל-Wi-Fi")
        return
    targets = ["%s.%d" % (base, i) for i in range(1, 255) if "%s.%d" % (base, i) != me]
    t0 = time.time()
    print("NetIP Mobile  ·  %s  ·  scanning %s.1-254 ..." % (me or "?", base))
    udp = threading.Thread(target=udp_probes, args=(targets,), daemon=True)
    udp.start()
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(probe, targets))
    udp.join(6)
    with ThreadPoolExecutor(16) as ex:
        list(ex.map(fingerprint, list(found.values())))

    rows = sorted(found.values(), key=lambda d: tuple(int(x) for x in d["ip"].split(".")))
    cams = [d for d in rows if is_cam(d)]
    print("")
    for d in rows:
        kind = "CAM" if is_cam(d) else "   "
        name = " ".join(x for x in (d["vendor"], d["model"]) if x) or d["title"]
        warn = "  NOT ACTIVATED" if d["active"] is False else ""
        print("%s %-15s %s%s" % (kind, d["ip"], name, warn))
        extra = " ".join(str(p) for p in sorted(d["ports"]))
        if d["mac"]:
            extra = d["mac"] + "  " + extra
        if extra:
            print("    %s" % extra)
    print("")
    print("%d devices · %d cameras · %.0fs" % (len(rows), len(cams), time.time() - t0))
    print("%d מכשירים · %d מצלמות" % (len(rows), len(cams)))


if __name__ == "__main__":
    main()
