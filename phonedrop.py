#!/usr/bin/env python3
"""
PhoneDrop: move photos, videos, files and text between an iPhone and any
Windows / Linux / macOS computer. No App Store app, no cloud, no cables.

    python3 phonedrop.py

On the iPhone open Safari, go to the address shown (for example
http://phonedrop.local:8765), enter the pairing code, then Share -> Add to
Home Screen to get a full-screen app.

Works over:
  * the same Wi-Fi / LAN
  * the iPhone's Personal Hotspot, joined by the computer over Wi-Fi,
    Bluetooth or USB (no shared Wi-Fi needed)

Only the Python 3.8+ standard library is required.
Optional: `pip install qrcode` to print a scannable QR code in the terminal.
"""
import argparse
import errno
import hashlib
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "2.0"
APP_DIR = Path.home() / ".phonedrop"
CODE_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i
HOTSPOT_NET = ipaddress.ip_network("172.20.10.0/28")  # iPhone Personal Hotspot (Wi-Fi, Bluetooth and USB)
RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}

try:
    sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


# =============================================================== small helpers


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def safe_name(name):
    name = os.path.basename(str(name).replace("\\", "/")).strip()
    name = "".join(c for c in name if c not in '<>:"/\\|?*' and ord(c) >= 32)
    name = name.strip().lstrip(".").rstrip(". ")
    if name.split(".")[0].lower() in RESERVED:
        name = "_" + name
    stem, ext = os.path.splitext(name)
    while len((stem + ext).encode()) > 200 and stem:
        stem = stem[:-1]
    return (stem + ext) or "file"


def unique_dest(folder, name):
    dest = folder / name
    stem, ext = os.path.splitext(name)
    i = 1
    while dest.exists():
        dest = folder / f"{stem} ({i}){ext}"
        i += 1
    return dest


def label_for(ip):
    try:
        if ipaddress.ip_address(ip) in HOTSPOT_NET:
            return "iPhone Personal Hotspot"
    except ValueError:
        pass
    return "Local network"


def note(msg):
    print(f"  [{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# =============================================================== network discovery


def _route_ip(target):
    """IP of the interface the OS would use to reach `target` (no packet is sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target, 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def _os_ips():
    if os.name == "nt":
        cmds, pattern = [["ipconfig"]], r"IPv4[^:\r\n]*:\s*([\d.]+)"
    else:
        cmds, pattern = [["ip", "-4", "-o", "addr", "show"], ["ifconfig"]], r"inet (?:addr:)?([\d.]+)"
    for cmd in cmds:
        try:
            out = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace", timeout=3,
                creationflags=0x08000000 if os.name == "nt" else 0,  # CREATE_NO_WINDOW
            ).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        ips = re.findall(pattern, out)
        if ips:
            return ips
    return []


def local_ips():
    """All usable IPv4 addresses of this computer, the most useful first."""
    found = []

    def add(ip):
        try:
            a = ipaddress.IPv4Address(ip)
        except (ValueError, TypeError):
            return
        if a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast:
            return
        if ip not in found:
            found.append(ip)

    add(_route_ip("8.8.8.8"))
    add(_route_ip("10.255.255.255"))
    add(_route_ip("172.20.10.1"))
    for ip in _os_ips():
        add(ip)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(info[4][0])
    except OSError:
        pass
    primary = found[:1]
    hotspot = [ip for ip in found[1:] if ipaddress.ip_address(ip) in HOTSPOT_NET]
    rest = [ip for ip in found[1:] if ip not in hotspot]
    return primary + hotspot + rest


# =============================================================== mDNS responder (phonedrop.local)


def _read_name(data, off):
    labels, end, hops = [], None, 0
    while True:
        length = data[off]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((length & 0x3F) << 8) | data[off + 1]
            hops += 1
            if hops > 20:
                raise ValueError("loop")
            continue
        off += 1
        if length == 0:
            break
        labels.append(data[off:off + length].decode("utf-8", "replace"))
        off += length
    return ".".join(labels).lower(), (end if end is not None else off)


def _encode_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


class MDNS(threading.Thread):
    """Answers "phonedrop.local" so the iPhone has an address that survives IP changes."""

    GROUP = "224.0.0.251"

    def __init__(self, hostname, app):
        super().__init__(daemon=True)
        self.hostname = hostname.lower()
        self.app = app
        self.sock = None
        self.joined = set()
        self.ok = False
        self.error = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            s.bind(("", 5353))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            self.sock = s
            self.ok = True
        except OSError as e:
            self.error = str(e)

    def join(self, ips):
        if not self.sock:
            return
        self.joined &= set(ips)  # forget interfaces that went away so they get re-joined
        for ip in ips:
            if ip in self.joined:
                continue
            try:
                mreq = socket.inet_aton(self.GROUP) + socket.inet_aton(ip)
                self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            except OSError:
                pass  # already joined, or interface not multicast capable
            self.joined.add(ip)

    def run(self):
        if not self.sock:
            return
        while True:
            try:
                data, (src, sport) = self.sock.recvfrom(9000)
                self.handle(data, src, sport)
            except Exception:
                time.sleep(0.05)

    def handle(self, data, src, sport):
        if len(data) < 12:
            return
        qid, flags, qdcount = struct.unpack(">HHH", data[:6])
        if flags & 0x8000:  # a response, not a query
            return
        off, wanted, unicast = 12, False, False
        for _ in range(qdcount):
            name, off = _read_name(data, off)
            qtype, qclass = struct.unpack(">HH", data[off:off + 4])
            off += 4
            if name == self.hostname and qtype in (1, 255):
                wanted, unicast = True, unicast or bool(qclass & 0x8000)
        if not wanted:
            return
        ips = [ip for ip, _ in self.app.addrs]
        if not ips:
            return
        prefix = src.rsplit(".", 1)[0]
        ip = next((i for i in ips if i.rsplit(".", 1)[0] == prefix), ips[0])
        qname = _encode_name(self.hostname)
        if sport != 5353:  # "legacy" one-shot query: answer directly, echo the question
            pkt = struct.pack(">HHHHHH", qid, 0x8400, 1, 1, 0, 0) + qname + struct.pack(">HH", 1, 1)
            pkt += qname + struct.pack(">HHIH", 1, 1, 10, 4) + socket.inet_aton(ip)
            self.sock.sendto(pkt, (src, sport))
            return
        pkt = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        pkt += qname + struct.pack(">HHIH", 1, 0x8001, 120, 4) + socket.inet_aton(ip)
        if unicast:
            self.sock.sendto(pkt, (src, 5353))
        try:
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
        except OSError:
            pass
        self.sock.sendto(pkt, (self.GROUP, 5353))


# =============================================================== app icon (generated, no image files needed)


def make_icon(size=512):
    c1, c2 = (0x0A, 0x84, 0xFF), (0x5E, 0x5C, 0xE6)
    arrows = (  # center x, head apex y, head base y, shaft from, shaft to, points up
        (0.37, 0.20, 0.42, 0.40, 0.79, True),
        (0.63, 0.80, 0.58, 0.21, 0.60, False),
    )

    def inside(x, y):
        for cx, apex, base, s0, s1, up in arrows:
            if abs(x - cx) <= 0.05 and s0 <= y <= s1:
                return True
            lo, hi = (apex, base) if up else (base, apex)
            if lo <= y <= hi and abs(x - cx) <= 0.15 * abs(y - apex) / abs(base - apex):
                return True
        return False

    samples = ((0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75))
    rows = []
    for py in range(size):
        row = bytearray()
        for px in range(size):
            t = (px + py) / (2 * size)
            bg = [c1[i] + (c2[i] - c1[i]) * t for i in range(3)]
            x, y = px / size, py / size
            if 0.15 < x < 0.85 and 0.15 < y < 0.85:
                cov = sum(inside((px + ox) / size, (py + oy) / size) for ox, oy in samples) / 4
            else:
                cov = 0
            row += bytes(int(bg[i] + (255 - bg[i]) * cov) for i in range(3))
        rows.append(b"\x00" + bytes(row))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


def load_icon():
    path = APP_DIR / f"icon-{VERSION}.png"
    try:
        return path.read_bytes()
    except OSError:
        data = make_icon()
        try:
            path.write_bytes(data)
        except OSError:
            pass
        return data


# =============================================================== shared state


class DiskFull(Exception):
    pass


class App:
    def __init__(self, folder, token, port, sid, mdns_name):
        self.folder = folder
        self.token = token
        self.port = port
        self.sid = sid
        self.mdns_name = mdns_name
        self.host = socket.gethostname().split(".")[0] or "Computer"
        self.parts = folder / ".phonedrop-partial"
        self.parts.mkdir(exist_ok=True)
        if os.name == "nt":
            try:
                import ctypes
                ctypes.windll.kernel32.SetFileAttributesW(str(self.parts), 2)  # hidden
            except Exception:
                pass
        self.icon = load_icon()
        self.cond = threading.Condition()
        self.ver = 1
        self.lock = threading.Lock()
        self.uplocks = {}
        self.clips = []
        self.addrs = []
        self.files_sig = None
        self.mdns = None
        self.fails = {}
        self.cleanup_partials()

    # ---------- change notification (long-poll)
    def bump(self):
        with self.cond:
            self.ver += 1
            self.cond.notify_all()

    def wait(self, since, timeout):
        with self.cond:
            self.cond.wait_for(lambda: self.ver != since, timeout)

    # ---------- files
    def list_files(self):
        out = []
        try:
            entries = list(os.scandir(self.folder))
        except OSError:
            return out
        for e in entries:
            if e.name.startswith(".") or e.name.lower() in ("desktop.ini", "thumbs.db"):
                continue
            try:
                if not e.is_file():
                    continue
                st = e.stat()
            except OSError:
                continue
            out.append({"name": e.name, "size": st.st_size, "mtime": int(st.st_mtime),
                        "added": int(max(st.st_mtime, st.st_ctime))})
        out.sort(key=lambda f: (-f["added"], f["name"].lower()))
        return out

    def find_file(self, name):
        if not name or "/" in name or "\\" in name or name.startswith(".") or "\0" in name:
            return None
        p = self.folder / name
        try:
            if p.is_file() and p.resolve().parent == self.folder:
                return p
        except OSError:
            pass
        return None

    # ---------- resumable uploads
    def cleanup_partials(self):
        cutoff = time.time() - 7 * 86400
        for p in self.parts.iterdir():
            try:
                meta = p.with_suffix(".json")
                if p.suffix == ".part" and (not meta.exists() or p.stat().st_mtime < cutoff):
                    p.unlink()
                    meta.unlink(missing_ok=True)
                elif p.suffix == ".json" and not p.with_suffix(".part").exists():
                    p.unlink()
            except OSError:
                pass

    def up_lock(self, uid):
        with self.lock:
            return self.uplocks.setdefault(uid, threading.Lock())

    def up_meta(self, uid):
        try:
            return json.loads((self.parts / f"{uid}.json").read_text())
        except (OSError, ValueError):
            return None

    def up_init(self, name, size, mtime, cid):
        uid = hashlib.sha1(f"{cid}|{name}|{size}|{mtime}".encode()).hexdigest()[:20]
        part, meta = self.parts / f"{uid}.part", self.parts / f"{uid}.json"
        with self.lock:
            if meta.exists() and part.exists():
                offset = part.stat().st_size
            else:
                meta.write_text(json.dumps({"name": name, "size": size, "mtime": mtime}))
                part.write_bytes(b"")
                offset = 0
        if shutil.disk_usage(self.folder).free < (size - offset) + 32 * 1024 * 1024:
            raise DiskFull()
        if offset >= size:
            return {"id": uid, "offset": size, "done": True, "name": self.up_finalize(uid, self.up_meta(uid))}
        return {"id": uid, "offset": offset}

    def up_finalize(self, uid, meta):
        part = self.parts / f"{uid}.part"
        with self.lock:
            dest = unique_dest(self.folder, meta["name"])
            os.replace(part, dest)
            (self.parts / f"{uid}.json").unlink(missing_ok=True)
            self.uplocks.pop(uid, None)
        if meta.get("mtime", 0) > 0:  # keep the photo's original date
            try:
                os.utime(dest, (time.time(), meta["mtime"] / 1000))
            except (OSError, OverflowError, ValueError):
                pass
        self.bump()
        return dest.name

    def up_cancel(self, uid):
        for suffix in (".part", ".json"):
            try:
                (self.parts / f"{uid}{suffix}").unlink()
            except OSError:
                pass

    # ---------- clipboard
    def add_clip(self, text, src):
        clip = {"id": secrets.token_hex(4), "text": text, "ts": int(time.time()), "src": src}
        with self.lock:
            self.clips.insert(0, clip)
            del self.clips[30:]
        self.bump()
        return clip

    def del_clip(self, cid):
        with self.lock:
            self.clips = [c for c in self.clips if c["id"] != cid]
        self.bump()

    # ---------- snapshot for clients
    def snapshot(self, local_ip):
        via = "This computer" if local_ip.startswith("127.") else label_for(local_ip)
        return {
            "ver": self.ver, "files": self.list_files(), "clips": self.clips,
            "addrs": [{"ip": ip, "label": label} for ip, label in self.addrs],
            "port": self.port, "id": self.sid, "host": self.host, "via": via,
            "mdns": self.mdns_name if (self.mdns and self.mdns.ok) else None,
        }

    # ---------- background watcher: folder changes + network changes
    def refresh_addrs(self, announce=True):
        addrs = [(ip, label_for(ip)) for ip in local_ips()]
        if addrs == self.addrs:
            return
        new = [a for a in addrs if a not in self.addrs]
        self.addrs = addrs
        if self.mdns:
            self.mdns.join([ip for ip, _ in addrs])
        if announce:
            for ip, label in new:
                note(f"new connection available: http://{ip}:{self.port}  ({label})")
        self.bump()

    def watch(self):
        last_net = time.time()
        while True:
            time.sleep(1)
            sig = tuple((f["name"], f["size"], f["mtime"]) for f in self.list_files())
            if sig != self.files_sig:
                if self.files_sig is not None:
                    self.bump()
                self.files_sig = sig
            if time.time() - last_net > 4:
                last_net = time.time()
                try:
                    self.refresh_addrs()
                except Exception:
                    pass


# =============================================================== HTTP


class Handler(BaseHTTPRequestHandler):
    server_version = "PhoneDrop/" + VERSION
    protocol_version = "HTTP/1.1"
    timeout = 45
    app: App = None

    def log_message(self, *args):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, TimeoutError, socket.timeout):
            self.close_connection = True

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Expose-Headers", "Content-Length, Content-Range")
        super().end_headers()

    # ---------- helpers
    def route(self):
        u = urllib.parse.urlsplit(self.path)
        return u.path, dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))

    def body_len(self):
        try:
            return max(0, int(self.headers.get("Content-Length") or 0))
        except ValueError:
            return -1

    def send_bytes(self, body, ctype, status=200, cache="no-store", close=False):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, obj, status=200):
        self.send_bytes(json.dumps(obj).encode(), "application/json; charset=utf-8", status)

    def fail(self, status, msg, **extra):
        # Close the connection: an unread request body must not be parsed as the next request.
        self.send_bytes(json.dumps(dict(error=msg, **extra)).encode(), "application/json; charset=utf-8",
                        status, close=True)

    def read_json(self, limit=2 * 1024 * 1024):
        n = self.body_len()
        if n < 0 or n > limit:
            raise ValueError("request too large")
        obj = json.loads(self.rfile.read(n) if n else b"{}")
        if not isinstance(obj, dict):
            raise ValueError("bad request")
        return obj

    def device(self):
        if self.client_address[0].startswith("127."):
            return self.app.host
        ua = self.headers.get("User-Agent", "")
        for key in ("iPhone", "iPad", "Android"):
            if key in ua:
                return key
        return "Another device"

    def auth(self, qs):
        ip, now, app = self.client_address[0], time.time(), self.app
        rec = app.fails.get(ip)
        if rec and rec[1] > now:
            self.fail(429, "Too many wrong codes. Wait a minute and try again.")
            return False
        given = (qs.get("t") or "").strip().lower().encode()
        if secrets.compare_digest(given, app.token.encode()):
            app.fails.pop(ip, None)
            return True
        rec = app.fails.setdefault(ip, [0, 0])
        rec[0] += 1
        if rec[0] >= 10:
            rec[:] = [0, now + 60]
        self.fail(403, "Wrong pairing code")
        return False

    # ---------- methods
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", self.headers.get("Access-Control-Request-Headers") or "Content-Type")
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path, qs = self.route()
        app = self.app
        if path in ("/", "/index.html"):
            return self.send_bytes(PAGE_BYTES, "text/html; charset=utf-8", cache="no-cache")
        if path in ("/icon.png", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/favicon.ico"):
            return self.send_bytes(app.icon, "image/png", cache="public, max-age=86400")
        if path == "/manifest.webmanifest":
            ok = secrets.compare_digest((qs.get("t") or "").lower().encode(), app.token.encode())
            start = f"/?t={app.token}" if ok else "/"
            man = {"name": "PhoneDrop", "short_name": "PhoneDrop", "id": "/", "start_url": start, "scope": "/",
                   "display": "standalone", "background_color": "#000000", "theme_color": "#000000",
                   "icons": [{"src": "/icon.png", "sizes": "512x512", "type": "image/png", "purpose": "any"}]}
            return self.send_bytes(json.dumps(man).encode(), "application/manifest+json")
        if not self.auth(qs):
            return
        if path == "/api/ping":
            return self.send_json({"app": "phonedrop", "id": app.sid, "host": app.host, "version": VERSION})
        if path in ("/api/state", "/api/wait"):
            if path == "/api/wait":
                try:
                    since = int(qs.get("since", "0"))
                except ValueError:
                    since = 0
                app.wait(since, 15)
            return self.send_json(app.snapshot(self.connection.getsockname()[0]))
        if path == "/dl":
            return self.send_file(qs.get("name", ""), inline=qs.get("inline") == "1")
        self.fail(404, "Not found")

    def send_file(self, name, inline):
        p = self.app.find_file(name)
        if not p:
            return self.fail(404, "File not found")
        st = p.stat()
        size = st.st_size
        etag = f'"{size:x}-{int(st.st_mtime):x}"'
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.end_headers()
            return
        start, end, status = 0, size - 1, 200
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes=") and size > 0:
            s, _, e = rng[6:].split(",")[0].strip().partition("-")
            try:
                if s:
                    start, end = int(s), (int(e) if e else size - 1)
                else:
                    start, end = size - int(e), size - 1
                start, end = max(0, start), min(end, size - 1)
                if start > end:
                    raise ValueError
                status = 206
            except ValueError:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        ctype = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(max(0, end - start + 1)))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Disposition",
                         f"{'inline' if inline else 'attachment'}; filename*=UTF-8''{urllib.parse.quote(p.name)}")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if status == 200 and not inline:
            note(f"{self.device()} is downloading {p.name} ({human(size)})")
        with open(p, "rb") as f:
            f.seek(start)
            left = end - start + 1
            while left > 0:
                buf = f.read(min(1024 * 1024, left))
                if not buf:
                    break
                self.wfile.write(buf)
                left -= len(buf)

    def do_POST(self):
        path, qs = self.route()
        if not self.auth(qs):
            return
        app = self.app
        if path == "/api/up/init":
            try:
                b = self.read_json()
                name = safe_name(b.get("name", "file"))
                size = int(b.get("size", -1))
                mtime = int(b.get("mtime") or 0)
                cid = str(b.get("cid", ""))[:64]
            except (ValueError, TypeError):
                return self.fail(400, "Bad request")
            if size < 0:
                return self.fail(400, "Bad size")
            try:
                res = app.up_init(name, size, mtime, cid)
            except DiskFull:
                return self.fail(507, "Not enough free space on the computer")
            except OSError as e:
                return self.fail(500, str(e))
            if res.get("done"):
                note(f"received {res['name']} ({human(size)}) from {self.device()}")
            return self.send_json(res)
        if path == "/api/clip":
            try:
                text = str(self.read_json().get("text", ""))
            except (ValueError, TypeError):
                return self.fail(400, "Bad request")
            if not text.strip():
                return self.fail(400, "Empty text")
            clip = app.add_clip(text, self.device())
            note(f"text from {clip['src']} ({len(text)} characters)")
            return self.send_json({"ok": True, "clip": clip})
        self.fail(404, "Not found")

    def do_PUT(self):
        path, qs = self.route()
        if not self.auth(qs):
            return
        if path != "/api/up/chunk":
            return self.fail(404, "Not found")
        app = self.app
        uid = qs.get("id", "")
        if not re.fullmatch(r"[0-9a-f]{20}", uid):
            return self.fail(400, "Bad upload id")
        try:
            offset = int(qs.get("offset", ""))
        except ValueError:
            return self.fail(400, "Bad offset")
        n = self.body_len()
        if n < 0:
            return self.fail(411, "Length required")
        lock = app.up_lock(uid)
        if not lock.acquire(timeout=self.timeout + 5):
            return self.fail(503, "Busy, try again")
        try:
            meta = app.up_meta(uid)
            part = app.parts / f"{uid}.part"
            if not meta or not part.exists():
                return self.fail(404, "Unknown upload")
            cur = part.stat().st_size
            if offset != cur:
                return self.fail(409, "Offset mismatch", offset=cur)
            if cur + n > meta["size"]:
                return self.fail(400, "More data than the file size")
            got = 0
            try:
                with open(part, "ab") as f:
                    while got < n:
                        buf = self.rfile.read(min(256 * 1024, n - got))
                        if not buf:
                            break
                        f.write(buf)
                        got += len(buf)
            except OSError as e:
                if e.errno == errno.ENOSPC:
                    return self.fail(507, "The computer's disk is full")
                self.close_connection = True  # connection dropped; bytes so far are kept for resume
                return
            if got < n:
                self.close_connection = True
                return
            cur += got
            if cur == meta["size"]:
                name = app.up_finalize(uid, meta)
                note(f"received {name} ({human(cur)}) from {self.device()}")
                return self.send_json({"done": True, "name": name, "offset": cur})
            self.send_json({"offset": cur})
        finally:
            lock.release()

    def do_DELETE(self):
        path, qs = self.route()
        if not self.auth(qs):
            return
        app = self.app
        if path == "/api/file":
            p = app.find_file(qs.get("name", ""))
            if not p:
                return self.fail(404, "File not found")
            try:
                p.unlink()
            except OSError:
                return self.fail(409, "The file is in use on the computer")
            app.bump()
            note(f"{self.device()} deleted {p.name}")
            return self.send_json({"ok": True})
        if path == "/api/clip":
            app.del_clip(qs.get("id", ""))
            return self.send_json({"ok": True})
        if path == "/api/up":
            uid = qs.get("id", "")
            if re.fullmatch(r"[0-9a-f]{20}", uid):
                lock = app.up_lock(uid)
                if lock.acquire(timeout=5):
                    try:
                        app.up_cancel(uid)
                    finally:
                        lock.release()
            return self.send_json({"ok": True})
        self.fail(404, "Not found")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # on Windows this would let two servers share a port
    request_queue_size = 64


# =============================================================== the app (served to the iPhone and the computer's browser)

PAGE = r"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="PhoneDrop">
<meta name="format-detection" content="telephone=no">
<meta name="theme-color" content="#f2f2f7" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#000000" media="(prefers-color-scheme: dark)">
<link rel="apple-touch-icon" href="/icon.png">
<link rel="icon" href="/icon.png">
<link id="manifest" rel="manifest" href="/manifest.webmanifest">
<title>PhoneDrop</title>
<style>
:root{--bg:#f2f2f7;--card:#fff;--line:rgba(60,60,67,.16);--text:#000;--mute:#8a8a8e;--acc:#007aff;--ok:#34c759;--bad:#ff3b30;--warn:#ff9500;--fill:rgba(120,120,128,.12);--bar:rgba(249,249,249,.86);color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#000;--card:#1c1c1e;--line:rgba(84,84,88,.6);--text:#fff;--mute:#8d8d93;--acc:#0a84ff;--ok:#30d158;--bad:#ff453a;--warn:#ff9f0a;--fill:rgba(120,120,128,.24);--bar:rgba(22,22,24,.86)}}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;background:var(--bg);color:var(--text);font:17px/1.35 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Ubuntu,Cantarell,sans-serif;-webkit-text-size-adjust:100%}
body{min-height:100vh}
[hidden]{display:none!important}
button{font:inherit;color:inherit;background:none;border:0;padding:0;cursor:pointer}
a{color:var(--acc)}
svg{display:block}
.top{position:sticky;top:0;z-index:5;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:calc(env(safe-area-inset-top) + 10px) 16px 10px;background:var(--bar);-webkit-backdrop-filter:saturate(180%) blur(20px);backdrop-filter:saturate(180%) blur(20px);border-bottom:.5px solid var(--line)}
.top h1{font-size:20px;font-weight:700;margin:0;letter-spacing:-.01em;display:flex;align-items:center;gap:8px}
.top h1 img{width:26px;height:26px;border-radius:7px}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:13px;font-weight:600;padding:6px 11px;border-radius:999px;background:var(--fill);color:var(--mute);max-width:58vw;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.pill i{width:8px;height:8px;border-radius:50%;background:var(--mute);flex:none}
.pill.ok{color:var(--text)} .pill.ok i{background:var(--ok)}
.pill.warn i{background:var(--warn);animation:pulse .8s infinite alternate} .pill.bad i{background:var(--bad)}
@keyframes pulse{to{opacity:.25}}
main{max-width:1240px;margin:0 auto;padding:4px 16px calc(env(safe-area-inset-bottom) + 96px)}
.view{display:none} .view.on{display:block}
h2{font-size:30px;font-weight:700;letter-spacing:-.02em;margin:14px 4px 12px;display:flex;align-items:baseline;justify-content:space-between;gap:8px}
h2 small{font-size:15px;font-weight:400;color:var(--mute);letter-spacing:0}
.pick{display:flex;flex-direction:column;align-items:center;gap:4px;padding:26px 16px;text-align:center;background:var(--card);border-radius:14px;cursor:pointer;border:2px dashed transparent;transition:border-color .15s}
.pick:active{opacity:.8}
.pick .plus{width:58px;height:58px;border-radius:50%;background:var(--acc);color:#fff;display:grid;place-items:center;margin-bottom:8px;box-shadow:0 6px 16px rgba(0,122,255,.3)}
.pick .plus svg{width:28px;height:28px}
.pick b{font-size:17px;font-weight:600} .pick span{font-size:14px;color:var(--mute)}
.pick input{display:none}
.list{list-style:none;margin:12px 0 0;padding:0;background:var(--card);border-radius:14px;overflow:hidden}
.list:empty{display:none}
.list li{display:flex;align-items:center;gap:12px;padding:9px 10px 9px 12px;position:relative;min-height:62px}
.list li+li::before{content:"";position:absolute;top:0;left:68px;right:0;border-top:.5px solid var(--line)}
.list li.tap{cursor:pointer} .list li.tap:active{background:var(--fill)}
.th{width:44px;height:44px;border-radius:9px;background:var(--fill);flex:none;display:grid;place-items:center;overflow:hidden;color:var(--mute)}
.th img{width:100%;height:100%;object-fit:cover}
.th svg{width:22px;height:22px}
.meta{flex:1;min-width:0}
.name{font-size:16px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sub{font-size:13px;color:var(--mute);margin-top:2px;font-variant-numeric:tabular-nums}
.bar{height:4px;border-radius:2px;background:var(--fill);margin-top:7px;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:var(--acc);border-radius:2px;transition:width .3s linear}
li.done .bar{display:none} li.failed .sub{color:var(--bad)} li.paused .bar i{background:var(--mute)}
li.wait .bar i{background:var(--warn)}
.ib{width:36px;height:36px;border-radius:50%;display:grid;place-items:center;color:var(--acc);flex:none;text-decoration:none}
.ib:active{background:var(--fill)} .ib svg{width:20px;height:20px}
.ib.okm{color:var(--ok)} .ib.mute{color:var(--mute)}
.sum{display:flex;justify-content:space-between;align-items:center;gap:8px;margin:18px 4px 0;font-size:14px;color:var(--mute);font-variant-numeric:tabular-nums}
.sum button{color:var(--acc);font-size:14px;font-weight:600}
.empty{padding:36px 20px;text-align:center;color:var(--mute);font-size:15px;background:var(--card);border-radius:14px;margin-top:12px}
.compose{background:var(--card);border-radius:14px;overflow:hidden}
textarea{display:block;width:100%;min-height:104px;border:0;background:transparent;color:var(--text);font:inherit;font-size:17px;padding:14px;resize:vertical;outline:none}
.cbar{display:flex;justify-content:flex-end;gap:8px;padding:8px 10px;border-top:.5px solid var(--line)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;height:40px;padding:0 18px;border-radius:10px;background:var(--acc);color:#fff;font-size:16px;font-weight:600;text-decoration:none;white-space:nowrap}
.btn.ghost{background:var(--fill);color:var(--acc)} .btn.danger{background:var(--fill);color:var(--bad)}
.btn:active{opacity:.7} .btn:disabled{opacity:.4}
.ctext{font-size:16px;white-space:pre-wrap;word-break:break-word;display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden}
.banner{background:var(--card);border-radius:14px;padding:14px 16px;margin:12px 0 0;font-size:15px}
.banner>b:first-child{display:block;font-size:16px;margin-bottom:4px} .banner p b{color:var(--text)} .banner p{margin:0 0 10px;color:var(--mute)} .banner p:last-child{margin-bottom:0}
.banner.bad{box-shadow:inset 4px 0 var(--bad)} .banner.info{box-shadow:inset 4px 0 var(--acc)}
.banner .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:4px}
.code{font:700 36px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.14em;margin:8px 0 12px}
.addr{font:15px/1.3 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all;margin-top:8px}
.tabs{position:fixed;left:0;right:0;bottom:0;z-index:5;display:flex;background:var(--bar);-webkit-backdrop-filter:saturate(180%) blur(20px);backdrop-filter:saturate(180%) blur(20px);border-top:.5px solid var(--line);padding:6px 0 calc(env(safe-area-inset-bottom) + 4px)}
.tabs button{flex:1;display:flex;flex-direction:column;align-items:center;gap:2px;font-size:10.5px;font-weight:500;color:var(--mute);position:relative;padding:2px 0}
.tabs button.on{color:var(--acc)} .tabs svg{width:26px;height:26px}
.tabs .dot{position:absolute;top:0;left:calc(50% + 9px);width:9px;height:9px;border-radius:50%;background:var(--bad)}
.pair{min-height:100vh;display:grid;place-items:center;padding:24px}
.pairbox{width:100%;max-width:360px;text-align:center}
.pairbox img{width:88px;height:88px;border-radius:20px;box-shadow:0 8px 24px rgba(0,0,0,.18)}
.pairbox h1{font-size:30px;margin:18px 0 6px} .pairbox p{color:var(--mute);margin:0 0 22px}
.pairbox input{width:100%;height:58px;border-radius:12px;border:0;background:var(--card);color:var(--text);text-align:center;font:600 28px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.25em;outline:none}
.pairbox .btn{width:100%;height:50px;margin-top:12px;font-size:17px}
.pairbox .err{color:var(--bad);min-height:1.4em;margin:14px 0 0}
.pairbox .help{font-size:13px;margin-top:28px}
.sheet{position:fixed;inset:0;z-index:20;background:var(--bg);display:flex;flex-direction:column;animation:rise .22s ease-out}
@keyframes rise{from{transform:translateY(28px);opacity:0}}
.sbar{display:flex;align-items:center;gap:8px;padding:calc(env(safe-area-inset-top) + 8px) 12px 8px;border-bottom:.5px solid var(--line);background:var(--bar)}
.sbar button{color:var(--acc);font-weight:600;font-size:17px;padding:6px 4px;min-width:64px;text-align:left}
.stitle{flex:1;text-align:center;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sbar span{min-width:64px}
.sbody{flex:1;min-height:0;overflow:auto;padding:12px 16px}
.sbody.media{display:grid;place-items:center}
.sbody img,.sbody video{max-width:100%;max-height:100%;border-radius:8px;-webkit-touch-callout:default}
.sbody iframe{width:100%;height:100%;border:0;background:#fff;border-radius:8px}
.bigicon{color:var(--mute)} .bigicon svg{width:96px;height:96px}
.sfoot{padding:12px 16px calc(env(safe-area-inset-bottom) + 12px);border-top:.5px solid var(--line);background:var(--bar)}
.sfoot .row{display:flex;gap:10px;margin-top:10px} .sfoot .btn{flex:1}
.toast{position:fixed;left:50%;bottom:calc(env(safe-area-inset-bottom) + 86px);transform:translate(-50%,12px);background:rgba(30,30,30,.94);color:#fff;padding:10px 18px;border-radius:999px;font-size:15px;opacity:0;transition:.2s;pointer-events:none;z-index:30;max-width:90vw;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.toast.show{opacity:1;transform:translate(-50%,0)}
.dropall{position:fixed;inset:12px;z-index:40;border-radius:20px;background:rgba(0,122,255,.1);border:3px dashed var(--acc);display:grid;place-items:center;font-size:24px;font-weight:700;color:var(--acc);pointer-events:none}
@media (min-width:900px){
  main{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0 24px;align-items:start;padding-bottom:40px}
  #banners{grid-column:1/-1} .view{display:block} .tabs{display:none} .toast{bottom:24px}
}
</style></head>
<body>
<div id="pair" class="pair" hidden>
  <form class="pairbox" id="pairForm" autocomplete="off">
    <img src="/icon.png" alt="">
    <h1>PhoneDrop</h1>
    <p>Enter the pairing code shown on your computer.</p>
    <input id="code" inputmode="text" autocapitalize="none" autocorrect="off" spellcheck="false" maxlength="12" placeholder="code" aria-label="Pairing code">
    <button class="btn" id="pairBtn">Connect</button>
    <p class="err" id="pairErr"></p>
    <p class="help">The code is shown in the PhoneDrop window on your computer.</p>
  </form>
</div>

<div id="app" hidden>
  <header class="top">
    <h1><img src="/icon.png" alt="">PhoneDrop</h1>
    <button class="pill" id="status"><i></i><span>Connecting…</span></button>
  </header>
  <main>
    <div id="banners"></div>
    <section class="view" id="v-send">
      <h2>Send</h2>
      <label class="pick" id="pickLabel">
        <input type="file" id="pick" multiple>
        <div class="plus" id="plusIcon"></div>
        <b>Choose photos, videos or files</b>
        <span>They'll be saved on <span class="hostname">your computer</span></span>
      </label>
      <div class="sum" id="sum" hidden><span id="sumText"></span><button id="clearDone">Clear</button></div>
      <ul class="list" id="queue"></ul>
    </section>
    <section class="view" id="v-files">
      <h2>Files <small id="fcount"></small></h2>
      <div class="empty" id="fempty">No files yet. Files you send, and files put in the PhoneDrop folder on <span class="hostname">the computer</span>, show up here.</div>
      <ul class="list" id="files"></ul>
    </section>
    <section class="view" id="v-clip">
      <h2>Clipboard</h2>
      <div class="compose">
        <textarea id="clipIn" placeholder="Type or paste text, a link or a code…"></textarea>
        <div class="cbar"><button class="btn" id="clipSend">Send</button></div>
      </div>
      <div class="empty" id="cempty">Text you send appears here on both devices. Tap an item to copy it.</div>
      <ul class="list" id="clips"></ul>
    </section>
  </main>
  <nav class="tabs" id="tabs"></nav>
</div>

<div class="sheet" id="sheet" hidden></div>
<div class="dropall" id="dropall" hidden>Drop files to send</div>
<div class="toast" id="toast"></div>

<script>
"use strict";
/* ============================================================ basics */
const $ = s => document.querySelector(s);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const esc = s => String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const human = n => { const k=["B","KB","MB","GB","TB"]; let i=0; while(n>=1024&&i<4){n/=1024;i++} return (i? n.toFixed(n<10?1:0) : n)+" "+k[i]; };
const LS = {
  get(k, d){ try{ const v = localStorage.getItem("pd."+k); return v==null ? d : JSON.parse(v); }catch{ return d; } },
  set(k, v){ try{ localStorage.setItem("pd."+k, JSON.stringify(v)); }catch{} },
};
const svg = d => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
const I = {
  send: svg('<path d="M12 15V3M7 8l5-5 5 5M5 13v5a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-5"/>'),
  files: svg('<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>'),
  clip: svg('<rect x="8" y="2.5" width="8" height="4" rx="1"/><path d="M16 4.5h1a2 2 0 0 1 2 2V19a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6.5a2 2 0 0 1 2-2h1"/>'),
  plus: svg('<path d="M12 5v14M5 12h14"/>'),
  pause: '<svg viewBox="0 0 24 24" fill="currentColor"><rect x="6.5" y="5" width="4" height="14" rx="1.2"/><rect x="13.5" y="5" width="4" height="14" rx="1.2"/></svg>',
  play: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5.6v12.8a1 1 0 0 0 1.5.86l10.2-6.4a1 1 0 0 0 0-1.72L9.5 4.74A1 1 0 0 0 8 5.6z"/></svg>',
  retry: svg('<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>'),
  x: svg('<path d="M7 7l10 10M17 7L7 17"/>'),
  check: svg('<path d="M5 12.5l4.5 4.5L19 7"/>'),
  down: svg('<path d="M12 3v12M7 10l5 5 5-5M5 21h14"/>'),
  file: svg('<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>'),
  image: svg('<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/>'),
  video: svg('<rect x="2" y="6" width="14" height="12" rx="2"/><path d="M16 10l6-3v10l-6-3z"/>'),
  audio: svg('<path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>'),
};
const kind = n => {
  const e = (n.split(".").pop()||"").toLowerCase();
  if (["jpg","jpeg","png","gif","webp","heic","heif","bmp","avif","svg"].includes(e)) return "image";
  if (["mp4","mov","m4v","webm","3gp"].includes(e)) return "video";
  if (["mp3","m4a","wav","aac","flac","ogg","opus"].includes(e)) return "audio";
  if (["pdf","txt","md","csv","json","log"].includes(e)) return "doc";
  return "file";
};
const iconFor = k => I[k] || I.file;
const when = ts => { const d = new Date(ts*1000), now = new Date();
  return d.toDateString()===now.toDateString() ? d.toLocaleTimeString([], {hour:"numeric", minute:"2-digit"}) : d.toLocaleDateString([], {month:"short", day:"numeric"}); };
const eta = s => s < 60 ? Math.ceil(s)+" s" : s < 3600 ? Math.ceil(s/60)+" min" : (s/3600).toFixed(1)+" h";
const wide = () => matchMedia("(min-width: 900px)").matches;
function toast(m){ const t=$("#toast"); t.textContent=m; t.classList.add("show"); clearTimeout(t._h); t._h=setTimeout(()=>t.classList.remove("show"), 2200); }

const IS_LOCAL = ["localhost","127.0.0.1","[::1]"].includes(location.hostname);
const IOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform==="MacIntel" && navigator.maxTouchPoints>1);
const STANDALONE = navigator.standalone === true || matchMedia("(display-mode: standalone)").matches;
let T = (new URLSearchParams(location.search).get("t") || LS.get("t","") || "").toLowerCase();
let BASE = location.origin;
let SID = LS.get("sid", null);
const CID = LS.get("cid", null) || (() => { const c = Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2,"0")).join(""); LS.set("cid", c); return c; })();
let S = null;                                  // latest state from the computer
const mineFiles = new Set(), mineClips = new Set();

/* ============================================================ requests */
const api = (p, base=BASE) => base + p + (p.includes("?") ? "&" : "?") + "t=" + encodeURIComponent(T);
async function req(method, p, {body, ms=15000, signal, base}={}){
  const c = new AbortController(), tm = setTimeout(() => c.abort(), ms);
  const onAbort = () => c.abort();
  if (signal) signal.addEventListener("abort", onAbort);
  try {
    let r;
    try {
      r = await fetch(api(p, base), {method, cache:"no-store", signal:c.signal,
        headers: body!==undefined ? {"Content-Type":"application/json"} : {},
        body: body!==undefined ? JSON.stringify(body) : undefined});
    } catch { const e = new Error("No connection"); e.net = true; throw e; }
    let j = {};
    try { j = await r.json(); } catch { if (r.ok) { const e = new Error("No connection"); e.net = true; throw e; } }
    if (!r.ok){ const e = new Error(j.error || ("Error "+r.status)); e.status = r.status; e.data = j; throw e; }
    return j;
  } finally { clearTimeout(tm); if (signal) signal.removeEventListener("abort", onAbort); }
}

/* ============================================================ connection: find the computer, keep it found */
const Net = {online:false, searching:false, waiters:[], since:0, offSince:0};
function setPill(kind, text){ const p=$("#status"); p.className="pill "+kind; p.querySelector("span").textContent=text; }
function goOnline(){
  Net.online = true; Net.offSince = 0;
  Net.waiters.splice(0).forEach(f => f());
  setPill("ok", S && S.via && S.via!=="Local network" ? "Connected · "+S.via.replace("iPhone Personal ","") : "Connected");
  updateOfflineBanner();
}
function goOffline(){
  if (Net.online){ Net.online = false; Net.offSince = Date.now(); }
  if (!Net.offSince) Net.offSince = Date.now();
  setPill("warn", "Reconnecting…");
  search();
}
function whenOnline(){ return Net.online ? Promise.resolve() : new Promise(r => { Net.waiters.push(r); search(); }); }
const visible = () => document.hidden ? new Promise(r => { const f=()=>{ if(!document.hidden){ document.removeEventListener("visibilitychange", f); r(); } }; document.addEventListener("visibilitychange", f); }) : Promise.resolve();

async function probe(base, ms){
  const j = await req("GET", "/api/ping", {ms, base});
  if (j.app !== "phonedrop" || (SID && j.id !== SID)) throw new Error("not ours");
  return base;
}
const firstOk = (bases, ms) => bases.length ? Promise.any(bases.map(b => probe(b, ms))).catch(() => null) : Promise.resolve(null);
function knownBases(){
  const port = LS.get("port", location.port || "80"), out = [BASE, location.origin];
  const m = LS.get("mdns", null); if (m) out.push(`http://${m}:${port}`);
  for (const ip of LS.get("ips", [])) out.push(`http://${ip}:${port}`);
  return [...new Set(out)];
}
async function locate(){
  const port = LS.get("port", location.port || "80");
  let b = await firstOk([BASE], 2500);              if (b) return b;
  b = await firstOk(knownBases(), 3000);            if (b) return b;
  if (IS_LOCAL) return null;
  // The computer may have joined this iPhone's Personal Hotspot (Wi-Fi, Bluetooth or USB).
  const hs = []; for (let i=2; i<=14; i++) hs.push(`http://172.20.10.${i}:${port}`);
  b = await firstOk(hs, 3000);                      if (b) return b;
  // Its address may have changed on the same network: sweep the last known subnets.
  if (!SID) return null;
  const nets = [...new Set(LS.get("ips", []).concat([location.hostname])
    .filter(ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && !ip.startsWith("172.20.10."))
    .map(ip => ip.split(".").slice(0,3).join(".")))];
  for (const n of nets) for (let s=1; s<255; s+=64){
    const list = []; for (let i=s; i<Math.min(s+64,255); i++) list.push(`http://${n}.${i}:${port}`);
    b = await firstOk(list, 2500); if (b) return b;
    if (Net.online) return null;
  }
  return null;
}
async function search(){
  if (Net.searching || Net.online) return;
  Net.searching = true;
  let delay = 700;
  try {
    while (!Net.online){
      await visible();
      setPill("warn", "Searching…");
      const b = await locate();
      if (Net.online) break;
      if (b){
        if (b !== BASE){ BASE = b; lastFilesKey = ""; }
        goOnline(); break;
      }
      setPill("bad", "Not connected");
      updateOfflineBanner();
      await sleep(delay); delay = Math.min(delay*1.6, 6000);
    }
  } finally { Net.searching = false; }
}

/* live sync: long-poll the computer; every answer doubles as a heartbeat */
let waitCtl = null, kicked = false, syncing = false;
async function syncLoop(){
  if (syncing) return; syncing = true;
  try {
    for (;;){
      await whenOnline();
      waitCtl = new AbortController(); kicked = false;
      try {
        const s = await req("GET", "/api/wait?since="+Net.since, {ms:25000, signal:waitCtl.signal});
        Net.since = s.ver; apply(s);
        if (!Net.online) goOnline();
      } catch (e) {
        if (e.status === 403){ showPair("The pairing code has changed. Enter the new code from your computer."); return; }
        if (e.status === 429){ await sleep(5000); continue; }
        if (kicked) continue;
        goOffline();
      }
    }
  } finally { syncing = false; }
}
function kick(){ kicked = true; if (waitCtl) waitCtl.abort(); }
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return;
  kick();
  for (const it of Q) if (it.state==="active" && it.xhr && Date.now()-it.last > 3000) it.xhr.abort();
});
addEventListener("online", kick);
addEventListener("pageshow", e => { if (e.persisted) kick(); });

/* ============================================================ state → screen */
let lastFilesKey = null, lastClipKey = null, clipIds = null, fileNames = null;
function apply(s){
  S = s; SID = s.id;
  LS.set("sid", s.id); LS.set("port", String(s.port)); LS.set("ips", s.addrs.map(a => a.ip)); LS.set("mdns", s.mdns || null);
  document.querySelectorAll(".hostname").forEach(e => e.textContent = s.host);
  goOnline();
  renderFiles(s.files); renderClips(s.clips); renderPairCard(); suggestions();
}

function renderFiles(files){
  $("#fcount").textContent = files.length ? files.length + (files.length===1 ? " file" : " files") : "";
  $("#fempty").hidden = files.length > 0;
  const key = BASE + JSON.stringify(files);
  if (key === lastFilesKey) return; lastFilesKey = key;
  $("#files").innerHTML = files.map(f => {
    const k = kind(f.name), n = encodeURIComponent(f.name);
    const th = k==="image" && f.size < 8e6 && (IOS || !/\.(heic|heif)$/i.test(f.name))
      ? `<img loading="lazy" src="${api("/dl?inline=1&name="+n+"&v="+f.mtime)}" alt="" onerror="this.replaceWith(document.createRange().createContextualFragment(I.image))">` : iconFor(k);
    return `<li class="tap" data-open="${esc(f.name)}"><div class="th">${th}</div>
      <div class="meta"><div class="name">${esc(f.name)}</div><div class="sub">${human(f.size)} · ${when(f.added)}</div></div>
      <a class="ib" href="${api("/dl?name="+n)}" download="${esc(f.name)}" aria-label="Download ${esc(f.name)}">${I.down}</a></li>`;
  }).join("");
  const names = new Set(files.map(f => f.name));
  if (fileNames){
    const fresh = files.filter(f => !fileNames.has(f.name) && !mineFiles.has(f.name));
    if (fresh.length){ toast(fresh.length===1 ? "New file: "+fresh[0].name : fresh.length+" new files"); badge("files"); }
  }
  fileNames = names;
}

const linkify = s => s.replace(/https?:\/\/[^\s<]+/g, u => `<a href="${u}" target="_blank" rel="noopener">${u}</a>`);
function renderClips(clips){
  $("#cempty").hidden = clips.length > 0;
  const key = clips.map(c => c.id).join();
  if (key === lastClipKey) return; lastClipKey = key;
  $("#clips").innerHTML = clips.map(c => `<li class="tap" data-clip="${c.id}"><div class="meta">
      <div class="ctext">${linkify(esc(c.text))}</div><div class="sub">${esc(c.src)} · ${when(c.ts)} · Tap to copy</div></div>
      <button class="ib mute" data-delclip="${c.id}" aria-label="Remove">${I.x}</button></li>`).join("");
  const ids = new Set(clips.map(c => c.id));
  if (clipIds){
    const fresh = clips.filter(c => !clipIds.has(c.id) && !mineClips.has(c.id));
    if (fresh.length){ toast("New text from "+fresh[0].src); badge("clip"); }
  }
  clipIds = ids;
}

/* ============================================================ banners */
const B = {};
function banner(id, html, cls="info"){
  if (html == null) { if (!(id in B)) return; delete B[id]; }
  else { if (B[id] && B[id].html===html) return; B[id] = {html, cls}; }
  $("#banners").innerHTML = Object.entries(B).map(([k,v]) => `<div class="banner ${v.cls}">${v.html}</div>`).join("");
}
const dismissed = id => LS.get("dismiss."+id, false);
function updateOfflineBanner(){
  clearTimeout(updateOfflineBanner.t);
  if (Net.online){ banner("off", null); return; }
  updateOfflineBanner.t = setTimeout(() => { if (Net.online) return;
    const host = S ? esc(S.host) : "your computer";
    banner("off", `<b>Can't reach ${host}</b><p>Still looking… Check that PhoneDrop is running on the computer and both devices are on the same Wi-Fi.</p><p>No Wi-Fi? Turn on Personal Hotspot on this iPhone and connect the computer to it over Wi-Fi, Bluetooth or USB. PhoneDrop will find it.</p>`, "bad");
  }, 2500);
}
function renderPairCard(){
  if (!IS_LOCAL || dismissed("pair")) return;
  const m = S.mdns ? `<div class="addr">http://${esc(S.mdns)}:${S.port}</div><div class="sub">Keeps working when the network changes</div>` : "";
  const ips = S.addrs.map(a => `<div class="addr">http://${a.ip}:${S.port}</div><div class="sub">${esc(a.label)}</div>`).join("");
  banner("pair", `<b>Connect your iPhone</b><p>In Safari on the iPhone, open one of these addresses and enter this code:</p>
    <div class="code">${esc(T)}</div>${m}${ips}
    <p style="margin-top:12px">No shared Wi-Fi? Turn on Personal Hotspot on the iPhone and connect this computer to it over Wi-Fi, Bluetooth or USB.</p>
    <div class="row"><button class="btn ghost" data-dismiss="pair">Hide</button></div>`);
}
let mdnsState = "unknown";
async function suggestions(){
  if (IS_LOCAL) return;
  if (mdnsState === "unknown"){
    mdnsState = "checking";
    if (S.mdns && location.hostname !== S.mdns && !dismissed("mdns")){
      const b = `http://${S.mdns}:${S.port}`;
      try { await probe(b, 3000); mdnsState = "available";
        banner("mdns", `<b>Use the address that never breaks</b><p>Open PhoneDrop at <b>${esc(S.mdns)}</b> so it keeps working when your computer gets a new network address. Add that page to your Home Screen.</p>
          <div class="row"><a class="btn" href="${b}/?t=${encodeURIComponent(T)}">Switch</a><button class="btn ghost" data-dismiss="mdns">Not now</button></div>`);
      } catch { mdnsState = "unavailable"; }
    } else mdnsState = "done";
  }
  if (IOS && !STANDALONE && mdnsState !== "available" && mdnsState !== "checking" && !dismissed("install"))
    banner("install", `<b>Install PhoneDrop</b><p>Tap the Share button <span aria-hidden="true">⬆︎</span>, then <b>Add to Home Screen</b>. It opens full-screen like a normal app and remembers your computer.</p>
      <div class="row"><button class="btn ghost" data-dismiss="install">Got it</button></div>`);
}
$("#banners").addEventListener("click", e => {
  const d = e.target.closest("[data-dismiss]"); if (!d) return;
  LS.set("dismiss."+d.dataset.dismiss, true); banner(d.dataset.dismiss, null);
});

/* ============================================================ tabs */
let view = LS.get("view", "send");
const TABS = [["send","Send",I.send],["files","Files",I.files],["clip","Clipboard",I.clip]];
$("#tabs").innerHTML = TABS.map(([v,l,ic]) => `<button data-v="${v}">${ic}<span>${l}</span><i class="dot" hidden></i></button>`).join("");
$("#plusIcon").innerHTML = I.plus;
function setView(v){
  view = v; LS.set("view", v);
  document.querySelectorAll(".view").forEach(s => s.classList.toggle("on", s.id === "v-"+v));
  document.querySelectorAll(".tabs button").forEach(b => b.classList.toggle("on", b.dataset.v === v));
  badge(v, false);
}
function badge(v, on=true){
  if (on && (v === view || wide())) return;
  const b = document.querySelector(`.tabs button[data-v="${v}"] .dot`); if (b) b.hidden = !on;
}
$("#tabs").addEventListener("click", e => { const b = e.target.closest("button"); if (b){ setView(b.dataset.v); scrollTo(0,0); } });

/* ============================================================ sending files (chunked, resumable) */
const Q = [];
let pumping = false, chunk = 1 << 20;
const samples = []; let totalSent = 0;
function addSent(n){ totalSent += n; const t = performance.now(); samples.push([t, totalSent]); while (samples.length > 2 && t - samples[0][0] > 5000) samples.shift(); }
function speed(){ if (samples.length < 2) return 0; const a = samples[0], b = samples[samples.length-1];
  if (performance.now() - b[0] > 3000) return 0; const dt = (b[0]-a[0])/1000; return dt > 0.4 ? (b[1]-a[1])/dt : 0; }

function enqueue(list){
  const files = Array.from(list); if (!files.length) return;
  for (const f of files){
    const li = document.createElement("li");
    const thumb = kind(f.name)==="image" && f.size < 25e6 ? `<img src="${URL.createObjectURL(f)}" alt="">` : iconFor(kind(f.name));
    li.innerHTML = `<div class="th">${thumb}</div><div class="meta"><div class="name">${esc(f.name)}</div><div class="bar"><i></i></div><div class="sub"></div></div><button class="ib"></button>`;
    const it = {file:f, id:null, offset:0, sent:0, state:"queued", el:li, last:Date.now()};
    li.querySelector(".ib").onclick = () => act(it);
    $("#queue").appendChild(li); Q.push(it); draw(it);
  }
  if (!wide()) setView("send");
  drawSum(); pump();
}
function act(it){
  if (it.state === "active" || it.state === "queued"){ it.state = "paused"; if (it.xhr) it.xhr.abort(); }
  else if (it.state === "paused" || it.state === "failed"){ it.state = "queued"; it.err = null; pump(); }
  draw(it); drawSum();
}
function draw(it){
  const li = it.el, size = it.file.size;
  li.className = it.state + (it.wait ? " wait" : "");
  li.querySelector(".bar i").style.width = (size ? Math.min(100, it.sent/size*100) : 100) + "%";
  const sub = {
    queued: `${human(size)} · Waiting to send`,
    active: it.wait ? `Waiting for connection… ${human(it.sent)} of ${human(size)}` : `${human(it.sent)} of ${human(size)}`,
    paused: `Paused · ${human(it.sent)} of ${human(size)}`,
    failed: `Not sent: ${it.err || "error"} · Tap ↻ to retry`,
    done: `${human(size)} · Sent`,
  }[it.state];
  li.querySelector(".sub").textContent = sub;
  const b = li.querySelector(".ib");
  b.innerHTML = it.state==="done" ? I.check : it.state==="paused" ? I.play : it.state==="failed" ? I.retry : I.pause;
  b.className = "ib" + (it.state==="done" ? " okm" : "");
  b.disabled = it.state === "done";
  b.setAttribute("aria-label", {done:"Sent", paused:"Resume", failed:"Retry"}[it.state] || "Pause");
}
let rafPending = false;
function drawSoon(it){ it.dirty = true; if (rafPending) return; rafPending = true;
  requestAnimationFrame(() => { rafPending = false; for (const q of Q) if (q.dirty){ q.dirty = false; draw(q); } drawSum(); }); }
function drawSum(){
  const n = Q.length; $("#sum").hidden = !n; if (!n) return;
  const done = Q.filter(i => i.state==="done").length, failed = Q.filter(i => i.state==="failed").length;
  const left = Q.filter(i => i.state==="active" || i.state==="queued");
  let t;
  if (left.length){
    const rem = left.reduce((a,i) => a + i.file.size - i.sent, 0), sp = speed();
    t = `${done} of ${n} sent` + (sp ? ` · ${human(sp)}/s · ${eta(rem/sp)} left` : "");
  } else t = `${done} of ${n} sent` + (failed ? ` · ${failed} not sent` : done===n ? " ✓" : "");
  $("#sumText").textContent = t;
}
$("#clearDone").onclick = () => {
  for (let i = Q.length-1; i >= 0; i--) if (Q[i].state==="done" || Q[i].state==="failed"){
    const img = Q[i].el.querySelector(".th img"); if (img) URL.revokeObjectURL(img.src);
    if (Q[i].state==="failed" && Q[i].id) req("DELETE", "/api/up?id="+Q[i].id).catch(()=>{});
    Q[i].el.remove(); Q.splice(i,1);
  }
  drawSum();
};

async function pump(){
  if (pumping) return; pumping = true;
  try { for (;;){ const it = Q.find(i => i.state === "queued"); if (!it) break; await upload(it); } }
  finally { pumping = false; drawSum(); }
  const n = Q.filter(i => i.state==="done" && !i.told); Q.forEach(i => { if (i.state==="done") i.told = true; });
  if (n.length && !Q.some(i => i.state==="queued" || i.state==="active"))
    toast(n.length===1 ? "Sent to "+(S ? S.host : "computer") : `${n.length} files sent to ${S ? S.host : "computer"}`);
}
async function upload(it){
  it.state = "active"; draw(it);
  let fails = 0;
  while (it.state === "active"){
    if (!Net.online){ it.wait = true; draw(it); await whenOnline(); it.wait = false; draw(it); if (it.state !== "active") return; }
    try {
      if (!it.id){
        const r = await req("POST", "/api/up/init", {body:{name:it.file.name, size:it.file.size, mtime:it.file.lastModified||0, cid:CID}});
        it.id = r.id; it.offset = it.sent = r.offset;
        if (r.done) return finish(it, r.name);
      }
      const start = it.offset, end = Math.min(it.file.size, start + chunk), t0 = performance.now();
      const r = await putChunk(it, start, end);
      fails = 0;
      if (r.done) return finish(it, r.name);
      it.offset = it.sent = r.offset;
      const dt = (performance.now() - t0) / 1000;   // aim for ~3 s per chunk: big on Wi-Fi, small on Bluetooth
      if (end - start >= chunk) chunk = Math.max(256*1024, Math.min(32*1024*1024, Math.round(chunk * Math.min(2, Math.max(0.5, 3/Math.max(dt, 0.01))) / 65536) * 65536));
    } catch (e) {
      if (it.state !== "active") return;
      if (e.status === 409 && e.data && e.data.offset != null){ it.offset = it.sent = e.data.offset; continue; }
      if (e.status === 404){ it.id = null; continue; }
      if (e.status === 403){ showPair("The pairing code has changed. Enter the new code from your computer."); it.state = "queued"; return; }
      if (e.status === 507 || (e.status >= 400 && e.status < 500 && ![408,429].includes(e.status))){ it.state = "failed"; it.err = e.message; draw(it); return; }
      fails++; it.sent = it.offset; drawSoon(it);
      if (fails >= 2) goOffline();
      await sleep(Math.min(500 * fails, 4000));
    }
  }
}
function putChunk(it, start, end){
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("PUT", api(`/api/up/chunk?id=${it.id}&offset=${start}`));
    it.last = Date.now();
    const watchdog = setInterval(() => { if (Date.now() - it.last > 20000) x.abort(); }, 2000);  // stalled link
    x.upload.onprogress = e => { it.last = Date.now(); const s = start + e.loaded; if (s > it.sent){ addSent(s - it.sent); it.sent = s; } drawSoon(it); };
    x.onload = () => { clearInterval(watchdog); let j = {}; try { j = JSON.parse(x.responseText); } catch {}
      if (x.status === 200) resolve(j); else { const e = new Error(j.error || "Error "+x.status); e.status = x.status || undefined; e.data = j; reject(e); } };
    x.onerror = x.onabort = x.ontimeout = () => { clearInterval(watchdog); const e = new Error("No connection"); e.net = true; reject(e); };
    it.xhr = x;
    x.send(it.file.slice(start, end));
  });
}
function finish(it, name){
  it.state = "done"; it.offset = it.sent = it.file.size; it.xhr = null;
  mineFiles.add(name); draw(it); drawSum();
}
$("#pick").addEventListener("change", e => { enqueue(e.target.files); e.target.value = ""; });
let dragDepth = 0;
const hasFiles = e => e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files");
addEventListener("dragenter", e => { if (!hasFiles(e)) return; dragDepth++; $("#dropall").hidden = false; });
addEventListener("dragleave", e => { if (!hasFiles(e)) return; if (--dragDepth <= 0){ dragDepth = 0; $("#dropall").hidden = true; } });
addEventListener("dragover", e => { if (hasFiles(e)) e.preventDefault(); });
addEventListener("drop", e => { if (!hasFiles(e)) return; e.preventDefault(); dragDepth = 0; $("#dropall").hidden = true; if (!$("#app").hidden) enqueue(e.dataTransfer.files); });
addEventListener("beforeunload", e => { if (Q.some(i => i.state==="active" || i.state==="queued")){ e.preventDefault(); e.returnValue = ""; } });

/* ============================================================ files: open, save, delete */
function openSheet(title, body, foot="", media=false){
  const sh = $("#sheet");
  sh.innerHTML = `<div class="sbar"><button data-close>Done</button><div class="stitle">${esc(title)}</div><span></span></div>
    <div class="sbody${media ? " media" : ""}">${body}</div>${foot ? `<div class="sfoot">${foot}</div>` : ""}`;
  sh.hidden = false; document.body.style.overflow = "hidden";
}
function closeSheet(){ const sh = $("#sheet"); sh.querySelectorAll("video,audio").forEach(m => m.pause()); sh.hidden = true; sh.innerHTML = ""; document.body.style.overflow = ""; }
$("#sheet").addEventListener("click", async e => {
  if (e.target.closest("[data-close]")) return closeSheet();
  const d = e.target.closest("[data-del]");
  if (d){
    const name = d.dataset.del;
    if (!confirm(`Delete “${name}” from ${S ? S.host : "the computer"}?`)) return;
    try { await req("DELETE", "/api/file?name="+encodeURIComponent(name)); closeSheet(); toast("Deleted"); }
    catch (er) { toast(er.net ? "Not connected" : er.message); }
  }
  if (e.target.closest("[data-reconnect]")){ closeSheet(); kick(); goOffline(); }
});
addEventListener("keydown", e => { if (e.key === "Escape" && !$("#sheet").hidden) closeSheet(); });
$("#files").addEventListener("click", e => {
  if (e.target.closest("a")) return;
  const li = e.target.closest("[data-open]"); if (!li || !S) return;
  const f = S.files.find(x => x.name === li.dataset.open); if (!f) return;
  const k = kind(f.name), n = encodeURIComponent(f.name), src = api("/dl?inline=1&name="+n+"&v="+f.mtime);
  let body, hint = "", media = true;
  if (k === "image"){ body = `<img src="${src}" alt="">`; hint = IOS ? "Touch and hold the photo to save it to Photos." : ""; }
  else if (k === "video"){ body = `<video src="${src}" controls playsinline preload="metadata"></video>`; hint = IOS ? "To keep it, tap Download, then open it in Files and choose Save Video." : ""; }
  else if (k === "audio"){ body = `<audio src="${src}" controls></audio>`; }
  else if (k === "doc"){ body = `<iframe src="${src}"></iframe>`; }
  else { body = `<div class="bigicon">${iconFor(k)}</div>`; }
  openSheet(f.name, body,
    `<div class="sub">${human(f.size)} · ${when(f.added)}${hint ? " · "+hint : ""}</div>
     <div class="row"><a class="btn" href="${api("/dl?name="+n)}" download="${esc(f.name)}">${I.down.replace("<svg", '<svg width="18" height="18"')} Download</a>
     <button class="btn danger" data-del="${esc(f.name)}">Delete</button></div>`, media);
});

/* ============================================================ clipboard */
function copyText(t){
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(t).then(() => true, () => false);
  const ta = document.createElement("textarea");
  ta.value = t; ta.setAttribute("readonly", ""); ta.style.cssText = "position:fixed;top:0;left:0;opacity:0;font-size:16px";
  document.body.appendChild(ta); ta.focus(); ta.select(); ta.setSelectionRange(0, t.length);
  let ok = false; try { ok = document.execCommand("copy"); } catch {}
  ta.remove(); return Promise.resolve(ok);
}
$("#clipSend").onclick = async () => {
  const ta = $("#clipIn"), t = ta.value; if (!t.trim()) return ta.focus();
  const btn = $("#clipSend"); btn.disabled = true;
  try { const r = await req("POST", "/api/clip", {body:{text:t}}); mineClips.add(r.clip.id); ta.value = ""; toast("Sent to "+(S ? S.host : "computer")); }
  catch (e) { toast(e.net ? "Not connected. Try again in a moment." : e.message); }
  finally { btn.disabled = false; }
};
$("#clipIn").addEventListener("keydown", e => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) $("#clipSend").click(); });
$("#clips").addEventListener("click", async e => {
  if (e.target.closest("a")) return;
  const del = e.target.closest("[data-delclip]");
  if (del){ req("DELETE", "/api/clip?id="+del.dataset.delclip).catch(() => toast("Not connected")); return; }
  const li = e.target.closest("[data-clip]"); if (!li || !S) return;
  const c = S.clips.find(x => x.id === li.dataset.clip); if (!c) return;
  toast(await copyText(c.text) ? "Copied" : "Couldn't copy. Touch and hold the text instead.");
});

/* ============================================================ connection details */
$("#status").onclick = () => {
  const port = S ? S.port : location.port;
  const rows = S ? S.addrs.map(a => `<div class="addr">http://${a.ip}:${port}</div><div class="sub">${esc(a.label)}</div>`).join("") : "";
  const m = S && S.mdns ? `<div class="addr">http://${esc(S.mdns)}:${port}</div><div class="sub">Name address (keeps working when the network changes)</div>` : "";
  openSheet("Connection", `
    <div class="banner ${Net.online ? "info" : "bad"}"><b>${Net.online ? "Connected to "+esc(S ? S.host : "computer") : "Not connected"}</b>
      <p>${Net.online ? "Using "+esc(BASE)+(S && S.via ? " · "+esc(S.via) : "") : "Looking for your computer on every network it was seen on…"}</p>
      <div class="row"><button class="btn ghost" data-reconnect>Reconnect now</button></div></div>
    <div class="banner"><b>Addresses of ${esc(S ? S.host : "the computer")}</b>${m}${rows || "<p>Not known yet.</p>"}</div>
    <div class="banner"><b>No Wi-Fi? Use Bluetooth or a cable</b>
      <p>1. On this iPhone: Settings → Personal Hotspot → turn on <b>Allow Others to Join</b>.</p>
      <p>2. On the computer, connect to the iPhone in one of these ways:<br>• <b>Wi-Fi</b>: join the iPhone's network (fastest).<br>• <b>Bluetooth</b>: pair with the iPhone, then join its network (Windows: Bluetooth icon → Join a Personal Area Network; Linux: Bluetooth settings → Network). Slow, so best for photos and text.<br>• <b>USB</b>: plug in the cable and tap Trust on the iPhone.</p>
      <p>3. Open PhoneDrop. It finds the computer by itself.</p></div>
    <div class="banner"><b>Pairing</b><p>Code: <b>${esc(T)}</b></p><div class="row"><button class="btn danger" id="unpair">Forget this computer</button></div></div>`);
  $("#unpair").onclick = () => { if (!confirm("Forget this computer? You'll need the pairing code again.")) return;
    ["t","sid","ips","mdns","port"].forEach(k => localStorage.removeItem("pd."+k)); location.href = location.pathname; };
};

/* ============================================================ pairing + start */
function showPair(msg){
  $("#app").hidden = true; $("#pair").hidden = false;
  $("#pairErr").textContent = msg || "";
  setTimeout(() => $("#code").focus(), 150);
}
$("#pairForm").addEventListener("submit", async e => {
  e.preventDefault();
  const code = $("#code").value.trim().toLowerCase().replace(/[^a-z0-9]/g, "");
  if (!code) return;
  const btn = $("#pairBtn"); btn.disabled = true; btn.textContent = "Connecting…"; $("#pairErr").textContent = "";
  T = code;
  try { const j = await req("GET", "/api/ping", {ms:6000}); SID = j.id; LS.set("sid", j.id); start(); }
  catch (er) {
    $("#pairErr").textContent = er.status === 403 ? "That code isn't right. Check the code on your computer."
      : er.status === 429 ? "Too many tries. Wait a minute, then try again."
      : "Can't reach the computer. Is PhoneDrop running there?";
  } finally { btn.disabled = false; btn.textContent = "Connect"; }
});
function start(){
  LS.set("t", T);
  $("#pair").hidden = true; $("#app").hidden = false;
  const u = new URL(location.href);
  if (u.searchParams.get("t") !== T){ u.searchParams.set("t", T); history.replaceState(null, "", u); }
  $("#manifest").href = "/manifest.webmanifest?t=" + encodeURIComponent(T);
  setView(wide() ? "send" : view);
  syncLoop();
}
(async function boot(){
  if (!T) return showPair();
  try { await req("GET", "/api/ping", {ms:5000}); }
  catch (e) {
    if (e.status === 403) return showPair(LS.get("t","") ? "The pairing code has changed. Enter the new code from your computer." : "");
    if (e.status === 429) return showPair("Too many tries. Wait a minute, then try again.");
  }
  start();
})();
</script>
</body></html>
"""
PAGE_BYTES = PAGE.encode()


# =============================================================== main


def load_config(args):
    APP_DIR.mkdir(exist_ok=True)
    path = APP_DIR / "config.json"
    try:
        cfg = json.loads(path.read_text())
    except (OSError, ValueError):
        cfg = {}
    if args.code:
        cfg["token"] = re.sub(r"[^a-z0-9]", "", args.code.lower())
    if args.new_code or not cfg.get("token"):
        cfg["token"] = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
    cfg.setdefault("id", secrets.token_hex(8))
    if args.port:
        cfg["port"] = args.port
    cfg.setdefault("port", 8765)
    if args.dir:
        cfg["dir"] = str(Path(args.dir).expanduser())
    cfg.setdefault("dir", str(Path.home() / "PhoneDrop"))
    if args.name:
        cfg["name"] = re.sub(r"[^a-z0-9-]", "", args.name.lower()) or "phonedrop"
    cfg.setdefault("name", "phonedrop")
    try:
        path.write_text(json.dumps(cfg, indent=2))
    except OSError:
        pass
    return cfg


def print_qr(url):
    try:
        import qrcode
        qr = qrcode.QRCode(border=1)
        qr.add_data(url)
        qr.make(fit=True)
        qr.print_ascii(invert=True)
        return True
    except Exception:
        return False


def main():
    ap = argparse.ArgumentParser(description="Move files and text between an iPhone and this computer.")
    ap.add_argument("-d", "--dir", help="shared folder (default: ~/PhoneDrop; remembered)")
    ap.add_argument("-p", "--port", type=int, help="port (default: 8765; remembered)")
    ap.add_argument("--name", help="network name, NAME.local (default: phonedrop; remembered)")
    ap.add_argument("--code", help="set your own pairing code (remembered)")
    ap.add_argument("--new-code", action="store_true", help="make a new pairing code (unpairs every phone)")
    ap.add_argument("--no-browser", action="store_true", help="don't open the PhoneDrop window on this computer")
    ap.add_argument("--no-mdns", action="store_true", help="don't announce NAME.local on the network")
    args = ap.parse_args()

    cfg = load_config(args)
    folder = Path(cfg["dir"]).expanduser().resolve()
    folder.mkdir(parents=True, exist_ok=True)

    server = None
    for port in range(cfg["port"], cfg["port"] + 20):
        try:
            server = Server(("0.0.0.0", port), Handler)
            break
        except OSError:
            continue
    if not server:
        sys.exit(f"No free port between {cfg['port']} and {cfg['port'] + 19}. Is PhoneDrop already running?")
    port = server.server_address[1]

    app = App(folder, cfg["token"], port, cfg["id"], f"{cfg['name']}.local")
    Handler.app = app
    if not args.no_mdns:
        app.mdns = MDNS(app.mdns_name, app)
    app.refresh_addrs(announce=False)
    if app.mdns and app.mdns.ok:
        app.mdns.start()
    threading.Thread(target=app.watch, daemon=True).start()

    print(f"\n  PhoneDrop {VERSION} is running.  Press Ctrl+C to stop.\n")
    print(f"  Pairing code :  {app.token}")
    print(f"  Shared folder:  {folder}\n")
    print("  On your iPhone, open Safari, go to one of these addresses and enter the code:")
    if app.mdns and app.mdns.ok:
        print(f"    http://{app.mdns_name}:{port}".ljust(36) + "  works on any network (recommended)")
    for ip, label in app.addrs:
        print(f"    http://{ip}:{port}".ljust(36) + f"  {label}")
    if not app.addrs:
        print("    (no network yet; connect to Wi-Fi or the iPhone's hotspot, and it will show up here)")
    if app.mdns and not app.mdns.ok:
        print(f"    (the {app.mdns_name} name is unavailable here: {app.mdns.error})")
    if app.addrs:
        print()
        if not print_qr(f"http://{app.addrs[0][0]}:{port}/?t={app.token}"):
            print("  Tip: run `pip install qrcode` to get a QR code here that you can scan.")
    print("\n  No shared Wi-Fi? Turn on Personal Hotspot on the iPhone and connect this computer")
    print("  to it over Wi-Fi, Bluetooth or USB. PhoneDrop picks up the new connection by itself.\n", flush=True)

    if not args.no_browser:
        threading.Timer(0.6, webbrowser.open, [f"http://localhost:{port}/?t={app.token}"]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.")


if __name__ == "__main__":
    main()
