#!/usr/bin/env python3
"""
IPTV Explorer Companion
=======================
A small local helper for the IPTV Explorer interface. Standard library only.

* Listens on 127.0.0.1 only, and serves the interface (index.html next to this file).
* Every request to the IPTV server (API, playlist, download, playback, retries) goes
  through ONE gate, so the account never has more than one simultaneous upstream
  connection opened by this app.
* Credentials never leave this process except to the IPTV server itself. Logs are masked.
* Saved profiles: secrets encrypted with Windows DPAPI (current user). On other systems
  secrets are not saved.

Use only with IPTV services and content you are authorized to access.
"""
import ctypes
import hmac
import http.server
import hashlib
import json
import platform
import tempfile
import logging
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import contextlib
from contextlib import contextmanager
from datetime import datetime, timezone

APP = "IPTV Explorer Companion"
VERSION = "0.3.0"
FROZEN = bool(getattr(sys, "frozen", False))            # running as the packaged app (no Python needed)
HERE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))      # bundled files (index.html)
APP_DIR = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0                       # CREATE_NO_WINDOW: no black console
IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
AFTER_ACTIONS = ["sleep", "shutdown"] if IS_WIN else (["sleep"] if IS_MAC else [])
HOST = "127.0.0.1"
PORT = int(os.environ.get("IPTV_PORT", "8765"))
TOKEN = os.environ.get("IPTV_TOKEN") or secrets.token_urlsafe(24)
LINK_KEY = secrets.token_urlsafe(16)          # protects /s/ local playback links
PLAY_IDLE_SECONDS = 90                         # playback session ends after this idle time


def data_dir():
    base = os.environ.get("APPDATA") if IS_WIN else os.path.join(os.path.expanduser("~"), ".config")
    d = os.path.join(base or HERE, "IPTVExplorer")
    os.makedirs(d, exist_ok=True)
    return d


# --------------------------------------------------------------------------- masking / logging
class SecretBook:
    def __init__(self):
        self.vals = set()
        self.lock = threading.Lock()

    def add(self, *vals):
        with self.lock:
            for v in vals:
                if v and len(v) >= 3:
                    self.vals.add(v)
                    self.vals.add(urllib.parse.quote(v, safe=""))

    def mask(self, s):
        s = str(s)
        with self.lock:
            vals = sorted(self.vals, key=len, reverse=True)
        for v in vals:
            s = s.replace(v, "***")
        s = re.sub(r"(?i)\b(username|password|user|pass|token)=([^&\s\"']+)", r"\1=***", s)
        s = re.sub(r"/(live|movie|series|timeshift)/[^/\s]+/[^/\s]+/", r"/\1/***/***/", s)
        return s


SECRETS = SecretBook()


class MaskFilter(logging.Filter):
    def filter(self, record):
        record.msg = SECRETS.mask(record.getMessage())
        record.args = ()
        return True


log = logging.getLogger("iptv")
log.setLevel(logging.INFO)
_fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S")
_handlers = [logging.FileHandler(os.path.join(data_dir(), "companion.log"), encoding="utf-8")]
if sys.stdout is not None and not FROZEN:      # windowless app has no console
    _handlers.append(logging.StreamHandler(sys.stdout))
for _h in _handlers:
    _h.setFormatter(_fmt)
    _h.addFilter(MaskFilter())
    log.addHandler(_h)


def friendly_error(e):
    """Turn network errors into short, useful, credential-free messages."""
    if isinstance(e, urllib.error.HTTPError):
        hints = {401: "credentials rejected", 403: "access refused (wrong login, blocked IP/User-Agent, or connection limit reached)",
                 404: "not found on server", 405: "method not allowed", 429: "too many requests",
                 456: "connection limit reached", 458: "connection limit reached", 503: "server unavailable"}
        return SECRETS.mask(f"Server answered HTTP {e.code}: {hints.get(e.code, e.reason)}")
    if isinstance(e, urllib.error.URLError):
        return SECRETS.mask(f"Cannot reach server: {e.reason}")
    if isinstance(e, TimeoutError) or "timed out" in str(e):
        return "Server did not answer in time (timeout)"
    if isinstance(e, json.JSONDecodeError):
        return "Server did not return valid JSON (wrong URL, or the panel blocked the request)"
    return SECRETS.mask(str(e) or e.__class__.__name__)


# --------------------------------------------------------------------------- the single-connection gate
class Busy(Exception):
    pass


class OneConnection(Exception):
    """Refused because the single connection is in use by downloads or playback (strict mode)."""


MSG_DL_BUSY = ("A download is using your one connection, so preview is blocked. "
               "Press “Pause all” in Downloads, then play.")
MSG_PLAY_QUEUED = "Waiting: playback is using your one connection. Downloads start after you stop playback."


class Preempted(Exception):
    pass


class UserPaused(Exception):
    pass


PRIO = {"download": 1, "api": 2, "play": 3}


class Gate:
    """One upstream connection at a time, for everything. Higher priority waiters go first;
    holders whose kind is listed in `preempt` are asked to stop (cancel event)."""

    def __init__(self):
        self.cv = threading.Condition()
        self.holder = None
        self.waiting = []
        self.release_delay = float(os.environ.get("IPTV_RELEASE_DELAY", "3.0"))
        self.last_release = 0.0
        self.last_kind = None
        self.open_upstreams = 0
        self.max_open = 0
        self.total_opens = 0

    def _my_turn(self, me):
        for w in self.waiting:
            if w is me:
                return True                      # nobody ahead of me with >= priority
            if w["prio"] >= me["prio"]:
                return False
        return True

    @contextmanager
    def hold(self, kind, label, preempt=(), timeout=60.0):
        me = {"kind": kind, "label": label, "prio": PRIO[kind], "cancel": threading.Event(), "since": time.time()}
        deadline = time.time() + timeout
        with self.cv:
            self.waiting.append(me)
            try:
                while not (self.holder is None and self._my_turn(me)):
                    if self.holder is not None and self.holder["kind"] in preempt:
                        self._preempt(self.holder)
                    rem = deadline - time.time()
                    if rem <= 0:
                        raise Busy(self.holder["label"] if self.holder else "another request")
                    self.cv.wait(min(rem, 0.2))
                self.holder = me
            finally:
                self.waiting.remove(me)
                self.cv.notify_all()
        try:
            # full gap whenever a stream (download/playback) is involved, short gap between catalog calls
            delay = self.release_delay if (kind != "api" or self.last_kind not in (None, "api")) else min(0.2, self.release_delay)
            gap = self.last_release + delay - time.time()
            if gap > 0:
                time.sleep(gap)                  # give the server time to register the previous close
            yield me
        finally:
            with self.cv:
                self.holder = None
                self.last_release = time.time()
                self.last_kind = kind
                self.cv.notify_all()

    @staticmethod
    def _preempt(holder):
        holder["cancel"].set()
        kill = holder.get("kill")
        if kill and not holder.get("killed"):
            holder["killed"] = True
            try:
                kill()      # unblock a handler stuck writing to a slow client
            except Exception:
                pass

    def higher_waiting(self, prio):
        with self.cv:
            return any(w["prio"] > prio for w in self.waiting)

    def cancel_holder(self, kinds):
        with self.cv:
            if self.holder and self.holder["kind"] in kinds:
                self._preempt(self.holder)

    @contextmanager
    def upstream(self, me, url, headers=None, timeout=25):
        if self.holder is not me:
            raise RuntimeError("upstream opened without holding the gate")
        h = {"User-Agent": SETTINGS["user_agent"], "Connection": "close", "Accept": "*/*"}
        h.update(headers or {})
        req = urllib.request.Request(url, headers=h)
        with self.cv:
            self.open_upstreams += 1
            self.total_opens += 1
            self.max_open = max(self.max_open, self.open_upstreams)
        resp = None
        try:
            try:
                resp = urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX)
            except urllib.error.HTTPError as e:
                e.close()
                raise
            yield resp
        finally:
            if resp is not None:
                resp.close()
            with self.cv:
                self.open_upstreams -= 1

    def snapshot(self):
        with self.cv:
            return {"holder": ({"kind": self.holder["kind"], "label": self.holder["label"]} if self.holder else None),
                    "open": self.open_upstreams, "max_open": self.max_open, "total_opens": self.total_opens,
                    "waiting": [w["kind"] for w in self.waiting], "release_delay": self.release_delay}


def _ssl_context():
    ctx = ssl.create_default_context()           # system certificates (Windows store / OpenSSL paths)
    try:
        import certifi                           # bundled in the packaged app (python.org Mac builds have no CA list)
        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass
    return ctx


SSL_CTX = _ssl_context()
GATE = Gate()
SETTINGS = {
    "folder": os.path.join(os.path.expanduser("~"), "Downloads", "IPTV"),
    "after_queue": "none",
    "user_agent": os.environ.get("IPTV_USER_AGENT", "IPTVExplorerCompanion/0.1"),
}


# --------------------------------------------------------------------------- catalog / session
SE_RE = re.compile(r"^(.*?)[\s._\-]*S(\d{1,2})[\s._\-]*E(\d{1,3})\b", re.I)


def ext_of(url, default):
    path = urllib.parse.urlparse(url).path
    m = re.search(r"\.([A-Za-z0-9]{2,5})$", path)
    return m.group(1).lower() if m else default


def parse_m3u(text):
    """Return (items, categories). Items: dict(id,type,name,cat,ext,url[,series,season,episode])."""
    items, cur = [], None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.upper().startswith("#EXTINF"):
            attrs = dict(re.findall(r'([\w\-]+)="([^"]*)"', line))
            q = line.rfind('"')
            comma = line.find(",", q if q >= 0 else 0)
            name = line[comma + 1:].strip() if comma >= 0 else ""
            cur = {"name": name or attrs.get("tvg-name") or "Untitled", "cat": attrs.get("group-title") or "Uncategorized"}
        elif not line.startswith("#"):
            cur = cur or {"name": line.rsplit("/", 1)[-1], "cat": "Uncategorized"}
            cur["url"] = line
            items.append(cur)
            cur = None
    out, series = [], {}
    for i, it in enumerate(items):
        path = urllib.parse.urlparse(it["url"]).path.lower()
        ext = ext_of(it["url"], "")
        if "/series/" in path or SE_RE.match(it["name"]):
            m = SE_RE.match(it["name"])
            sname = (m.group(1).strip(" -._") if m else it["name"]) or it["name"]
            season, epn = (int(m.group(2)), int(m.group(3))) if m else (1, len(series.get(sname, {}).get("eps", [])) + 1)
            s = series.setdefault(sname, {"id": f"s-u{len(series)}", "cat": it["cat"], "eps": []})
            s["eps"].append({"id": f"e-u{i}", "type": "episode", "name": it["name"], "cat": it["cat"], "url": it["url"],
                             "ext": ext or "mp4", "season": season, "episode": epn, "series": sname})
            continue
        typ = "movie" if ("/movie/" in path or ext in ("mp4", "mkv", "avi", "mov", "m4v", "webm")) else "live"
        out.append({"id": f"{'m' if typ == 'movie' else 'l'}-u{i}", "type": typ, "name": it["name"], "cat": it["cat"],
                    "url": it["url"], "ext": ext or ("ts" if typ == "live" else "mp4")})
    for sname, s in series.items():
        out.append({"id": s["id"], "type": "series", "name": sname, "cat": s["cat"], "_eps": s["eps"]})
    return out


class Session:
    def __init__(self, kind, label, base="", user="", pw=""):
        self.kind, self.label, self.base, self.user, self.pw = kind, label, base, user, pw
        self.account = f"{kind}:{base or label}:{user}"
        self.info = {}
        self.items = {}         # id -> item (server-side, may contain url)
        self.cats = []
        self.series_cache = {}
        self.live_ext = "ts"
        self.alt_base = None        # streaming host announced in server_info, if different
        self.stream_method = None   # (label, ua, raw, base) that the server accepted

    # ---- xtream helpers
    def api_url(self, **params):
        q = {"username": self.user, "password": self.pw}
        q.update({k: v for k, v in params.items() if v is not None})
        return f"{self.base}/player_api.php?{urllib.parse.urlencode(q)}"

    def api(self, label, **params):
        with GATE.hold("api", label, preempt=("download",), timeout=20) as h:
            with GATE.upstream(h, self.api_url(**params), timeout=60) as r:
                raw = r.read()
        return json.loads(raw.decode("utf-8", "replace") or "null")

    def url_for(self, item_id, raw=False, base=None):
        it = self.items.get(item_id)
        if not it:
            raise KeyError("Unknown item (reconnect or refresh the catalog)")
        if it.get("url"):
            return it["url"]
        if raw:      # some panels do not decode %XX in the path
            u, p = urllib.parse.quote(self.user, safe="!$&'()*+,;=:@~"), urllib.parse.quote(self.pw, safe="!$&'()*+,;=:@~")
        else:
            u, p = urllib.parse.quote(self.user, safe=""), urllib.parse.quote(self.pw, safe="")
        b = base or self.base
        sid = it["sid"]
        if it["type"] == "movie":
            return f"{b}/movie/{u}/{p}/{sid}.{it['ext']}"
        if it["type"] == "episode":
            return f"{b}/series/{u}/{p}/{sid}.{it['ext']}"
        if it["type"] == "live":
            return f"{b}/live/{u}/{p}/{sid}.{self.live_ext}"
        raise KeyError("This item has no direct stream (expand the series to pick episodes)")

    def public_items(self):
        keep = ("id", "type", "name", "cat", "ext", "year", "rating", "season", "episode", "series")
        return [{k: v for k, v in it.items() if k in keep} for it in self.items.values() if it["type"] != "episode"]


def normalize_base(server):
    s = server.strip().rstrip("/")
    if not re.match(r"^https?://", s, re.I):
        s = "http://" + s
    s = re.sub(r"/(player_api|get)\.php.*$", "", s)
    u = urllib.parse.urlparse(s)
    if not u.hostname:
        raise ValueError("Server URL is not valid")
    return s


def ts_to_iso(v):
    try:
        return datetime.fromtimestamp(int(v), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return None


def connect_xtream(server, user, pw):
    base = normalize_base(server)
    SECRETS.add(user, pw)
    s = Session("xtream", urllib.parse.urlparse(base).hostname, base, user, pw)
    data = s.api("login")
    if not isinstance(data, dict) or "user_info" not in data:
        raise ValueError("This does not look like an Xtream Codes server (no user_info in reply)")
    ui, si = data.get("user_info") or {}, data.get("server_info") or {}
    if str(ui.get("auth")) != "1":
        raise ValueError("Login failed: the server rejected this username or password")
    fmts = ui.get("allowed_output_formats") or []
    s.live_ext = "ts" if (not fmts or "ts" in fmts) else ("m3u8" if "m3u8" in fmts else fmts[0])
    try:
        host, proto = str(si.get("url") or "").strip(), (si.get("server_protocol") or "http").lower()
        port = si.get("https_port") if proto == "https" else si.get("port")
        if host and re.match(r"^[A-Za-z0-9.\-]+$", host):
            alt = f"{proto}://{host}" + (f":{port}" if port and str(port) not in ("80", "443") else "")
            if alt.rstrip("/") != base.rstrip("/"):
                s.alt_base = alt
    except Exception:
        pass
    s.info = {"type": "Xtream Codes", "server": base, "status": ui.get("status"),
              "expiry": ts_to_iso(ui.get("exp_date")) or ("Unlimited" if not ui.get("exp_date") else None),
              "trial": str(ui.get("is_trial")) == "1", "active_connections": ui.get("active_cons"),
              "max_connections": ui.get("max_connections"), "formats": fmts,
              "server_timezone": si.get("timezone"), "server_time": si.get("time_now"),
              "protocol": si.get("server_protocol")}
    if str(ui.get("status", "")).lower() not in ("active", ""):
        log.warning("Account status is %s", ui.get("status"))
    for kind, typ, prefix in (("vod", "movie", "m"), ("series", "series", "s"), ("live", "live", "l")):
        cats = s.api(f"{kind} categories", action=f"get_{kind}_categories") or []
        names = {}
        for c in cats if isinstance(cats, list) else []:
            names[str(c.get("category_id"))] = c.get("category_name") or "Uncategorized"
            s.cats.append({"type": typ, "name": c.get("category_name") or "Uncategorized"})
        action = {"vod": "get_vod_streams", "series": "get_series", "live": "get_live_streams"}[kind]
        rows = s.api(f"{kind} list", action=action) or []
        for r in rows if isinstance(rows, list) else []:
            sid = r.get("series_id") if kind == "series" else r.get("stream_id")
            if sid is None:
                continue
            it = {"id": f"{prefix}-{sid}", "sid": sid, "type": typ, "name": (r.get("name") or "").strip() or f"#{sid}",
                  "cat": names.get(str(r.get("category_id")), "Uncategorized")}
            if kind == "vod":
                it["ext"] = r.get("container_extension") or "mp4"
            if kind == "live":
                it["ext"] = s.live_ext
            yr = r.get("year") or (r.get("releaseDate") or r.get("release_date") or "")[:4]
            if yr and str(yr).isdigit():
                it["year"] = int(yr)
            if r.get("rating") not in (None, "", "0"):
                it["rating"] = r.get("rating")
            s.items[it["id"]] = it
    log.info("Connected to %s: %d items", base, len(s.items))
    return s


def connect_m3u_url(url):
    u = urllib.parse.urlparse(url.strip())
    if u.scheme not in ("http", "https"):
        raise ValueError("Playlist URL must start with http:// or https://")
    q = urllib.parse.parse_qs(u.query)
    SECRETS.add(*(q.get("username", []) + q.get("password", [])))
    s = Session("m3u", u.hostname, f"{u.scheme}://{u.netloc}")
    with GATE.hold("api", "playlist", preempt=("download",), timeout=20) as h:
        with GATE.upstream(h, url.strip(), timeout=120) as r:
            text = r.read().decode("utf-8", "replace")
    return fill_m3u(s, text, f"M3U playlist ({u.hostname})")


def fill_m3u(s, text, label):
    if "#EXTM3U" not in text[:2000].upper() and "#EXTINF" not in text.upper():
        raise ValueError("This is not an M3U playlist (no #EXTM3U / #EXTINF lines)")
    for it in parse_m3u(text):
        eps = it.pop("_eps", None)
        s.items[it["id"]] = it
        if eps:
            eps.sort(key=lambda e: (e["season"], e["episode"]))
            for e in eps:
                s.items[e["id"]] = e
            s.series_cache[it["id"]] = group_seasons(eps)
    seen = set()
    for it in s.items.values():
        if it["type"] != "episode" and (it["type"], it["cat"]) not in seen:
            seen.add((it["type"], it["cat"]))
            s.cats.append({"type": it["type"], "name": it["cat"]})
    s.info = {"type": label, "server": s.base or "local file", "status": "Playlist loaded",
              "note": "M3U playlists do not report account status, expiry or connection limits."}
    log.info("Loaded playlist: %d entries", len(s.items))
    return s


def group_seasons(eps):
    seasons = {}
    for e in eps:
        seasons.setdefault(e["season"], []).append({k: e[k] for k in ("id", "name", "ext", "season", "episode")})
    return [{"season": n, "episodes": seasons[n]} for n in sorted(seasons)]


def series_info(s, sid_key):
    if sid_key in s.series_cache:
        return s.series_cache[sid_key]
    it = s.items.get(sid_key)
    if not it or it["type"] != "series":
        raise KeyError("Unknown series")
    data = s.api(f"series info {it['name']}", action="get_series_info", series_id=it["sid"]) or {}
    eps_raw = data.get("episodes") or {}
    if isinstance(eps_raw, list):              # some panels return a list of lists
        eps_raw = {str(i + 1): v for i, v in enumerate(eps_raw)}
    eps = []
    for season, lst in eps_raw.items():
        for e in lst or []:
            eid = e.get("id")
            if eid is None:
                continue
            try:
                sn = int(e.get("season") or season)
            except ValueError:
                sn = 0
            try:
                en = int(e.get("episode_num") or 0)
            except ValueError:
                en = 0
            ep = {"id": f"e-{eid}", "sid": eid, "type": "episode", "season": sn, "episode": en,
                  "name": (e.get("title") or f"Episode {en}").strip(), "ext": e.get("container_extension") or "mp4",
                  "series": it["name"], "cat": it["cat"]}
            s.items[ep["id"]] = ep
            eps.append(ep)
    eps.sort(key=lambda e: (e["season"], e["episode"]))
    s.series_cache[sid_key] = group_seasons(eps)
    return s.series_cache[sid_key]


UA_VLC = "VLC/3.0.21 LibVLC/3.0.21"
UA_OKHTTP = "okhttp/4.12.0"
UA_SMARTERS = "IPTVSmartersPlayer"


class StreamRefused(ValueError):
    pass


class _CM:
    """Adapter so an entered context manager can be closed with contextlib.closing."""
    def __init__(self, cm):
        self.cm = cm

    def close(self):
        self.cm.__exit__(None, None, None)


def stream_methods(sess):
    """Ordered, short list of ways to request a stream. Tried one after another, never in parallel."""
    default_ua = SETTINGS["user_agent"]
    m = [("standard", default_ua, False, None), ("VLC identification", UA_VLC, False, None),
         ("okhttp identification", UA_OKHTTP, False, None)]
    if sess.kind == "xtream":
        if urllib.parse.quote(sess.pw, safe="") != urllib.parse.quote(sess.pw, safe="!$&'()*+,;=:@~") or \
           urllib.parse.quote(sess.user, safe="") != urllib.parse.quote(sess.user, safe="!$&'()*+,;=:@~"):
            m.append(("VLC + unencoded password", UA_VLC, True, None))
        if sess.alt_base:
            m.append(("VLC + streaming host from server info", UA_VLC, False, sess.alt_base))
    m.append(("Smarters identification", UA_SMARTERS, False, None))
    if sess.stream_method in m:
        m.remove(sess.stream_method)
        m.insert(0, sess.stream_method)
    return m


def open_stream(h, sess, item_id, headers=None, timeout=30):
    """Open the upstream stream inside an already-held gate. Returns (cm, response); caller must
    cm.__exit__. On 401/403 it tries the next method, closing each attempt before the next."""
    tried, last = [], None
    for i, meth in enumerate(stream_methods(sess)):
        label, ua, raw, base = meth
        if h["cancel"].is_set():
            raise Preempted()
        if i:
            time.sleep(max(0.5, GATE.release_delay))     # let the server register the refused attempt
        url = sess.url_for(item_id, raw=raw, base=base)
        hdr = dict(headers or {})
        hdr["User-Agent"] = ua
        cm = GATE.upstream(h, url, hdr, timeout=timeout)
        try:
            r = cm.__enter__()
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 405, 406, 456, 458, 461, 462):
                tried.append(f"{label} → HTTP {e.code}")
                last = e
                if sess.kind != "xtream" and i >= 2:
                    break
                continue
            raise
        if sess.stream_method != meth:
            if sess.stream_method or i:
                log.info("Stream access works with: %s", label)
            sess.stream_method = meth
            sess.info["stream_method"] = label
        return cm, r
    # every method refused: ask the server why (same held connection slot, one more short request)
    detail = ""
    if sess.kind == "xtream":
        try:
            time.sleep(max(0.5, GATE.release_delay))
            with GATE.upstream(h, sess.api_url(), timeout=20) as r2:
                ui = (json.loads(r2.read().decode("utf-8", "replace") or "{}") or {}).get("user_info") or {}
            act, mx, stt = ui.get("active_cons"), ui.get("max_connections"), ui.get("status")
            detail = f" Right now the server reports account status '{stt}', {act} of {mx} connections in use."
            try:
                if int(act) >= int(mx) > 0:
                    detail += " The account is busy on another device or app: stop it there (or wait a minute) and press Retry."
            except (TypeError, ValueError):
                pass
        except Exception:
            pass
    code = last.code if last else "?"
    raise StreamRefused(f"The server refused this stream (HTTP {code}) with every method tried: " + "; ".join(tried) + "." + detail +
                        (" Other causes: the subscription does not include this title (e.g. 4K), or the server only allows its own apps." if not detail.endswith("Retry.") else ""))


# --------------------------------------------------------------------------- playback session
class Player:
    def __init__(self):
        self.lock = threading.Lock()
        self.active = False
        self.item = None
        self.streams = 0
        self.last = 0.0

    def start(self, item_name):
        with self.lock:
            self.active, self.item, self.last = True, item_name, time.time()
        # strict mode: callers refuse playback while a download is active; this is only a safety net
        GATE.cancel_holder(("download",))

    def stop(self):
        with self.lock:
            self.active, self.item = False, None
        REMUX.stop()
        GATE.cancel_holder(("play",))

    def is_active(self):
        with self.lock:
            if self.active and self.streams == 0 and time.time() - self.last > PLAY_IDLE_SECONDS:
                self.active, self.item = False, None
                log.info("Playback session ended (idle)")
            return self.active

    def snapshot(self):
        a = self.is_active()
        with self.lock:
            return {"active": a, "item": self.item, "streams": self.streams,
                    "duration": REMUX.duration, "vcodec": REMUX.vcodec, "local_duration": LOCAL_REMUX.duration}


PLAYER = Player()


def find_vlc():
    cands = [shutil.which("vlc")]
    if IS_WIN:
        for env in ("ProgramFiles", "ProgramFiles(x86)"):
            if os.environ.get(env):
                cands.append(os.path.join(os.environ[env], "VideoLAN", "VLC", "vlc.exe"))
    if IS_MAC:
        cands += ["/Applications/VLC.app/Contents/MacOS/VLC", os.path.expanduser("~/Applications/VLC.app/Contents/MacOS/VLC")]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def find_ffmpeg():
    env = os.environ.get("IPTV_FFMPEG")
    if env:
        return None if env.lower() == "none" else (env if os.path.isfile(env) else None)
    names = ["ffmpeg.exe", "ffmpeg"] if IS_WIN else ["ffmpeg"]
    dirs = [APP_DIR, HERE, data_dir()]
    if IS_MAC and FROZEN:       # IPTV Explorer.app/Contents/MacOS -> folder that holds the .app
        dirs.append(os.path.abspath(os.path.join(APP_DIR, "..", "..", "..")))
    cands = [os.path.join(d, n) for d in dirs for n in names] + [shutil.which("ffmpeg")]
    if IS_MAC:
        cands += ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"]
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


class Remux:
    """At most one ffmpeg conversion at a time. ffmpeg reads the companion's own /s/ link,
    so its input goes through the single-connection gate like every other request."""

    def __init__(self):
        self.lock = threading.Lock()
        self.proc = None
        self.duration = None
        self.vcodec = None
        self.tail = []

    def stop(self):
        with self.lock:
            p, self.proc = self.proc, None
        if p and p.poll() is None:
            try:
                p.kill()
                p.wait(timeout=5)
            except Exception:
                pass

    def start(self, cmd):
        self.stop()
        kw = {"creationflags": 0x08000000} if IS_WIN else {}      # CREATE_NO_WINDOW
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, **kw)
        with self.lock:
            self.proc, self.duration, self.vcodec, self.tail = p, None, None, []
        threading.Thread(target=self._stderr, args=(p,), daemon=True).start()
        return p

    def _stderr(self, p):
        for raw in iter(p.stderr.readline, b""):
            line = raw.decode("utf-8", "replace").strip()
            m = re.search(r"Duration: (\d+):(\d+):(\d+(?:\.\d+)?)", line)
            if m and self.proc is p:
                self.duration = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
            m = re.search(r"Stream #0:\d+.*?: Video: (\w+)", line)
            if m and self.proc is p and self.vcodec is None:
                self.vcodec = m.group(1)
            self.tail = (self.tail + [SECRETS.mask(line)])[-12:]

    def last_error(self):
        for line in reversed(self.tail):
            if re.search(r"(?i)error|invalid|not found|refused|forbidden|unable|failed", line):
                return line[-220:]
        return (self.tail[-1][-220:] if self.tail else "ffmpeg stopped without output")


REMUX = Remux()
LOCAL_REMUX = Remux()      # previews of files on disk: no server connection at all


# --------------------------------------------------------------------------- downloads
INVALID = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def safe_name(name, limit=150):
    n = INVALID.sub("_", name).strip(" .")[:limit] or "untitled"
    return "_" + n if n.split(".")[0].upper() in RESERVED else n


class Job:
    _n = 0

    def __init__(self, item, account):
        Job._n += 1
        self.id = Job._n
        self.item_id, self.account = item["id"], account
        ext = item.get("ext") or "mp4"
        if item["type"] == "episode":
            self.name = f"{item.get('series') or 'Series'} - S{item.get('season', 0):02d}E{item.get('episode', 0):02d} - {item['name']}"
            self.rel = os.path.join(safe_name(item.get("series") or "Series"), safe_name(self.name) + "." + ext)
        else:
            self.name = item["name"]
            self.rel = safe_name(item["name"]) + "." + ext
        self.status, self.note, self.error = "queued", "", ""
        self.size = self.done = 0
        self.speed = 0.0
        self.attempts = 0
        self.not_before = 0.0
        self.conns = 0
        self.pause_req = threading.Event()
        self.path = None

    def public(self):
        eta = int((self.size - self.done) / self.speed) if self.speed > 1 and self.size else None
        return {"id": self.id, "name": self.name, "file": self.rel, "status": self.status, "note": self.note,
                "error": self.error, "size": self.size, "done": self.done, "speed": int(self.speed), "eta": eta,
                "connections": self.conns, "item_id": self.item_id}


class Downloads:
    def __init__(self):
        self.jobs = []
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.running = True
        self.completed_since_arm = 0
        threading.Thread(target=self._loop, daemon=True, name="downloads").start()

    def add(self, items, account):
        added = 0
        with self.lock:
            busy = {j.item_id for j in self.jobs if j.status not in ("done", "error")}
            for it in items:
                if it["id"] in busy or it["type"] not in ("movie", "episode"):
                    continue
                self.jobs.append(Job(it, account))
                added += 1
        self.wake.set()
        return added

    def get(self, jid):
        with self.lock:
            for j in self.jobs:
                if j.id == jid:
                    return j
        raise KeyError("Unknown download")

    def action(self, jid, act):
        j = self.get(jid)
        if act == "pause":
            if j.status in ("downloading", "connecting"):
                j.pause_req.set()
            elif j.status in ("queued", "waiting"):
                j.status, j.note = "paused", ""
        elif act in ("resume", "retry"):
            j.pause_req.clear()
            if j.status in ("paused", "error", "waiting"):
                j.status, j.error, j.note, j.attempts, j.not_before = "queued", "", "", 0, 0
            self.running = True
        elif act in ("redownload", "remove"):
            self._stop_job(j)
            if j.path:
                for p in ((j.path + ".part",) if act == "remove" else (j.path + ".part", j.path)):
                    try:
                        os.remove(p)
                    except FileNotFoundError:
                        pass
                    except OSError as e:
                        raise ValueError(f"Could not delete file: {e.strerror}")
            if act == "remove":
                with self.lock:
                    self.jobs.remove(j)
            else:
                j.status, j.done, j.size, j.error, j.note, j.attempts = "queued", 0, 0, "", "", 0
        else:
            raise ValueError("Unknown action")
        self.wake.set()

    def wait_released(self, timeout=10):
        """After Pause all, wait for a download that is still connecting/closing to let go."""
        t = time.time()
        while self.active() and time.time() - t < timeout:
            with self.lock:
                stopping = all(j.pause_req.is_set() or not self.running
                               for j in self.jobs if j.status in ("downloading", "connecting"))
            if not stopping:
                return False
            time.sleep(0.2)
        return not self.active()

    def active(self):
        with self.lock:
            if any(j.status in ("downloading", "connecting") for j in self.jobs):
                return True
        h = GATE.snapshot()["holder"]
        return bool(h and h["kind"] == "download")

    def _stop_job(self, j):
        if j.status in ("downloading", "connecting"):
            j.pause_req.set()
            t = time.time()
            while j.status in ("downloading", "connecting") and time.time() - t < 10:
                time.sleep(0.1)
        j.pause_req.clear()

    def all(self, act):
        with self.lock:
            jobs = list(self.jobs)
        if act == "pause":
            self.running = False
            for j in jobs:
                if j.status in ("downloading", "connecting"):
                    j.pause_req.set()
        elif act == "resume":
            self.running = True
            for j in jobs:
                if j.status in ("paused", "waiting"):
                    j.pause_req.clear()
                    j.status, j.note = "queued", ""
        elif act == "clear_done":
            with self.lock:
                self.jobs = [j for j in self.jobs if j.status != "done"]
        self.wake.set()

    def snapshot(self):
        with self.lock:
            return {"running": self.running, "jobs": [j.public() for j in self.jobs]}

    # -- worker
    def _loop(self):
        while True:
            self.wake.wait(0.5)
            self.wake.clear()
            try:
                self._tick()
            except Exception as e:  # never let the worker die
                log.error("Download worker error: %s", friendly_error(e))

    def _tick(self):
        sess = STATE.session
        with self.lock:
            pending = [j for j in self.jobs if j.status in ("queued", "waiting")]
        if not pending:
            self._after_queue()
            return
        if not self.running or sess is None:
            return
        if PLAYER.is_active():
            for j in pending:
                j.status, j.note = "waiting", MSG_PLAY_QUEUED
            return
        now = time.time()
        job = next((j for j in pending if j.account == sess.account and j.not_before <= now), None)
        if job is None:
            for j in pending:
                if j.account != sess.account:
                    j.note = "Belongs to another server profile - connect to it to continue"
            return
        if GATE.higher_waiting(PRIO["download"]):
            return
        self._run(job, sess)

    def _run(self, j, sess):
        folder = SETTINGS["folder"]
        j.path = os.path.join(folder, j.rel)
        os.makedirs(os.path.dirname(j.path), exist_ok=True)
        part = j.path + ".part"
        j.status, j.note, j.error = "connecting", "", ""
        try:
            sess.url_for(j.item_id)
            with GATE.hold("download", j.name, timeout=2) as h:
                if PLAYER.is_active():
                    j.status = "queued"
                    return
                if j.pause_req.is_set() or not self.running:      # paused while waiting: never open the connection
                    raise UserPaused()
                have = os.path.getsize(part) if os.path.exists(part) else 0
                hdr = {"Range": f"bytes={have}-"} if have else {}
                try:
                    cm, r = open_stream(h, sess, j.item_id, hdr, timeout=30)
                except urllib.error.HTTPError as e:
                    if e.code == 416 and have:
                        os.replace(part, j.path)
                        j.done = j.size = have
                        j.status = "done"
                        self.completed_since_arm += 1
                        return
                    raise
                try:
                    code = r.status
                    if have and code == 200:
                        have = 0                         # server ignored Range: start over
                    cr = r.headers.get("Content-Range")
                    cl = r.headers.get("Content-Length")
                    if cr and "/" in cr and cr.rsplit("/", 1)[1].isdigit():
                        j.size = int(cr.rsplit("/", 1)[1])
                    elif cl and cl.isdigit():
                        j.size = int(cl) + have
                    j.done, j.status, j.conns, j.note = have, "downloading", 1, ("Resumed" if have else "")
                    j.speed, win_t, win_b = 0.0, time.time(), have
                    with open(part, "ab" if have else "wb") as f:
                        while True:
                            if h["cancel"].is_set():
                                raise Preempted()
                            if j.pause_req.is_set():
                                raise UserPaused()
                            chunk = r.read1(256 * 1024)
                            if not chunk:
                                break
                            f.write(chunk)
                            j.done += len(chunk)
                            dt = time.time() - win_t
                            if dt >= 0.5:
                                inst = (j.done - win_b) / dt
                                j.speed = inst if j.speed == 0 else 0.6 * j.speed + 0.4 * inst
                                win_t, win_b = time.time(), j.done
                finally:
                    cm.__exit__(None, None, None)
                if j.size and j.done < j.size:
                    raise IOError(f"Connection closed early ({j.done} of {j.size} bytes)")
            os.replace(part, j.path)
            j.status, j.note = "done", ""
            if not j.size:
                j.size = j.done
            self.completed_since_arm += 1
            log.info("Downloaded %s", j.rel)
        except Busy:
            j.status = "queued"
        except Preempted:
            j.status = "queued"
            j.note = "Paused: connection lent to playback or a catalog request; will resume"
        except UserPaused:
            j.pause_req.clear()
            j.status, j.note = "paused", ""
        except (KeyError, ValueError) as e:
            j.status, j.error = "error", friendly_error(e)
        except Exception as e:
            j.attempts += 1
            msg = friendly_error(e)
            if j.attempts < 3:
                j.status, j.note, j.not_before = "queued", f"Retry {j.attempts}/2 soon: {msg}", time.time() + 5 * j.attempts
            else:
                j.status, j.error = "error", msg
            log.warning("Download problem (%s): %s", j.rel, msg)
        finally:
            j.conns, j.speed = 0, 0.0
            self.wake.set()

    def _after_queue(self):
        act = SETTINGS["after_queue"]
        if act == "none" or self.completed_since_arm == 0:
            return
        with self.lock:
            if any(j.status in ("downloading", "connecting") for j in self.jobs):
                return
        SETTINGS["after_queue"] = "none"
        self.completed_since_arm = 0
        if act not in AFTER_ACTIONS:
            log.warning("After-queue action ignored: not supported on this system")
            return
        log.info("Queue finished; running after-queue action: %s", act)
        if act == "shutdown":
            subprocess.Popen(["shutdown", "/s", "/t", "60", "/c", "IPTV Explorer: downloads finished. Run 'shutdown /a' to cancel."], creationflags=NO_WINDOW)
        elif act == "sleep" and IS_MAC:
            subprocess.Popen(["pmset", "sleepnow"])
        elif act == "sleep":
            subprocess.Popen(["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"], creationflags=NO_WINDOW)


# --------------------------------------------------------------------------- profiles (DPAPI)
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, protect):
    import base64
    if protect:
        raw = data.encode("utf-8")
    else:
        raw = base64.b64decode(data)
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _Blob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _Blob()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)):
        raise OSError("Windows DPAPI call failed")
    try:
        out = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    return base64.b64encode(out).decode() if protect else out.decode("utf-8")


KC_SERVICE, KC_ACCOUNT = "IPTV Explorer", "profile-key"
_mac_key_cache = []


def _mac_key():
    """32-byte random key kept in the login Keychain. Only this key ever goes to the `security` tool,
    never a password. Profiles' secrets are sealed with it."""
    if _mac_key_cache:
        return _mac_key_cache[0]
    r = subprocess.run(["security", "find-generic-password", "-s", KC_SERVICE, "-a", KC_ACCOUNT, "-w"],
                       capture_output=True, text=True, timeout=60)
    key = None
    if r.returncode == 0 and re.fullmatch(r"[0-9a-f]{64}", r.stdout.strip()):
        key = bytes.fromhex(r.stdout.strip())
    else:
        k = secrets.token_bytes(32)
        r = subprocess.run(["security", "add-generic-password", "-U", "-s", KC_SERVICE, "-a", KC_ACCOUNT, "-w", k.hex()],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise OSError("The Mac Keychain is not available")
        key = k
    _mac_key_cache.append(key)
    return key


def _keystream(key, nonce, n):
    out, i = b"", 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(4, "big"), "sha256").digest()
        i += 1
    return out[:n]


def seal(key, text):
    """Encrypt-then-MAC with HMAC-SHA256 (counter-mode keystream + 128-bit tag). Standard library only."""
    import base64
    kenc, kmac = hmac.new(key, b"enc", "sha256").digest(), hmac.new(key, b"mac", "sha256").digest()
    nonce = secrets.token_bytes(16)
    data = text.encode("utf-8")
    ct = bytes(a ^ b for a, b in zip(data, _keystream(kenc, nonce, len(data))))
    tag = hmac.new(kmac, nonce + ct, "sha256").digest()[:16]
    return base64.b64encode(nonce + tag + ct).decode()


def unseal(key, blob):
    import base64
    raw = base64.b64decode(blob)
    nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
    kenc, kmac = hmac.new(key, b"enc", "sha256").digest(), hmac.new(key, b"mac", "sha256").digest()
    if not hmac.compare_digest(tag, hmac.new(kmac, nonce + ct, "sha256").digest()[:16]):
        raise ValueError("Saved password could not be decrypted (Keychain key changed?). Save the profile again.")
    return bytes(a ^ b for a, b in zip(ct, _keystream(kenc, nonce, len(ct)))).decode("utf-8")


SECURE_STORAGE = IS_WIN or (IS_MAC and bool(shutil.which("security")))
SECURE_KIND = "Windows DPAPI" if IS_WIN else ("Mac Keychain" if SECURE_STORAGE else None)


def protect(secret):
    if IS_WIN:
        return "dpapi:" + _dpapi(secret, True)
    if IS_MAC and SECURE_STORAGE:
        return "kc1:" + seal(_mac_key(), secret)
    return None


def unprotect(blob):
    if blob.startswith("kc1:"):
        return unseal(_mac_key(), blob[4:])
    if blob.startswith("dpapi:"):
        blob = blob[6:]
    if not IS_WIN:
        raise ValueError("This saved password belongs to another computer. Enter it again.")
    return _dpapi(blob, False)
PROFILES_FILE = os.path.join(data_dir(), "profiles.json")


def load_profiles():
    try:
        with open(PROFILES_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_profiles(p):
    tmp = PROFILES_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(p, f, indent=1)
    os.replace(tmp, PROFILES_FILE)


def profile_public(name, p):
    return {"name": name, "type": p["type"], "server": p.get("server", ""), "username": p.get("username", ""),
            "has_secret": bool(p.get("secret"))}


# --------------------------------------------------------------------------- self-update (GitHub Releases)
UPDATE_REPO = os.environ.get("IPTV_UPDATE_REPO", "hdalank/iptv-explorer")
UPDATE_API = os.environ.get("IPTV_UPDATE_API", f"https://api.github.com/repos/{UPDATE_REPO}/releases/latest")
UPDATE = {"state": "idle", "current": VERSION, "latest": None, "message": "", "progress": 0}


def _vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3]) or (0,)


def update_asset_name():
    if IS_WIN:
        return "IPTV-Explorer-Windows.exe"
    if IS_MAC:
        return "IPTV-Explorer-Mac.zip"          # universal app: Apple Silicon and Intel
    return None


def _get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": f"IPTVExplorer/{VERSION}", "Accept": "application/vnd.github+json"})
    return urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX)


def check_update():
    """Ask GitHub for the latest release. Not an IPTV connection: it never touches the gate."""
    UPDATE.update(state="checking", message="Checking for updates…")
    try:
        with _get(UPDATE_API, timeout=10) as r:
            rel = json.loads(r.read())
        latest = (rel.get("tag_name") or "").lstrip("v")
        assets = {a.get("name"): a.get("browser_download_url") for a in rel.get("assets") or []}
        UPDATE.update(latest=latest, notes=(rel.get("body") or "")[:500])
        if _vtuple(latest) <= _vtuple(VERSION):
            UPDATE.update(state="uptodate", message=f"You have the latest version ({VERSION}).")
            return None
        name = update_asset_name()
        if not name or name not in assets:
            UPDATE.update(state="available", message=f"Version {latest} is available on GitHub, but not as an app for this computer.")
            return None
        UPDATE.update(state="available", message=f"Version {latest} is available.")
        return {"latest": latest, "url": assets[name], "sums": assets.get("SHA256SUMS.txt"), "name": name}
    except Exception as e:
        UPDATE.update(state="error", message="Could not check for updates: " + friendly_error(e))
        return None


def install_update(info):
    if not FROZEN:
        UPDATE.update(state="error", message="Running from source: update with the files from GitHub instead.")
        return False
    if DOWNLOADS.active() or PLAYER.is_active():
        UPDATE.update(state="available", message=f"Version {info['latest']} is ready to install. Stop downloads/playback, then press Update.")
        return False
    try:
        UPDATE.update(state="downloading", message=f"Downloading version {info['latest']}…", progress=0)
        tmp = tempfile.mkdtemp(prefix="iptv-update-")
        dest = os.path.join(tmp, info["name"])
        h = hashlib.sha256()
        with _get(info["url"], timeout=60) as r, open(dest, "wb") as f:
            total = int(r.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                done += len(chunk)
                if total:
                    UPDATE["progress"] = int(done * 100 / total)
        if info.get("sums"):
            with _get(info["sums"]) as r:
                sums = r.read().decode("utf-8", "replace")
            expect = next((ln.split()[0] for ln in sums.splitlines() if ln.strip().endswith(info["name"])), None)
            if not expect or expect.lower() != h.hexdigest():
                raise ValueError("downloaded file failed the SHA-256 check")
        UPDATE.update(state="installing", message="Installing and restarting…")
        pid = os.getpid()
        if IS_WIN:
            exe = sys.executable
            script = os.path.join(tmp, "update.cmd")
            with open(script, "w", encoding="utf-8") as f:
                f.write(f"""@echo off
:wait
tasklist /FI "PID eq {pid}" 2>nul | find "{pid}" >nul && (timeout /t 1 /nobreak >nul & goto wait)
move /y "{dest}" "{exe}" >nul
start "" "{exe}"
""")
            subprocess.Popen(["cmd", "/c", script], creationflags=NO_WINDOW | 0x00000008)   # DETACHED_PROCESS
        elif IS_MAC:
            app = os.path.abspath(os.path.join(APP_DIR, "..", ".."))
            if not app.endswith(".app"):
                raise ValueError("cannot find the app bundle to replace")
            out = os.path.join(tmp, "new")
            subprocess.run(["ditto", "-x", "-k", dest, out], check=True, timeout=300)
            new = os.path.join(out, "IPTV Explorer.app")
            if not os.path.isdir(new):
                raise ValueError("update package is incomplete")
            script = os.path.join(tmp, "update.sh")
            with open(script, "w", encoding="utf-8") as f:
                f.write(f"""#!/bin/sh
while kill -0 {pid} 2>/dev/null; do sleep 0.5; done
rm -rf "{app}.old"
if mv "{app}" "{app}.old" && mv "{new}" "{app}"; then rm -rf "{app}.old"; else mv "{app}.old" "{app}" 2>/dev/null; fi
xattr -dr com.apple.quarantine "{app}" 2>/dev/null
open "{app}"
""")
            subprocess.Popen(["/bin/sh", script], start_new_session=True)
        else:
            raise ValueError("self-update is supported on Windows and Mac only")
        log.info("Installing update %s and restarting", info["latest"])
        UPDATE.update(state="restarting", message=f"Restarting with version {info['latest']}. A new tab opens in a moment; you can close this one.")
        threading.Thread(target=_shutdown_soon, daemon=True).start()
        return True
    except Exception as e:
        UPDATE.update(state="error", message="Update failed: " + friendly_error(e))
        log.warning("Update failed: %s", friendly_error(e))
        return False


def auto_update():
    """At launch: if a newer version exists, install it right away (nothing is downloading yet)."""
    time.sleep(2)
    info = check_update()
    if info:
        install_update(info)


# --------------------------------------------------------------------------- app state + HTTP
class State:
    session = None
    last_refusal = (0.0, "")


STATE = State()
DOWNLOADS = Downloads()


def require_session():
    if STATE.session is None:
        raise ValueError("Not connected")
    return STATE.session


def do_connect(body):
    if body.get("profile"):
        profs = load_profiles()
        p = profs.get(body["profile"])
        if not p:
            raise ValueError("Profile not found")
        p["last_used"] = time.time()
        save_profiles(profs)
        if not p.get("secret"):
            raise ValueError("This profile has no saved password (secure storage unavailable). Enter it manually.")
        secret = unprotect(p["secret"])
        body = {"type": p["type"], "server": p.get("server"), "username": p.get("username"),
                "password": secret, "url": secret}
    t = body.get("type")
    if STATE.session is not None:
        do_disconnect()
    if t == "xtream":
        if not (body.get("server") and body.get("username") and body.get("password")):
            raise ValueError("Server URL, username and password are required")
        s = connect_xtream(body["server"], body["username"], body["password"])
    elif t == "m3u_url":
        s = connect_m3u_url(body.get("url") or "")
    elif t == "m3u_text":
        s = fill_m3u(Session("m3u", body.get("name") or "local file"), body.get("text") or "", "Local M3U file")
    else:
        raise ValueError("Unknown connection type")
    STATE.session = s
    return {"info": s.info}


def do_disconnect():
    PLAYER.stop()
    interrupted = []
    with DOWNLOADS.lock:
        for j in DOWNLOADS.jobs:
            if j.status in ("downloading", "connecting"):
                j.pause_req.set()
                interrupted.append(j)
    STATE.session = None
    t = time.time()
    while GATE.snapshot()["holder"] and time.time() - t < 10:
        time.sleep(0.1)
    for j in interrupted:                       # continue automatically after reconnecting
        if j.status == "paused":
            j.status, j.note = "queued", "Interrupted by disconnect; continues when you reconnect"
    return {"ok": True}


def caps():
    return {"platform": sys.platform, "secure_storage": SECURE_STORAGE, "secure_kind": SECURE_KIND, "frozen": FROZEN, "after_queue": bool(AFTER_ACTIONS),
            "after_actions": AFTER_ACTIONS, "folder_picker": IS_WIN or IS_MAC or bool(os.environ.get("DISPLAY")), "vlc": bool(find_vlc()),
            "ffmpeg": bool(find_ffmpeg()),
            "version": VERSION}


MIME = {"mp4": "video/mp4", "m4v": "video/mp4", "mkv": "video/x-matroska", "webm": "video/webm",
        "ts": "video/mp2t", "m3u8": "application/vnd.apple.mpegurl", "avi": "video/x-msvideo"}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "IPTVCompanion/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # request lines may contain link keys; we log our own masked events instead

    # ---- helpers
    def _host_ok(self):
        host = (self.headers.get("Host") or "").lower()
        return host in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def _json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 200 * 1024 * 1024:
            raise ValueError("Request too large")
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def _authed(self):
        return hmac.compare_digest(self.headers.get("X-Token", ""), TOKEN)

    # ---- dispatch
    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def _dispatch(self, method):
        if not self._host_ok():
            return self._json({"error": "Forbidden host"}, 403)
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html") and method in ("GET", "HEAD"):
            return self._static()
        if path.startswith("/s/"):
            return self._stream(path, method)
        if path.startswith("/f/"):
            return self._local_file(path)
        if path.startswith("/rf/"):
            return self._local_remux(path, dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query)))
        if path.startswith("/r/"):
            return self._remux(path, dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query)))
        if not path.startswith("/api/"):
            return self._json({"error": "Not found"}, 404)
        if path == "/api/hello":
            return self._json({"app": APP, "version": VERSION, "token_ok": self._authed()})
        if not self._authed():
            return self._json({"error": "Missing or wrong access token. Use the link printed in the companion window."}, 401)
        try:
            body = self._body() if method == "POST" else {}
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))
            res = self._route(method, path, body, q)
            return self._json(res)
        except OneConnection as e:
            return self._json({"error": str(e), "one_connection": True}, 409)
        except Busy as e:
            return self._json({"error": f"The single connection is busy ({e}). Stop playback or try again."}, 409)
        except (KeyError, ValueError) as e:
            return self._json({"error": friendly_error(e.args[0] if e.args else e)}, 400)
        except Exception as e:
            log.warning("%s %s failed: %s", method, path, friendly_error(e))
            return self._json({"error": friendly_error(e)}, 502)

    def _route(self, m, path, body, q):
        if path == "/api/state":
            s = STATE.session
            return {"connected": bool(s), "info": s.info if s else None, "gate": GATE.snapshot(), "update": UPDATE,
                    "player": PLAYER.snapshot(), "queue": DOWNLOADS.snapshot(), "settings": SETTINGS, "caps": caps()}
        if path == "/api/connect" and m == "POST":
            return do_connect(body)
        if path == "/api/disconnect" and m == "POST":
            return do_disconnect()
        if path == "/api/catalog":
            s = require_session()
            return {"items": s.public_items(), "categories": s.cats}
        if path == "/api/series":
            return {"seasons": series_info(require_session(), q.get("id", ""))}
        if path == "/api/links" and m == "POST":
            s = require_session()
            out = []
            for iid in body.get("ids", [])[:5000]:
                it = s.items.get(iid)
                if not it or it["type"] == "series":
                    continue
                if body.get("kind") == "local":
                    out.append(f"http://127.0.0.1:{PORT}/s/{LINK_KEY}/{iid}.{it.get('ext') or 'ts'}")
                else:
                    out.append(s.url_for(iid))
            return {"links": out}
        if path == "/api/queue/add" and m == "POST":
            s = require_session()
            items = [s.items[i] for i in body.get("ids", []) if i in s.items]
            return {"added": DOWNLOADS.add(items, s.account)}
        if path == "/api/queue/action" and m == "POST":
            DOWNLOADS.action(int(body.get("job")), body.get("action"))
            return {"ok": True}
        if path == "/api/queue/all" and m == "POST":
            DOWNLOADS.all(body.get("action"))
            return {"ok": True}
        if path == "/api/settings" and m == "POST":
            if "folder" in body:
                f = os.path.abspath(os.path.expanduser(str(body["folder"]).strip()))
                os.makedirs(f, exist_ok=True)
                probe = os.path.join(f, ".iptv_write_test")
                with open(probe, "w") as fh:
                    fh.write("ok")
                os.remove(probe)
                SETTINGS["folder"] = f
            if "after_queue" in body:
                a = body["after_queue"]
                if a not in ("none", "sleep", "shutdown"):
                    raise ValueError("Unknown after-queue action")
                if a != "none" and a not in AFTER_ACTIONS:
                    raise ValueError("This action is not supported on this system" + (" (Mac: sleep only)" if IS_MAC else " (Windows only)"))
                SETTINGS["after_queue"] = a
                DOWNLOADS.completed_since_arm = 0
            if "user_agent" in body and str(body["user_agent"]).strip():
                SETTINGS["user_agent"] = str(body["user_agent"]).strip()[:200]
            if "release_delay" in body:
                GATE.release_delay = max(0.0, min(10.0, float(body["release_delay"])))
            return {"settings": SETTINGS}
        if path == "/api/pick-folder" and m == "POST":
            code = ("import tkinter as t,tkinter.filedialog as f;r=t.Tk();r.withdraw();r.attributes('-topmost',1);"
                    "print(f.askdirectory(title='Choose download folder') or '')")
            if IS_MAC:
                cmd = ["osascript", "-e", 'POSIX path of (choose folder with prompt "Choose download folder")']
            elif IS_WIN:
                cmd = ["powershell", "-NoProfile", "-STA", "-Command",
                       "Add-Type -AssemblyName System.Windows.Forms;$f=New-Object System.Windows.Forms.FolderBrowserDialog;"
                       "$f.Description='Choose download folder';$w=New-Object System.Windows.Forms.Form;$w.TopMost=$true;"
                       "if($f.ShowDialog($w) -eq 'OK'){[Console]::OutputEncoding=[Text.Encoding]::UTF8;$f.SelectedPath}"]
            elif not FROZEN:
                cmd = [sys.executable, "-c", code]
            else:
                raise ValueError("Folder picker is not available here; type the folder path instead")
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, creationflags=NO_WINDOW,
                               encoding="utf-8", errors="replace")
            if IS_MAC and p.returncode != 0 and "-128" in (p.stderr or ""):
                return {"settings": SETTINGS, "cancelled": True}
            chosen = (p.stdout or "").strip()
            if p.returncode != 0:
                raise ValueError("Folder picker is not available here; type the folder path instead")
            if chosen:
                return self._route("POST", "/api/settings", {"folder": chosen}, {})
            return {"settings": SETTINGS, "cancelled": True}
        if path == "/api/play" and m == "POST":
            s = require_session()
            it = s.items.get(body.get("id"))
            if not it or it["type"] == "series":
                raise ValueError("Pick a movie, an episode or a live channel")
            url = f"http://127.0.0.1:{PORT}/s/{LINK_KEY}/{it['id']}.{it.get('ext') or 'ts'}"
            if DOWNLOADS.active() and not DOWNLOADS.wait_released():
                raise OneConnection(MSG_DL_BUSY)
            PLAYER.start(it["name"])
            launched = False
            if body.get("external"):
                vlc = find_vlc()
                if not vlc:
                    raise ValueError("VLC was not found. Install VLC, or copy the local link into your player.")
                subprocess.Popen([vlc, url], creationflags=NO_WINDOW)
                launched = True
            remux = f"http://127.0.0.1:{PORT}/r/{LINK_KEY}/{it['id']}.mp4" if find_ffmpeg() else None
            return {"url": url, "launched": launched, "mime": MIME.get(it.get("ext") or "", "video/mp2t"),
                    "remux_url": remux, "live": it["type"] == "live"}
        if path == "/api/local/preview" and m == "POST":
            j, p = local_path(body.get("job"))
            ext = os.path.splitext(j.path)[1].lstrip(".").lower() or "mp4"
            return {"url": f"http://127.0.0.1:{PORT}/f/{LINK_KEY}/{j.id}.{ext}",
                    "remux_url": f"http://127.0.0.1:{PORT}/rf/{LINK_KEY}/{j.id}.mp4" if find_ffmpeg() else None,
                    "ext": ext, "name": j.name, "complete": not p.endswith(".part"), "bytes": os.path.getsize(p)}
        if path == "/api/local/stop" and m == "POST":
            LOCAL_REMUX.stop()
            return {"ok": True}
        if path == "/api/update/check" and m == "POST":
            info = check_update()
            return {"update": UPDATE, "available": bool(info)}
        if path == "/api/update/install" and m == "POST":
            info = check_update()
            if not info:
                return {"update": UPDATE, "installing": False}
            threading.Thread(target=install_update, args=(info,), daemon=True).start()
            return {"update": UPDATE, "installing": True}
        if path == "/api/quit" and m == "POST":
            log.info("Quit requested from the app")
            threading.Thread(target=_shutdown_soon, daemon=True).start()
            return {"ok": True}
        if path == "/api/play/stop" and m == "POST":
            PLAYER.stop()
            DOWNLOADS.wake.set()
            return {"ok": True}
        if path == "/api/profiles":
            profs = load_profiles()
            if m == "GET":
                order = sorted(profs.items(), key=lambda kv: -float(kv[1].get("last_used") or 0))
                return {"profiles": [profile_public(n, p) for n, p in order], "secure": SECURE_STORAGE, "secure_kind": SECURE_KIND}
            if m == "POST":
                name = str(body.get("name") or "").strip()[:60]
                if not name:
                    raise ValueError("Profile name is required")
                t = body.get("type")
                p = {"type": t, "server": body.get("server", ""), "username": body.get("username", "")}
                secret = body.get("password") if t == "xtream" else body.get("url")
                if t == "m3u_url":
                    p["server"] = urllib.parse.urlparse(body.get("url") or "").hostname or ""
                if secret and SECURE_STORAGE:
                    p["secret"] = protect(secret)
                p["last_used"] = time.time()
                profs[name] = p
                save_profiles(profs)
                return {"saved": name, "secret_saved": bool(p.get("secret"))}
            if m == "DELETE":
                profs.pop(q.get("name", ""), None)
                save_profiles(profs)
                return {"ok": True}
        raise KeyError("Unknown endpoint")

    def _static(self):
        try:
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                data = f.read()
        except FileNotFoundError:
            return self._json({"error": "index.html is missing next to the companion"}, 500)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _stream(self, path, method):
        m = re.match(r"^/s/([^/]+)/([a-z]-[A-Za-z0-9_]+)(?:\.\w+)?$", path)
        if not m or not hmac.compare_digest(m.group(1), LINK_KEY):
            return self._json({"error": "Invalid link"}, 404)
        s = STATE.session
        if s is None:
            return self._json({"error": "Companion is not connected"}, 503)
        it = s.items.get(m.group(2))
        if not it:
            return self._json({"error": "Unknown item"}, 404)
        if method == "HEAD":
            self.send_response(200)
            self.send_header("Content-Type", MIME.get(it.get("ext") or "", "application/octet-stream"))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if DOWNLOADS.active():
            return self._json({"error": MSG_DL_BUSY}, 409)
        PLAYER.start(it["name"])
        with PLAYER.lock:
            PLAYER.streams += 1
        started = False
        try:
            s.url_for(it["id"])
            with GATE.hold("play", it["name"], preempt=("download", "play"), timeout=15) as h:
                h["kill"] = self._kill_client
                hdr = {"Range": self.headers["Range"]} if self.headers.get("Range") else {}
                cm, r = open_stream(h, s, it["id"], hdr, timeout=30)
                with contextlib.closing(_CM(cm)):
                    self.send_response(r.status)
                    for k in ("Content-Type", "Content-Length", "Content-Range", "Accept-Ranges"):
                        if r.headers.get(k):
                            self.send_header(k, r.headers[k])
                    if not r.headers.get("Content-Type"):
                        self.send_header("Content-Type", MIME.get(it.get("ext") or "", "application/octet-stream"))
                    if not r.headers.get("Content-Length"):
                        self.send_header("Connection", "close")
                        self.close_connection = True
                    self.end_headers()
                    started = True
                    while not h["cancel"].is_set():
                        chunk = r.read1(64 * 1024)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        PLAYER.last = time.time()
                    if h["cancel"].is_set():
                        self.close_connection = True
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True
        except Busy as e:
            if not started:
                self._json({"error": f"Connection busy: {e}"}, 409)
        except StreamRefused as e:
            STATE.last_refusal = (time.time(), str(e))
            log.warning("Playback refused: %s", e)
            if not started:
                self._json({"error": str(e)}, 403)
        except urllib.error.HTTPError as e:
            if not started:
                self._json({"error": friendly_error(e)}, e.code if 400 <= e.code < 600 else 502)
        except Exception as e:
            log.warning("Playback error: %s", friendly_error(e))
            if not started:
                self._json({"error": friendly_error(e)}, 502)
            self.close_connection = True
        finally:
            with PLAYER.lock:
                PLAYER.streams -= 1
                PLAYER.last = time.time()


def _kill_client(self):
    try:
        self.connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _remux(self, path, q):
    m = re.match(r"^/r/([^/]+)/([a-z]-[A-Za-z0-9_]+)\.mp4$", path)
    if not m or not hmac.compare_digest(m.group(1), LINK_KEY):
        return self._json({"error": "Invalid link"}, 404)
    ff = find_ffmpeg()
    if not ff:
        return self._json({"error": "ffmpeg is not installed, so this format cannot be converted for the browser."}, 503)
    s = STATE.session
    it = s.items.get(m.group(2)) if s else None
    if not it:
        return self._json({"error": "Unknown item or not connected"}, 404)
    live = it["type"] == "live"
    try:
        t = max(0.0, float(q.get("t", 0)))
    except ValueError:
        t = 0.0
    src = f"http://127.0.0.1:{PORT}/s/{LINK_KEY}/{it['id']}.{it.get('ext') or 'ts'}"
    cmd = [ff, "-hide_banner", "-nostdin", "-loglevel", "info"]
    if live:
        cmd += ["-fflags", "+genpts+discardcorrupt"]
    elif t > 0:
        cmd += ["-ss", f"{t:.2f}"]
    cmd += ["-i", src, "-map", "0:v:0?", "-map", "0:a:0?", "-sn", "-dn"]
    if q.get("tx") == "1":
        cmd += ["-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p", "-g", "50"]
    else:
        cmd += ["-c:v", "copy"]
    cmd += ["-c:a", "aac", "-ac", "2", "-b:a", "160k", "-f", "mp4",
            "-movflags", "frag_keyframe+empty_moov+default_base_moof", "-frag_duration", "2000000", "pipe:1"]
    try:
        p = REMUX.start(cmd)
    except OSError as e:
        return self._json({"error": f"Could not start ffmpeg: {e.strerror or e}"}, 500)
    log.info("Converting %s for the browser%s", it["name"], " (re-encoding video)" if q.get("tx") == "1" else "")
    fd = p.stdout.fileno()
    try:
        first = os.read(fd, 65536)
        if not first:
            p.wait(timeout=5)
            t0, why = STATE.last_refusal
            if why and time.time() - t0 < 30:
                return self._json({"error": why}, 403)
            return self._json({"error": "Conversion failed: " + REMUX.last_error()}, 502)
        self.send_response(200)
        self.send_header("Content-Type", "video/mp4")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(first)
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            self.wfile.write(chunk)
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
        pass
    finally:
        if REMUX.proc is p:
            REMUX.stop()
        elif p.poll() is None:
            p.kill()


def local_path(jid):
    try:
        j = DOWNLOADS.get(int(jid))
    except (TypeError, ValueError):
        raise KeyError("Unknown download")
    for p in ((j.path, j.path + ".part") if j.path else ()):
        if os.path.exists(p) and os.path.getsize(p) > 0:
            return j, p
    raise KeyError("Nothing of this file is on disk yet")


def _local_file(self, path):
    """Serve a downloaded (or still downloading) file from disk, with Range support. No server connection."""
    m = re.match(r"^/f/([^/]+)/(\d+)(?:\.\w+)?$", path)
    if not m or not hmac.compare_digest(m.group(1), LINK_KEY):
        return self._json({"error": "Invalid link"}, 404)
    try:
        j, p = local_path(m.group(2))
    except KeyError as e:
        return self._json({"error": e.args[0]}, 404)
    size = os.path.getsize(p)
    start, end, code = 0, size - 1, 200
    rm = re.match(r"bytes=(\d*)-(\d*)", self.headers.get("Range") or "")
    if rm and (rm.group(1) or rm.group(2)):
        if rm.group(1):
            start = int(rm.group(1))
            if rm.group(2):
                end = min(int(rm.group(2)), size - 1)
        else:
            start = max(0, size - int(rm.group(2)))
        if start >= size:
            self.send_response(416)
            self.send_header("Content-Range", f"bytes */{size}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        code = 206
    ext = os.path.splitext(j.path)[1].lstrip(".").lower()
    self.send_response(code)
    self.send_header("Content-Type", MIME.get(ext, "application/octet-stream"))
    self.send_header("Accept-Ranges", "bytes")
    self.send_header("Content-Length", str(end - start + 1))
    if code == 206:
        self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
    self.send_header("Cache-Control", "no-store")
    self.end_headers()
    if self.command == "HEAD":
        return
    try:
        with open(p, "rb") as f:
            f.seek(start)
            left = end - start + 1
            while left > 0:
                chunk = f.read(min(256 * 1024, left))
                if not chunk:
                    break
                self.wfile.write(chunk)
                left -= len(chunk)
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
        self.close_connection = True


def _local_remux(self, path, q):
    m = re.match(r"^/rf/([^/]+)/(\d+)\.mp4$", path)
    if not m or not hmac.compare_digest(m.group(1), LINK_KEY):
        return self._json({"error": "Invalid link"}, 404)
    ff = find_ffmpeg()
    if not ff:
        return self._json({"error": "ffmpeg is not installed, so this file cannot be converted for the browser."}, 503)
    try:
        j, p = local_path(m.group(2))
    except KeyError as e:
        return self._json({"error": e.args[0]}, 404)
    try:
        t = max(0.0, float(q.get("t", 0)))
    except ValueError:
        t = 0.0
    cmd = [ff, "-hide_banner", "-nostdin", "-loglevel", "info"] + (["-ss", f"{t:.2f}"] if t > 0 else [])
    cmd += ["-i", p, "-map", "0:v:0?", "-map", "0:a:0?", "-sn", "-dn"]
    cmd += ["-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p", "-g", "50"] if q.get("tx") == "1" else ["-c:v", "copy"]
    cmd += ["-c:a", "aac", "-ac", "2", "-b:a", "160k", "-f", "mp4",
            "-movflags", "frag_keyframe+empty_moov+default_base_moof", "-frag_duration", "2000000", "pipe:1"]
    try:
        proc = LOCAL_REMUX.start(cmd)
    except OSError as e:
        return self._json({"error": f"Could not start ffmpeg: {e.strerror or e}"}, 500)
    fd = proc.stdout.fileno()
    try:
        first = os.read(fd, 65536)
        if not first:
            proc.wait(timeout=5)
            err = LOCAL_REMUX.last_error()
            if "moov atom not found" in " ".join(LOCAL_REMUX.tail):
                err = "This MP4 keeps its index at the end of the file, so it can be previewed only after the download finishes."
            elif t > 0:
                err = "That part of the file is not downloaded yet."
            return self._json({"error": err}, 422)
        self.send_response(200)
        self.send_header("Content-Type", "video/mp4")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(first)
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            self.wfile.write(chunk)
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
        pass
    finally:
        if LOCAL_REMUX.proc is proc:
            LOCAL_REMUX.stop()
        elif proc.poll() is None:
            proc.kill()


Handler._local_file = _local_file
Handler._local_remux = _local_remux
Handler._kill_client = _kill_client
Handler._remux = _remux


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = not IS_WIN   # mac/linux: restart without waiting for TIME_WAIT; never two listeners


SERVER = []
TOKEN_FILE = os.path.join(data_dir(), f"session-{PORT}.txt")


def say(*a):
    if sys.stdout is not None and not FROZEN:
        try:
            print(*a)
        except Exception:
            pass


def _shutdown_soon():
    time.sleep(0.5)
    PLAYER.stop()
    LOCAL_REMUX.stop()
    try:
        os.remove(TOKEN_FILE)
    except OSError:
        pass
    if SERVER:
        SERVER[0].shutdown()


def _already_running():
    """If another copy is running, open its page and return True (second launch just brings the app back)."""
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/hello", headers={"Host": f"127.0.0.1:{PORT}"})
        with urllib.request.urlopen(req, timeout=2) as r:
            if json.loads(r.read()).get("app") != APP:
                return False
        with open(TOKEN_FILE, encoding="utf-8") as f:
            tok = f.read().strip()
        webbrowser.open(f"http://127.0.0.1:{PORT}/#t={tok}")
        return True
    except Exception:
        return False


def main():
    if _already_running():
        return
    try:
        srv = Server((HOST, PORT), Handler)
    except OSError:
        say(f"Port {PORT} is busy. Set IPTV_PORT to use another port.")
        log.error("Port %d is busy", PORT)
        sys.exit(1)
    SERVER.append(srv)
    url = f"http://127.0.0.1:{PORT}/#t={TOKEN}"
    try:
        fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(TOKEN)
    except OSError:
        pass
    print = say      # noqa: A001  (quiet when there is no console)
    print("=" * 66)
    print(f" {APP} {VERSION}")
    print(f" Open this link (it contains your private access token):\n   {url}")
    print(" Strict single connection: downloads and preview never overlap.")
    print(f" Logs (masked): {os.path.join(data_dir(), 'companion.log')}")
    print(" Stop: press Quit in the app, or Ctrl+C here.")
    print("=" * 66)
    log.info("Companion started on 127.0.0.1:%d", PORT)
    if not os.environ.get("IPTV_NO_BROWSER"):
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    if (FROZEN or os.environ.get("IPTV_FORCE_UPDATE_CHECK")) and not os.environ.get("IPTV_NO_UPDATE"):
        threading.Thread(target=auto_update, daemon=True).start()
    try:
        srv.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        pass
    finally:
        PLAYER.stop()
        LOCAL_REMUX.stop()
        srv.server_close()
        try:
            os.remove(TOKEN_FILE)
        except OSError:
            pass


if __name__ == "__main__":
    main()
