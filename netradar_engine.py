"""
NetRadar Engine — Real-time Windows network intelligence with friendly app names,
icons, cached batch GeoIP, async reverse DNS, bandwidth telemetry & safety checks.
"""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

import psutil
import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GEO_CACHE_PATH = os.path.join(BASE_DIR, "geoip_cache.json")

FRIENDLY_APPS: Dict[str, Tuple[str, str]] = {
    "chrome.exe": ("Google Chrome", "🌐"),
    "msedge.exe": ("Microsoft Edge", "🌐"),
    "firefox.exe": ("Firefox", "🦊"),
    "opera.exe": ("Opera", "🔴"),
    "brave.exe": ("Brave Browser", "🦁"),
    "discord.exe": ("Discord", "💬"),
    "steam.exe": ("Steam", "🎮"),
    "steamwebhelper.exe": ("Steam", "🎮"),
    "spotify.exe": ("Spotify", "🎵"),
    "code.exe": ("VS Code", "💻"),
    "agy.exe": ("Antigravity", "✨"),
    "antigravity.exe": ("Antigravity", "✨"),
    "robloxplayerbeta.exe": ("Roblox", "🧱"),
    "robloxstudiobeta.exe": ("Roblox Studio", "🧱"),
    "python.exe": ("Python", "🐍"),
    "pythonw.exe": ("Python", "🐍"),
    "node.exe": ("Node.js", "🟢"),
    "svchost.exe": ("Windows Services", "⚙️"),
    "system": ("Windows Core", "🛡️"),
    "system / kernel": ("Windows Core", "🛡️"),
    "onedrive.exe": ("OneDrive", "☁️"),
    "whatsapp.exe": ("WhatsApp", "💚"),
    "telegram.exe": ("Telegram", "✈️"),
    "epicgameslauncher.exe": ("Epic Games", "🎮"),
    "riotclientservices.exe": ("Riot Games", "🎮"),
    "nvcontainer.exe": ("NVIDIA", "🟩"),
    "searchhost.exe": ("Windows Search", "🔍"),
    "widgets.exe": ("Windows Widgets", "🧩"),
    "teams.exe": ("Microsoft Teams", "💼"),
    "ms-teams.exe": ("Microsoft Teams", "💼"),
    "zoom.exe": ("Zoom", "🎥"),
    "obs64.exe": ("OBS Studio", "🎬"),
    "radminvpn.exe": ("Radmin VPN", "🔒"),
    "rvpnservice.exe": ("Radmin VPN", "🔒"),
}

TRUSTED_ORG_KEYWORDS = (
    "google", "microsoft", "cloudflare", "amazon", "aws", "akamai", "fastly",
    "apple", "meta", "facebook", "github", "discord", "valve", "steam",
    "nvidia", "riot", "epic games", "spotify", "netflix", "twitch", "dropbox",
    "adobe", "intel", "oracle", "digitalocean", "linode", "hetzner", "ovh",
    "azure", "roblox", "zoom", "slack", "openai", "anthropic", "jsdelivr",
)

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 25: "Email", 53: "DNS", 80: "Web (HTTP)",
    123: "Clock Sync", 143: "Email", 443: "Secure Web (HTTPS)",
    993: "Secure Email", 3389: "Remote Desktop", 8080: "Web Alt",
    8443: "Secure Web", 8765: "WarpGate", 8766: "NetRadar", 27015: "Steam Gaming",
}

SUSPICIOUS_PORTS = {23, 4444, 5555, 6666, 6667, 1337, 31337, 9001, 9050, 9150, 12345, 54321}

PROTECTED_PROCESSES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe",
    "dwm.exe", "explorer.exe", "ntoskrnl.exe",
}


def friendly_app_info(proc_name: str) -> Tuple[str, str]:
    low = (proc_name or "").lower()
    if low in FRIENDLY_APPS:
        return FRIENDLY_APPS[low]
    clean = proc_name
    if clean.lower().endswith(".exe"):
        clean = clean[:-4]
    if clean and clean.islower():
        clean = clean.capitalize()
    return (clean or "Unknown App", "📦")


def classify_ip(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if addr.is_loopback:
        return "loopback"
    if addr.is_private or addr.is_link_local or addr.is_multicast:
        return "lan"
    if addr.is_global:
        return "public"
    return "other"


def reveal_in_explorer(path: str) -> bool:
    if not path or not os.path.exists(path):
        return False
    norm = os.path.normpath(path)
    if os.path.isdir(norm):
        os.startfile(norm)
    else:
        subprocess.Popen(["explorer", f"/select,{norm}"])
    return True


class NetRadarEngine:
    def __init__(self, poll_interval: float = 2.0) -> None:
        self.poll_interval = poll_interval
        self._lock = threading.RLock()
        self._stop_event = threading.Event()

        self.geo_cache: Dict[str, Dict[str, Any]] = self._load_geo_cache()
        self.rdns_cache: Dict[str, str] = {}
        self._rdns_pending: Set[str] = set()
        self._geo_pending: Set[str] = set()
        self._geo_dirty = False

        self.origin: Dict[str, Any] = {
            "city": "Your PC",
            "country": "Home Network",
            "countryCode": "PC",
            "lat": 30.04,
            "lon": 31.24,
            "isp": "",
            "ip": "",
        }

        self._rdns_pool = ThreadPoolExecutor(max_workers=6, thread_name_prefix="rdns")
        self._proc_meta_cache: Dict[int, Tuple[float, Dict[str, Any]]] = {}

        io_now = psutil.net_io_counters()
        self._last_io = (time.time(), io_now.bytes_sent, io_now.bytes_recv)
        self.bandwidth_history: deque = deque(maxlen=48)

        self.latest_snapshot: Dict[str, Any] = {
            "timestamp": time.time(),
            "hostname": socket.gethostname(),
            "origin": self.origin,
            "vitals": {"cpu": 0.0, "ram": 0.0, "up_kbps": 0.0, "down_kbps": 0.0},
            "bandwidth_history": [],
            "connections": [],
            "listening": [],
            "nodes": [],
            "apps": [],
            "events": [],
            "stats": {
                "active_connections": 0,
                "unique_apps": 0,
                "unique_countries": 0,
                "flagged_count": 0,
                "lan_count": 0,
                "listening_count": 0,
            },
        }

        self._seen_keys: Set[str] = set()
        self._events: deque = deque(maxlen=50)
        self._watched_ips: Set[str] = set()

        self._thread: Optional[threading.Thread] = None
        self._geo_thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        threading.Thread(target=self._resolve_origin, daemon=True).start()
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        self._geo_thread = threading.Thread(target=self._geo_loop, daemon=True)
        self._geo_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._save_geo_cache()

    def _load_geo_cache(self) -> Dict[str, Dict[str, Any]]:
        if os.path.exists(GEO_CACHE_PATH):
            try:
                with open(GEO_CACHE_PATH, "r", encoding="utf-8") as fp:
                    data = json.load(fp)
                    if isinstance(data, dict):
                        return data
            except Exception:
                pass
        return {}

    def _save_geo_cache(self) -> None:
        with self._lock:
            if not self._geo_dirty:
                return
            snapshot = dict(self.geo_cache)
            self._geo_dirty = False
        try:
            with open(GEO_CACHE_PATH, "w", encoding="utf-8") as fp:
                json.dump(snapshot, fp)
        except Exception:
            pass

    def _resolve_origin(self) -> None:
        try:
            r = requests.get(
                "http://ip-api.com/json/?fields=status,country,countryCode,city,lat,lon,isp,org,query",
                timeout=6,
            )
            if r.status_code == 200:
                d = r.json()
                if d.get("status") == "success":
                    with self._lock:
                        self.origin = {
                            "city": d.get("city") or "Your PC",
                            "country": d.get("country") or "",
                            "countryCode": d.get("countryCode") or "",
                            "lat": float(d.get("lat", 30.0)),
                            "lon": float(d.get("lon", 31.0)),
                            "isp": d.get("isp") or d.get("org") or "",
                            "ip": d.get("query") or "",
                        }
        except Exception:
            pass

    def _queue_rdns(self, ip: str) -> None:
        with self._lock:
            if ip in self.rdns_cache or ip in self._rdns_pending:
                return
            self._rdns_pending.add(ip)

        def _lookup() -> None:
            host = ""
            try:
                host, _, _ = socket.gethostbyaddr(ip)
            except Exception:
                host = ""
            with self._lock:
                self.rdns_cache[ip] = host
                self._rdns_pending.discard(ip)

        self._rdns_pool.submit(_lookup)

    def _geo_loop(self) -> None:
        last_save = time.time()
        while not self._stop_event.is_set():
            batch: List[str] = []
            with self._lock:
                if self._geo_pending:
                    batch = list(self._geo_pending)[:85]
                    for ip in batch:
                        self._geo_pending.discard(ip)

            if batch:
                try:
                    r = requests.post(
                        "http://ip-api.com/batch?fields=status,country,countryCode,city,lat,lon,isp,org,as,query",
                        json=batch,
                        timeout=8,
                    )
                    if r.status_code == 200:
                        items = r.json()
                        if isinstance(items, list):
                            with self._lock:
                                for item in items:
                                    q = item.get("query")
                                    if not q:
                                        continue
                                    if item.get("status") == "success":
                                        self.geo_cache[q] = {
                                            "country": item.get("country", "Unknown"),
                                            "countryCode": item.get("countryCode", ""),
                                            "city": item.get("city", ""),
                                            "lat": float(item.get("lat", 0.0)),
                                            "lon": float(item.get("lon", 0.0)),
                                            "isp": item.get("isp", ""),
                                            "org": item.get("org") or item.get("isp") or "Unknown",
                                            "asn": item.get("as", ""),
                                        }
                                    else:
                                        self.geo_cache[q] = {
                                            "country": "Unknown",
                                            "countryCode": "",
                                            "city": "",
                                            "lat": 0.0,
                                            "lon": 0.0,
                                            "isp": "",
                                            "org": "Unidentified Server",
                                            "asn": "",
                                        }
                                self._geo_dirty = True
                except Exception:
                    with self._lock:
                        for ip in batch[:20]:
                            if ip not in self.geo_cache:
                                self._geo_pending.add(ip)
                    time.sleep(3.0)

            if time.time() - last_save > 15:
                self._save_geo_cache()
                last_save = time.time()

            time.sleep(1.2)

    def _get_process_meta(self, pid: Optional[int]) -> Dict[str, Any]:
        if not pid or pid <= 0:
            return {
                "pid": 0,
                "name": "System",
                "friendly": "Windows Core",
                "icon": "🛡️",
                "exe": "",
                "memory_mb": 0.0,
                "in_temp": False,
                "protected": True,
            }

        now = time.time()
        cached = self._proc_meta_cache.get(pid)
        if cached and (now - cached[0]) < 6.0:
            return cached[1]

        meta = {
            "pid": pid,
            "name": f"App #{pid}",
            "friendly": f"App #{pid}",
            "icon": "📦",
            "exe": "",
            "memory_mb": 0.0,
            "in_temp": False,
            "protected": False,
        }
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            friendly, icon = friendly_app_info(name)
            meta["name"] = name
            meta["friendly"] = friendly
            meta["icon"] = icon
            meta["protected"] = (name.lower() in PROTECTED_PROCESSES) or (pid == os.getpid())
            try:
                exe = proc.exe()
                meta["exe"] = exe
                low_exe = exe.lower()
                if "\\temp\\" in low_exe or "\\downloads\\" in low_exe or "\\appdata\\local\\temp" in low_exe:
                    meta["in_temp"] = True
            except Exception:
                pass
            try:
                meta["memory_mb"] = round(proc.memory_info().rss / (1024 * 1024), 1)
            except Exception:
                pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        self._proc_meta_cache[pid] = (now, meta)
        return meta

    def _classify_risk(
        self, ip_kind: str, ip: str, port: int, geo: Optional[Dict[str, Any]], proc_meta: Dict[str, Any]
    ) -> Tuple[str, str]:
        if ip in self._watched_ips:
            return "watch", "You marked this IP to watch"
        if ip_kind == "lan":
            return "lan", "Device on your home Wi-Fi / LAN"
        if port in SUSPICIOUS_PORTS:
            return "watch", f"Uses an uncommon port (:{port})"
        if proc_meta.get("in_temp"):
            return "watch", "App is running from a Temp or Downloads folder"

        org_text = ((geo or {}).get("org", "") + " " + (geo or {}).get("isp", "")).lower()
        if any(k in org_text for k in TRUSTED_ORG_KEYWORDS):
            return "trusted", "Recognized major cloud or platform network"
        return "external", "Standard external internet server"

    def _poll_once(self) -> None:
        now = time.time()

        io_now = psutil.net_io_counters()
        dt = max(0.1, now - self._last_io[0])
        up_kbps = max(0.0, (io_now.bytes_sent - self._last_io[1]) / dt / 1024.0)
        down_kbps = max(0.0, (io_now.bytes_recv - self._last_io[2]) / dt / 1024.0)
        self._last_io = (now, io_now.bytes_sent, io_now.bytes_recv)

        cpu_pct = psutil.cpu_percent(interval=None)
        ram_pct = psutil.virtual_memory().percent
        self.bandwidth_history.append({"t": int(now), "up": round(up_kbps, 1), "down": round(down_kbps, 1)})

        try:
            raw_conns = psutil.net_connections(kind="inet")
        except Exception:
            raw_conns = []

        active_conns: List[Dict[str, Any]] = []
        listening_conns: List[Dict[str, Any]] = []
        node_agg: Dict[str, Dict[str, Any]] = {}
        app_agg: Dict[str, Dict[str, Any]] = {}
        countries: Set[str] = set()
        flagged_count = 0
        lan_count = 0
        current_keys: Set[str] = set()

        for c in raw_conns:
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            laddr_ip = c.laddr.ip if c.laddr else ""
            laddr_port = c.laddr.port if c.laddr else 0
            status = c.status or ("UDP" if proto == "UDP" else "")
            pid = c.pid or 0
            pmeta = self._get_process_meta(pid)

            if status == "LISTEN" or not c.raddr:
                if status == "LISTEN":
                    listening_conns.append(
                        {
                            "local_ip": laddr_ip,
                            "local_port": laddr_port,
                            "service": COMMON_PORTS.get(laddr_port, "Custom Service"),
                            "pid": pid,
                            "app": pmeta["friendly"],
                            "icon": pmeta["icon"],
                            "process": pmeta["name"],
                            "exe": pmeta["exe"],
                        }
                    )
                continue

            rip = c.raddr.ip
            rport = c.raddr.port
            ip_kind = classify_ip(rip)
            if ip_kind in ("loopback", "invalid"):
                continue

            geo: Optional[Dict[str, Any]] = None
            if ip_kind == "public":
                with self._lock:
                    geo = self.geo_cache.get(rip)
                    if geo is None:
                        self._geo_pending.add(rip)
                self._queue_rdns(rip)
            elif ip_kind == "lan":
                lan_count += 1
                geo = {
                    "country": "Home Network",
                    "countryCode": "LAN",
                    "city": "Local Wi-Fi",
                    "lat": self.origin["lat"],
                    "lon": self.origin["lon"],
                    "isp": "Local Router",
                    "org": "Local Network",
                    "asn": "",
                }

            risk, risk_reason = self._classify_risk(ip_kind, rip, rport, geo, pmeta)
            if risk == "watch":
                flagged_count += 1

            with self._lock:
                rdns = self.rdns_cache.get(rip, "")

            country = (geo or {}).get("country", "Locating...")
            country_code = (geo or {}).get("countryCode", "")
            city = (geo or {}).get("city", "")
            org = (geo or {}).get("org", "Locating...")
            if ip_kind == "public" and country not in ("Locating...", "Unknown", ""):
                countries.add(country)

            conn_key = f"{pid}:{rip}:{rport}"
            current_keys.add(conn_key)
            is_new = conn_key not in self._seen_keys and bool(self._seen_keys)

            if is_new and ip_kind == "public":
                loc_str = f"{city}, {country}" if city else country
                self._events.appendleft(
                    {
                        "time": time.strftime("%I:%M:%S %p").lstrip("0"),
                        "app": pmeta["friendly"],
                        "icon": pmeta["icon"],
                        "ip": rip,
                        "port": rport,
                        "location": loc_str,
                        "countryCode": country_code,
                        "org": org,
                        "risk": risk,
                    }
                )

            conn_item = {
                "key": conn_key,
                "proto": proto,
                "status": status,
                "remote_ip": rip,
                "remote_port": rport,
                "service": COMMON_PORTS.get(rport, f"Port {rport}"),
                "rdns": rdns,
                "pid": pid,
                "app": pmeta["friendly"],
                "icon": pmeta["icon"],
                "process": pmeta["name"],
                "exe": pmeta["exe"],
                "memory_mb": pmeta["memory_mb"],
                "protected": pmeta["protected"],
                "ip_kind": ip_kind,
                "country": country,
                "countryCode": country_code,
                "city": city,
                "org": org,
                "lat": (geo or {}).get("lat", 0.0),
                "lon": (geo or {}).get("lon", 0.0),
                "risk": risk,
                "risk_reason": risk_reason,
            }
            active_conns.append(conn_item)

            # Aggregate map nodes (keep per-app breakdown so spotlighting an app is instant!)
            if ip_kind == "public" and geo and (geo.get("lat") or geo.get("lon")):
                node_id = f"{round(geo['lat'], 1)},{round(geo['lon'], 1)}:{country_code}"
                if node_id not in node_agg:
                    node_agg[node_id] = {
                        "id": node_id,
                        "lat": geo["lat"],
                        "lon": geo["lon"],
                        "city": city or country,
                        "country": country,
                        "countryCode": country_code,
                        "orgs": set(),
                        "apps": set(),
                        "ips": set(),
                        "count": 0,
                        "risk": "trusted",
                    }
                nd = node_agg[node_id]
                nd["count"] += 1
                nd["orgs"].add(org)
                nd["apps"].add(pmeta["friendly"])
                nd["ips"].add(rip)
                if risk == "watch":
                    nd["risk"] = "watch"
                elif risk == "external" and nd["risk"] != "watch":
                    nd["risk"] = "external"

            # Aggregate by friendly App Name (groups multi-process apps like Chrome/Steam cleanly!)
            app_key = pmeta["friendly"]
            if app_key not in app_agg:
                app_agg[app_key] = {
                    "app": pmeta["friendly"],
                    "icon": pmeta["icon"],
                    "process": pmeta["name"],
                    "pids": set(),
                    "exe": pmeta["exe"],
                    "memory_mb": 0.0,
                    "protected": pmeta["protected"],
                    "connections": 0,
                    "countries": {},  # code -> name
                    "orgs": set(),
                    "ips": set(),
                    "risk": "trusted",
                    "risk_reason": risk_reason,
                }
            aa = app_agg[app_key]
            if pid not in aa["pids"]:
                aa["pids"].add(pid)
                aa["memory_mb"] = round(aa["memory_mb"] + pmeta["memory_mb"], 1)
            if not aa["exe"] and pmeta["exe"]:
                aa["exe"] = pmeta["exe"]
            aa["protected"] = aa["protected"] or pmeta["protected"]
            aa["connections"] += 1
            if ip_kind == "public" and country not in ("Locating...", "Unknown", ""):
                aa["countries"][country_code or country[:2].upper()] = country
            if org and org != "Locating...":
                aa["orgs"].add(org)
            aa["ips"].add(rip)
            if risk == "watch":
                aa["risk"] = "watch"
                aa["risk_reason"] = risk_reason
            elif risk == "external" and aa["risk"] != "watch":
                aa["risk"] = "external"

        if not self._seen_keys:
            self._seen_keys = current_keys
            for c in active_conns[:8]:
                if c["ip_kind"] == "public":
                    loc_str = f"{c['city']}, {c['country']}" if c["city"] else c["country"]
                    self._events.append(
                        {
                            "time": time.strftime("%I:%M:%S %p").lstrip("0"),
                            "app": c["app"],
                            "icon": c["icon"],
                            "ip": c["remote_ip"],
                            "port": c["remote_port"],
                            "location": loc_str,
                            "countryCode": c["countryCode"],
                            "org": c["org"],
                            "risk": c["risk"],
                        }
                    )
        else:
            self._seen_keys = current_keys

        nodes_list = [
            {
                "id": nd["id"],
                "lat": nd["lat"],
                "lon": nd["lon"],
                "city": nd["city"],
                "country": nd["country"],
                "countryCode": nd["countryCode"],
                "orgs": sorted(nd["orgs"])[:5],
                "apps": sorted(nd["apps"])[:8],
                "ips": sorted(nd["ips"])[:8],
                "count": nd["count"],
                "risk": nd["risk"],
            }
            for nd in node_agg.values()
        ]
        nodes_list.sort(key=lambda x: x["count"], reverse=True)

        apps_list = [
            {
                "app": aa["app"],
                "icon": aa["icon"],
                "process": aa["process"],
                "pids": sorted(aa["pids"]),
                "exe": aa["exe"],
                "memory_mb": aa["memory_mb"],
                "protected": aa["protected"],
                "connections": aa["connections"],
                "countryCodes": sorted(aa["countries"].keys()),
                "countries": sorted(set(aa["countries"].values())),
                "orgs": sorted(aa["orgs"])[:4],
                "unique_ips": len(aa["ips"]),
                "risk": aa["risk"],
                "risk_reason": aa["risk_reason"],
            }
            for aa in app_agg.values()
        ]
        apps_list.sort(key=lambda x: (x["risk"] == "watch", x["connections"]), reverse=True)

        risk_rank = {"watch": 0, "external": 1, "trusted": 2, "lan": 3}
        active_conns.sort(key=lambda x: (risk_rank.get(x["risk"], 9), x["app"].lower()))

        if len(self._proc_meta_cache) > 400:
            cutoff = now - 30.0
            self._proc_meta_cache = {k: v for k, v in self._proc_meta_cache.items() if v[0] > cutoff}

        snapshot = {
            "timestamp": now,
            "hostname": socket.gethostname(),
            "origin": self.origin,
            "vitals": {
                "cpu": round(cpu_pct, 1),
                "ram": round(ram_pct, 1),
                "up_kbps": round(up_kbps, 1),
                "down_kbps": round(down_kbps, 1),
            },
            "bandwidth_history": list(self.bandwidth_history),
            "connections": active_conns,
            "listening": listening_conns[:120],
            "nodes": nodes_list,
            "apps": apps_list,
            "events": list(self._events)[:25],
            "stats": {
                "active_connections": len(active_conns),
                "unique_apps": len(apps_list),
                "unique_countries": len(countries),
                "flagged_count": flagged_count,
                "lan_count": lan_count,
                "listening_count": len(listening_conns),
            },
        }
        with self._lock:
            self.latest_snapshot = snapshot

    def _poll_loop(self) -> None:
        psutil.cpu_percent(interval=None)
        while not self._stop_event.is_set():
            try:
                self._poll_once()
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval)

    def get_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return self.latest_snapshot

    def toggle_watch_ip(self, ip: str) -> bool:
        with self._lock:
            if ip in self._watched_ips:
                self._watched_ips.remove(ip)
                return False
            self._watched_ips.add(ip)
            return True

    def kill_pids(self, pids: List[int]) -> Dict[str, Any]:
        killed = 0
        errors = []
        for pid in pids:
            if pid <= 4 or pid == os.getpid():
                errors.append("Protected system process")
                continue
            try:
                proc = psutil.Process(pid)
                if proc.name().lower() in PROTECTED_PROCESSES:
                    errors.append(f"{proc.name()} is a critical Windows process")
                    continue
                proc.terminate()
                killed += 1
            except psutil.NoSuchProcess:
                pass
            except psutil.AccessDenied:
                errors.append("Requires Administrator privileges")
            except Exception as exc:
                errors.append(str(exc))
        if killed > 0:
            return {"ok": True, "killed": killed}
        return {"ok": False, "error": errors[0] if errors else "Could not quit app."}
