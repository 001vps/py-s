#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
单文件 Linux 管理面板（纯标准库，无第三方依赖）

功能：
  概览 / 进程管理 / 文件管理 / 服务管理 / 日志查看 / 命令执行（流式）

用法：
python3 ./s.py -p 9000 -P wswhaaa 
    sudo python3 panel.py                       # 默认 0.0.0.0:8080，密码 admin
    sudo python3 panel.py -p 9000 -P mypass     # 自定义端口和密码
    PANEL_PASSWORD=xxx python3 panel.py
    python3 panel.py --no-exec                  # 禁用命令执行
    python3 panel.py --file-root /home          # 限制文件管理根目录
    python3 panel.py --audit-log /var/log/panel-audit.log   # 落盘审计日志

Nginx 子路径反代（前端已使用相对路径，/panel/ 与 / 均可）：
    location = /panel { return 301 /panel/; }
    location /panel/ {
        proxy_pass http://127.0.0.1:9000/;
        proxy_http_version 1.1;
        proxy_set_header Connection        "";
        proxy_set_header Host              $http_host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;               # ← 关键：SSE 必须
        proxy_request_buffering off;
        proxy_read_timeout 3600s;
        client_max_body_size 512m;
    }

安全提示：
  * 面板本身不做 HTTPS，公网使用请放在 Nginx/Caddy 反向代理之后
  * 默认密码为 admin，务必修改
  * 建议使用非 root 用户运行，仅在需要时用 sudo
"""

import argparse
import hmac
import json
import os
import queue as queue_mod
import re
import secrets
import shutil
import signal
import socket
import stat as statmod
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

try:
    import resource
except ImportError:
    resource = None


# --------------------------------------------------------------------------- #
# 配置
# --------------------------------------------------------------------------- #
CONFIG = {
    "host": "0.0.0.0",
    "port": 8080,
    "password": "admin",
    "session_ttl": 7200,
    "allow_exec": True,
    "file_roots": ["/"],
    "max_upload": 512 * 1024 * 1024,
    "exec_timeout": 300,          # 流式命令超时（秒），比之前宽松
    "exec_max_output": 500 * 1024, # SSE 单次命令最多推送的字节数
    "first_packet_timeout": 30,
    "trusted_proxies": {"127.0.0.1", "::1"},
    "audit_log": "",              # 空 = 写 stderr
}

SESSIONS = {}
_SESS_LOCK = threading.Lock()
_LOGIN_FAIL = {}
_FAIL_LOCK = threading.Lock()
_SYS_LOCK = threading.Lock()
_cpu_prev = {"idle": 0, "total": 0}
_net_prev = {"t": 0.0, "rx": 0, "tx": 0}

# 进程 CPU% 采样
_PROC_LOCK = threading.Lock()
_PROC_STATE = {"prev": {}, "t": 0.0}

# 正在跑的命令（用于主动中止）
_EXEC_LOCK = threading.Lock()
_EXEC_TASKS = {}                  # task_id -> {"pgid", "cmd", "ip", "started"}

# 审计
_AUDIT_LOCK = threading.Lock()

_PASSWD_CACHE = None
_BTIME_CACHE = None


# --------------------------------------------------------------------------- #
# 会话
# --------------------------------------------------------------------------- #
def create_session():
    tok = secrets.token_urlsafe(32)
    with _SESS_LOCK:
        SESSIONS[tok] = time.time() + CONFIG["session_ttl"]
    return tok


def valid_session(tok):
    if not tok:
        return False
    now = time.time()
    with _SESS_LOCK:
        exp = SESSIONS.get(tok)
        if exp is None:
            return False
        if exp < now:
            SESSIONS.pop(tok, None)
            return False
        SESSIONS[tok] = now + CONFIG["session_ttl"]
        return True


def drop_session(tok):
    with _SESS_LOCK:
        SESSIONS.pop(tok, None)


# --------------------------------------------------------------------------- #
# 工具
# --------------------------------------------------------------------------- #
def safe_path(p, roots=None):
    if not isinstance(p, str) or not p.startswith("/") or "\x00" in p:
        return None
    rp = os.path.realpath(p)
    roots = CONFIG["file_roots"] if roots is None else roots
    for r in roots:
        rr = os.path.realpath(r)
        if rr == "/" or rp == rr or rp.startswith(rr.rstrip("/") + "/"):
            return rp
    return None


def run_cmd(args, timeout=15, cwd=None):
    try:
        p = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout, cwd=cwd,
            encoding="utf-8", errors="replace",
        )
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "command not found"
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as exc:                       # noqa: BLE001
        return -1, "", str(exc)


def _safe_env():
    """构造命令执行用的干净环境变量。

    只保留最小必要项，避免把面板进程的 PANEL_PASSWORD、云厂商凭据、
    各种 *_TOKEN 泄漏给用户在终端里执行的任意命令。
    """
    keep = {
        "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL",
        "TERM", "TZ", "PWD", "TMPDIR",
    }
    env = {k: v for k, v in os.environ.items() if k in keep}
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env["LANG"] = env.get("LANG", "C.UTF-8")
    env["LC_ALL"] = env.get("LC_ALL", "C.UTF-8")
    env["TERM"] = env.get("TERM", "xterm-256color")
    return env


def _apply_rlimits():
    """子进程 exec 前设置资源上限（preexec_fn）。

    只调用系统调用，不涉及 Python 层锁，因此多线程 fork 场景安全。
    """
    if resource is None:
        return
    limits = []
    if os.getuid() != 0:
        # RLIMIT_NPROC 按 uid 统计，给 root 设会影响系统其他进程
        limits.append((resource.RLIMIT_NPROC, 512))
    limits += [
        (resource.RLIMIT_AS,    8 * 1024 ** 3),   # 虚拟内存 8G
        (resource.RLIMIT_FSIZE, 8 * 1024 ** 3),   # 单文件 8G
        (resource.RLIMIT_CPU,   3600),            # CPU 秒
    ]
    for res, val in limits:
        try:
            resource.setrlimit(res, (val, val))
        except (ValueError, OSError):
            pass


def _audit(ip, action, detail="", code=None, elapsed=None):
    line = json.dumps({
        "t": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "ip": ip, "action": action,
        "detail": (detail or "")[:2000],
        "code": code, "elapsed": elapsed,
    }, ensure_ascii=False)
    path = CONFIG.get("audit_log") or ""
    if path:
        try:
            with _AUDIT_LOCK, open(path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            return
        except OSError:
            pass
    sys.stderr.write("[audit] " + line + "\n")


def _terminate_pgid(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            os.kill(pgid, signal.SIGKILL)
        except OSError:
            pass


def _os_name():
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return sys.platform


def _uptime():
    try:
        with open("/proc/uptime", encoding="utf-8") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError):
        return 0.0


def _cpu_percent():
    try:
        with open("/proc/stat", encoding="utf-8") as f:
            parts = [int(x) for x in f.readline().split()[1:]]
    except (OSError, ValueError):
        return 0.0
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    total = sum(parts)
    with _SYS_LOCK:
        di = idle - _cpu_prev["idle"]
        dt = total - _cpu_prev["total"]
        _cpu_prev["idle"] = idle
        _cpu_prev["total"] = total
    if dt <= 0:
        return 0.0
    return round(max(0.0, min(100.0, (dt - di) / dt * 100.0)), 1)


def _mem_info():
    info = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                k, _, v = line.partition(":")
                try:
                    info[k] = int(v.split()[0]) * 1024
                except (IndexError, ValueError):
                    continue
    except OSError:
        pass
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    used = max(0, total - avail)
    return {
        "total": total, "used": used, "free": avail,
        "cached": info.get("Cached", 0), "buffers": info.get("Buffers", 0),
        "percent": round(used / total * 100, 1) if total else 0,
    }


def _swap_info():
    info = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("SwapTotal", "SwapFree"):
                    info[k] = int(v.split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    total = info.get("SwapTotal", 0)
    free = info.get("SwapFree", 0)
    used = total - free
    return {
        "total": total, "used": used, "free": free,
        "percent": round(used / total * 100, 1) if total else 0,
    }


def _cpu_info():
    model = ""
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    return {"percent": _cpu_percent(), "count": os.cpu_count() or 1, "model": model}


_SKIP_FS = {
    "proc", "sysfs", "devtmpfs", "tmpfs", "devpts", "cgroup", "cgroup2",
    "overlay", "squashfs", "mqueue", "hugetlbfs", "debugfs", "tracefs",
    "securityfs", "pstore", "bpf", "autofs", "configfs", "fusectl",
    "binfmt_misc", "ramfs", "nsfs", "efivarfs", "rpc_pipefs", "selinuxfs",
}


def _disks():
    res, seen = [], set()
    try:
        with open("/proc/mounts", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                dev, mnt, fstype = parts[0], parts[1], parts[2]
                if fstype in _SKIP_FS or not dev.startswith("/dev/"):
                    continue
                mnt = mnt.replace("\\040", " ")
                if mnt in seen:
                    continue
                seen.add(mnt)
                try:
                    u = shutil.disk_usage(mnt)
                except OSError:
                    continue
                res.append({
                    "mount": mnt, "fstype": fstype,
                    "total": u.total, "used": u.used, "free": u.free,
                    "percent": round(u.used / u.total * 100, 1) if u.total else 0,
                })
    except OSError:
        pass
    if not res:
        u = shutil.disk_usage("/")
        res.append({
            "mount": "/", "fstype": "-", "total": u.total,
            "used": u.used, "free": u.free,
            "percent": round(u.used / u.total * 100, 1) if u.total else 0,
        })
    return res


def _net_info():
    rx = tx = 0
    try:
        with open("/proc/net/dev", encoding="utf-8") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, data = line.split(":", 1)
                if iface.strip() == "lo":
                    continue
                p = data.split()
                rx += int(p[0])
                tx += int(p[8])
    except (OSError, ValueError, IndexError):
        pass
    now = time.time()
    with _SYS_LOCK:
        pt, prx, ptx = _net_prev["t"], _net_prev["rx"], _net_prev["tx"]
        _net_prev.update(t=now, rx=rx, tx=tx)
    if pt and now > pt:
        dt = now - pt
        rx_rate, tx_rate = max(0.0, (rx - prx) / dt), max(0.0, (tx - ptx) / dt)
    else:
        rx_rate = tx_rate = 0.0
    return {
        "rx_total": rx, "tx_total": tx,
        "rx_rate": round(rx_rate), "tx_rate": round(tx_rate),
    }


def sysinfo():
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load = [0, 0, 0]
    return {
        "ok": True,
        "hostname": socket.gethostname(),
        "kernel": os.uname().release,
        "os": _os_name(),
        "uptime": _uptime(),
        "load": load,
        "cpu": _cpu_info(),
        "mem": _mem_info(),
        "swap": _swap_info(),
        "disks": _disks(),
        "net": _net_info(),
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "nproc": os.cpu_count() or 1,
    }


# --------------------------------------------------------------------------- #
# 进程 / 服务 / 文件
# --------------------------------------------------------------------------- #
def _load_passwd():
    cache = {}
    try:
        with open("/etc/passwd", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 3:
                    try:
                        cache[int(parts[2])] = parts[0]
                    except ValueError:
                        continue
    except OSError:
        pass
    return cache


def _uid_name(uid):
    global _PASSWD_CACHE
    if _PASSWD_CACHE is None:
        _PASSWD_CACHE = _load_passwd()
    return _PASSWD_CACHE.get(uid, str(uid))


def _boot_time():
    global _BTIME_CACHE
    if _BTIME_CACHE is not None:
        return _BTIME_CACHE
    btime = 0
    try:
        with open("/proc/stat", encoding="utf-8") as f:
            for line in f:
                if line.startswith("btime "):
                    btime = int(line.split()[1])
                    break
    except (OSError, ValueError, IndexError):
        pass
    _BTIME_CACHE = btime
    return btime


def list_processes():
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return []
    try:
        page = os.sysconf("SC_PAGE_SIZE")
        total_mem = page * os.sysconf("SC_PHYS_PAGES")
        hz = os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError, AttributeError):
        page, hz = 4096, 100
        total_mem = 0

    now = time.monotonic()
    with _PROC_LOCK:
        prev_map = _PROC_STATE["prev"]
        prev_t = _PROC_STATE["t"]
    dt = (now - prev_t) if prev_t > 0 else 0.0
    if dt < 0:
        dt = 0.0

    btime = _boot_time()
    cur_map = {}
    procs = []
    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                raw = f.read().decode("utf-8", "replace")
        except OSError:
            continue
        lp, rp = raw.find("("), raw.rfind(")")
        if lp < 0 or rp < 0:
            continue
        name = raw[lp + 1:rp]
        fields = raw[rp + 2:].split()
        try:
            state = fields[0]
            utime = int(fields[11])
            stime = int(fields[12])
            starttime = int(fields[19])
            rss = int(fields[21]) * page
        except (IndexError, ValueError):
            continue
        ticks = utime + stime
        cur_map[pid] = ticks
        if dt > 0 and pid in prev_map:
            cpu_pct = round(max(0, ticks - prev_map[pid]) / hz / dt * 100.0, 1)
        else:
            cpu_pct = 0.0
        cpu_time = ticks / hz

        try:
            uid = os.stat(f"/proc/{pid}").st_uid
        except OSError:
            uid = -1

        start_ts = (btime + starttime / hz) if btime else 0

        cmdline = ""
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmdline = f.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except OSError:
            pass
        procs.append({
            "pid": int(pid),
            "name": name,
            "user": _uid_name(uid) if uid >= 0 else "?",
            "state": state,
            "cpu_pct": cpu_pct,
            "cpu_time": round(cpu_time, 1),
            "rss": rss,
            "mem_pct": round(rss / total_mem * 100, 2) if total_mem else 0,
            "start_ts": start_ts,
            "cmdline": (cmdline or name)[:300],
        })

    with _PROC_LOCK:
        _PROC_STATE["prev"] = cur_map
        _PROC_STATE["t"] = now

    procs.sort(key=lambda x: x["cpu_pct"], reverse=True)
    return procs


def list_services():
    rc, out, _ = run_cmd([
        "systemctl", "list-units", "--type=service", "--all",
        "--no-pager", "--no-legend", "--plain",
    ])
    services = []
    if rc != 0:
        return services
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        services.append({
            "name": parts[0], "load": parts[1], "active": parts[2],
            "sub": parts[3], "desc": parts[4] if len(parts) > 4 else "",
        })
    return services


TEXT_EXT = {
    ".txt", ".log", ".conf", ".cfg", ".ini", ".json", ".yaml", ".yml", ".toml",
    ".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".css", ".html", ".htm", ".xml",
    ".md", ".rst", ".c", ".h", ".cpp", ".hpp", ".go", ".rs", ".java", ".php",
    ".rb", ".sql", ".csv", ".env", ".service", ".timer", ".properties", ".svg",
}


def is_text_file(path):
    if os.path.splitext(path)[1].lower() in TEXT_EXT:
        return True
    try:
        with open(path, "rb") as f:
            chunk = f.read(4096)
    except OSError:
        return False
    if b"\x00" in chunk:
        return False
    try:
        chunk.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def list_dir(path):
    entries = []
    with os.scandir(path) as it:
        for e in it:
            try:
                st = e.stat(follow_symlinks=False)
                if e.is_symlink():
                    etype = "link"
                elif e.is_dir(follow_symlinks=False):
                    etype = "dir"
                else:
                    etype = "file"
                entries.append({
                    "name": e.name, "type": etype, "size": st.st_size,
                    "mtime": st.st_mtime, "mode": statmod.filemode(st.st_mode),
                    "uid": st.st_uid, "gid": st.st_gid,
                })
            except OSError:
                continue
    entries.sort(key=lambda x: (x["type"] != "dir", x["name"].lower()))
    return entries


def tail_file(path, lines=300, max_bytes=512 * 1024):
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - max_bytes))
        data = f.read()
    return data.decode("utf-8", "replace").splitlines()[-lines:]


# --------------------------------------------------------------------------- #
# HTTP 处理器
# --------------------------------------------------------------------------- #
class PanelHandler(BaseHTTPRequestHandler):
    server_version = "PyPanel/1.0"
    protocol_version = "HTTP/1.1"
    timeout = 30

    def handle_one_request(self):
        try:
            if not getattr(self, "_first_packet_checked", False):
                self._first_packet_checked = True
                if not self._reject_non_http():
                    return
            super().handle_one_request()
        except (socket.timeout, TimeoutError, ConnectionError, OSError):
            self.close_connection = True

    def _reject_non_http(self):
        try:
            self.connection.settimeout(CONFIG["first_packet_timeout"])
            peek = self.connection.recv(8, socket.MSG_PEEK)
        except (socket.timeout, OSError):
            peek = b""
        finally:
            try:
                self.connection.settimeout(self.timeout)
            except OSError:
                pass

        if not peek:
            self.close_connection = True
            return False

        is_garbage = any(
            (b < 0x20 or b > 0x7E) and b not in (0x0D, 0x0A) for b in peek
        )
        if not is_garbage:
            return True

        if peek[:2] == b"\x16\x03":
            body = (
                "检测到 TLS 握手 —— 你可能在用 https:// 访问本面板。\n"
                "本面板只提供 HTTP 服务，请改用 http:// 访问。\n\n"
                f"  正确地址示例：  http://127.0.0.1:{CONFIG['port']}/\n\n"
                "如果通过 Nginx 子路径反代，请使用 http(s)://你的域名/panel/\n"
            )
            sys.stderr.write(
                "[%s] %s - 拒绝 TLS 握手\n"
                % (time.strftime("%H:%M:%S"), self._client_ip()))
        else:
            body = "400 Bad Request: 不支持的协议，请使用 HTTP/1.x。\n"
            sys.stderr.write(
                "[%s] %s - 拒绝非 HTTP 请求\n"
                % (time.strftime("%H:%M:%S"), self._client_ip()))

        data = body.encode("utf-8")
        head = (
            "HTTP/1.1 400 Bad Request\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Connection: close\r\n"
            "Content-Length: %d\r\n\r\n" % len(data)
        ).encode("latin-1")
        try:
            self.connection.sendall(head + data)
        except OSError:
            pass
        self.close_connection = True
        return False

    def _send(self, code, data, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(data, (dict, list)):
            data = json.dumps(data, ensure_ascii=False).encode("utf-8")
        elif isinstance(data, str):
            data = data.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, code, obj, extra=None):
        self._send(code, obj, "application/json; charset=utf-8", extra)

    def _err(self, code, msg):
        self._json(code, {"ok": False, "error": msg})

    def _html(self, html, code=200, extra=None):
        self._send(code, html, "text/html; charset=utf-8", extra)

    def _unauthorized(self):
        self.close_connection = True
        self._err(401, "未登录或会话已过期")

    # ---- 请求体 ----
    def _read_body(self, limit=None):
        limit = CONFIG["max_upload"] if limit is None else limit
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n > limit:
            raise ValueError("请求体过大")
        buf = bytearray()
        while len(buf) < n:
            chunk = self.rfile.read(min(65536, n - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    def _body_json(self):
        raw = self._read_body(8 * 1024 * 1024)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("请求格式错误")

    # ---- 认证 ----
    def _sid(self):
        raw = self.headers.get("Cookie") or ""
        for item in raw.split(";"):
            k, _, v = item.strip().partition("=")
            if k == "sid":
                return v
        return None

    def _authed(self):
        return valid_session(self._sid())

    def _client_ip(self):
        peer = self.client_address[0]
        if peer not in CONFIG["trusted_proxies"]:
            return peer
        try:
            if self.headers is not None:
                real = self.headers.get("X-Real-IP")
                if real:
                    return real.strip()
                xff = self.headers.get("X-Forwarded-For")
                if xff:
                    return xff.split(",")[0].strip()
        except (AttributeError, TypeError):
            pass
        return peer

    def log_message(self, fmt, *args):              # noqa: A003
        sys.stderr.write("[%s] %s - %s\n" % (
            time.strftime("%H:%M:%S"), self._client_ip(), fmt % args))

    # ---- 路由 ----
    def do_GET(self):
        try:
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:                     # noqa: BLE001
            try:
                self._err(500, f"{type(exc).__name__}: {exc}")
            except Exception:
                pass

    do_HEAD = do_GET

    def do_POST(self):
        try:
            self._handle_post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:                     # noqa: BLE001
            try:
                self._err(500, f"{type(exc).__name__}: {exc}")
            except Exception:
                pass

    def _handle_get(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query)

        if path in ("/", "/index.html"):
            if self._authed():
                return self._html(PAGE_HTML)
            return self._html(LOGIN_HTML)

        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")

        if not self._authed():
            return self._unauthorized()

        if path == "/api/sysinfo":
            return self._json(200, sysinfo())

        if path == "/api/processes":
            return self._json(200, {"ok": True, "processes": list_processes()})

        if path == "/api/files":
            return self._api_files(q.get("path", ["/"])[0])

        if path == "/api/file":
            return self._api_read_file(q.get("path", [""])[0])

        if path == "/api/download":
            return self._api_download(q.get("path", [""])[0])

        if path == "/api/services":
            return self._json(200, {"ok": True, "services": list_services()})

        if path == "/api/logfiles":
            return self._api_logfiles()

        if path == "/api/log":
            name = q.get("name", [""])[0]
            try:
                lines = max(10, min(5000, int(q.get("lines", ["300"])[0])))
            except ValueError:
                lines = 300
            return self._api_log(name, lines)

        if path == "/api/exec/stream":
            return self._api_exec_stream(
                q.get("cmd", [""])[0],
                q.get("cwd", ["/"])[0],
            )

        return self._err(404, "接口不存在")

    def _api_files(self, p):
        rp = safe_path(p)
        if not rp:
            return self._err(400, "非法路径")
        if not os.path.isdir(rp):
            return self._err(404, "目录不存在")
        try:
            entries = list_dir(rp)
        except PermissionError:
            return self._err(403, "没有权限访问该目录")
        except OSError as exc:
            return self._err(500, str(exc))
        return self._json(200, {
            "ok": True,
            "path": rp,
            "parent": os.path.dirname(rp) if rp != "/" else None,
            "entries": entries,
        })

    def _api_read_file(self, p):
        rp = safe_path(p)
        if not rp or not os.path.isfile(rp):
            return self._err(404, "文件不存在")
        try:
            size = os.path.getsize(rp)
        except OSError as exc:
            return self._err(500, str(exc))
        if size > 4 * 1024 * 1024:
            return self._err(400, "文件过大（>4MB），请下载后查看")
        if not is_text_file(rp):
            return self._err(400, "二进制文件，无法以文本方式打开")
        try:
            with open(rp, "rb") as f:
                data = f.read()
        except OSError as exc:
            return self._err(500, str(exc))
        return self._json(200, {
            "ok": True, "path": rp,
            "content": data.decode("utf-8", "replace"),
            "size": size,
        })

    def _api_download(self, p):
        rp = safe_path(p)
        if not rp or not os.path.isfile(rp):
            return self._err(404, "文件不存在")
        try:
            size = os.path.getsize(rp)
        except OSError as exc:
            return self._err(500, str(exc))
        name = os.path.basename(rp) or "download"
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition",
                         "attachment; filename*=UTF-8''" + quote(name))
        self.end_headers()
        if self.command == "HEAD":
            return
        try:
            with open(rp, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _api_logfiles(self):
        files = []
        try:
            for e in os.scandir("/var/log"):
                try:
                    if e.is_file():
                        st = e.stat()
                        files.append({"name": e.name, "size": st.st_size,
                                      "mtime": st.st_mtime})
                except OSError:
                    continue
        except OSError:
            pass
        files.sort(key=lambda x: x["name"])
        return self._json(200, {"ok": True, "files": files})

    def _api_log(self, name, lines):
        if not name:
            return self._err(400, "缺少文件名")
        rp = safe_path(os.path.join("/var/log", name), roots=["/var/log"])
        if not rp or not os.path.isfile(rp):
            return self._err(404, "日志文件不存在")
        try:
            content = tail_file(rp, lines)
        except OSError as exc:
            return self._err(500, str(exc))
        return self._json(200, {"ok": True, "name": name, "lines": content})

    def _handle_post(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query)

        if path == "/api/login":
            return self._api_login()

        if path == "/api/logout":
            drop_session(self._sid())
            return self._json(200, {"ok": True},
                              {"Set-Cookie": "sid=; Path=/; Max-Age=0"})

        if not self._authed():
            return self._unauthorized()

        if path == "/api/exec":
            return self._api_exec()
        if path == "/api/exec/kill":
            return self._api_exec_kill()
        if path == "/api/process/kill":
            return self._api_kill()
        if path == "/api/file/save":
            return self._api_save()
        if path == "/api/file/mkdir":
            return self._api_mkdir()
        if path == "/api/file/delete":
            return self._api_delete()
        if path == "/api/file/rename":
            return self._api_rename()
        if path == "/api/upload":
            return self._api_upload(q.get("path", [""])[0])
        if path == "/api/service":
            return self._api_service()

        return self._err(404, "接口不存在")

    def _api_login(self):
        ip = self._client_ip()
        now = time.time()
        with _FAIL_LOCK:
            if len(_LOGIN_FAIL) >= 2048:
                cutoff = now - 3600
                for k in [k for k, v in _LOGIN_FAIL.items()
                          if v.get("until", 0) < cutoff]:
                    _LOGIN_FAIL.pop(k, None)
            st = _LOGIN_FAIL.get(ip)
            if st and st["count"] >= 5 and now < st["until"]:
                retry = int(st["until"] - now) + 1
                return self._err(429, f"尝试次数过多，请 {retry} 秒后再试")

        try:
            data = self._body_json()
        except ValueError as exc:
            return self._err(400, str(exc))
        pwd = str(data.get("password", ""))

        if hmac.compare_digest(pwd, CONFIG["password"]):
            with _FAIL_LOCK:
                _LOGIN_FAIL.pop(ip, None)
            tok = create_session()
            _audit(ip, "login-ok")
            return self._json(200, {"ok": True}, {
                "Set-Cookie": f"sid={tok}; Path=/; HttpOnly; SameSite=Strict",
            })

        with _FAIL_LOCK:
            st = _LOGIN_FAIL.get(ip)
            if st is None:
                st = {"count": 0, "until": 0}
                _LOGIN_FAIL[ip] = st
            st["count"] += 1
            if st["count"] >= 5:
                st["count"] = 0
                st["until"] = time.time() + 300
        time.sleep(0.3)
        _audit(ip, "login-fail")
        return self._err(401, "密码错误")

    # ---- SSE 辅助 ----
    def _sse_raw(self, text):
        self.wfile.write(text.encode("utf-8"))
        self.wfile.flush()

    def _sse_emit(self, event, data):
        payload = (
            "event: " + event + "\n"
            "data: " + json.dumps(data, ensure_ascii=False) + "\n\n"
        )
        self._sse_raw(payload)

    # ---- 流式命令执行 ----
    def _api_exec_stream(self, cmd, cwd):
        if not CONFIG["allow_exec"]:
            return self._err(403, "命令执行已被禁用（--no-exec）")
        cmd = (cmd or "").strip()
        if not cmd:
            return self._err(400, "命令为空")
        if len(cmd) > 8000:
            return self._err(400, "命令过长")
        if not isinstance(cwd, str) or not os.path.isdir(cwd):
            cwd = "/"

        # 发 SSE 头（不能用 _send：它带 Content-Length）
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.end_headers()

        try:
            proc = subprocess.Popen(
                cmd, shell=True, cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                start_new_session=True,
                env=_safe_env(),
                preexec_fn=_apply_rlimits,
            )
        except Exception as exc:                     # noqa: BLE001
            try:
                self._sse_emit("err", {"msg": str(exc)})
                self._sse_emit("done", {"code": -1, "elapsed": 0})
            except OSError:
                pass
            _audit(self._client_ip(), "exec", cmd, -1, 0)
            return

        task_id = secrets.token_urlsafe(12)
        with _EXEC_LOCK:
            _EXEC_TASKS[task_id] = {
                "pgid": proc.pid, "cmd": cmd,
                "ip": self._client_ip(), "started": time.time(),
            }

        try:
            self._sse_emit("ready", {"task_id": task_id, "pid": proc.pid})
        except OSError:
            with _EXEC_LOCK:
                _EXEC_TASKS.pop(task_id, None)
            _terminate_pgid(proc.pid)
            return

        # 读线程 → queue，避免 read1 阻塞主线程导致心跳发不出去
        MAX = CONFIG["exec_max_output"]
        q = queue_mod.Queue(maxsize=512)
        stats = {"total": 0, "truncated": False}

        def reader():
            try:
                while True:
                    chunk = proc.stdout.read1(4096)
                    if not chunk:
                        break
                    if stats["truncated"]:
                        continue        # 已截断，只消费不推送
                    stats["total"] += len(chunk)
                    if stats["total"] > MAX:
                        stats["truncated"] = True
                        try:
                            q.put(("trunc", MAX), timeout=1)
                        except queue_mod.Full:
                            pass
                        continue
                    try:
                        q.put(("out", chunk.decode("utf-8", "replace")), timeout=1)
                    except queue_mod.Full:
                        # 客户端太慢，丢帧（不能阻塞读线程）
                        pass
            finally:
                try:
                    q.put(("eof", None), timeout=1)
                except queue_mod.Full:
                    pass

        threading.Thread(target=reader, daemon=True).start()

        # 超时杀手
        killed = {"v": False}
        def killer():
            try:
                proc.wait(timeout=CONFIG["exec_timeout"])
            except subprocess.TimeoutExpired:
                killed["v"] = True
                _terminate_pgid(proc.pid)
        threading.Thread(target=killer, daemon=True).start()

        t0 = time.time()
        aborted = False
        while True:
            try:
                kind, payload = q.get(timeout=15)
            except queue_mod.Empty:
                try:
                    self._sse_raw(": keepalive\n\n")
                except OSError:
                    aborted = True
                    break
                continue

            if kind == "eof":
                break
            if kind == "trunc":
                try:
                    self._sse_emit("trunc", {"limit": payload})
                except OSError:
                    aborted = True
                    break
                continue
            if kind == "out":
                try:
                    self._sse_emit("out", {"chunk": payload})
                except OSError:
                    aborted = True
                    break

        if aborted:
            _terminate_pgid(proc.pid)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _terminate_pgid(proc.pid)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass

        rc = proc.returncode
        elapsed = round(time.time() - t0, 3)

        if killed["v"]:
            try:
                self._sse_emit("err", {
                    "msg": f"命令超时（{CONFIG['exec_timeout']}s），已终止"
                })
            except OSError:
                pass

        try:
            self._sse_emit("done", {"code": rc, "elapsed": elapsed,
                                    "truncated": stats["truncated"]})
        except OSError:
            pass

        with _EXEC_LOCK:
            _EXEC_TASKS.pop(task_id, None)

        _audit(self._client_ip(), "exec", cmd, rc, elapsed)

    def _api_exec_kill(self):
        try:
            data = self._body_json()
        except ValueError as exc:
            return self._err(400, str(exc))
        task_id = str(data.get("task_id", ""))
        if not task_id:
            return self._err(400, "缺少 task_id")
        with _EXEC_LOCK:
            task = _EXEC_TASKS.get(task_id)
        if not task:
            return self._err(404, "任务不存在或已结束")
        _terminate_pgid(task["pgid"])
        _audit(self._client_ip(), "exec-kill", task.get("cmd", ""))
        return self._json(200, {"ok": True})

    # ---- 同步版命令（保留兼容，内部同样走 rlimit + 白名单 env） ----
    def _api_exec(self):
        if not CONFIG["allow_exec"]:
            return self._err(403, "命令执行已被禁用（--no-exec）")
        try:
            data = self._body_json()
        except ValueError as exc:
            return self._err(400, str(exc))
        cmd = str(data.get("cmd", "")).strip()
        cwd = data.get("cwd") or "/"
        if not cmd:
            return self._err(400, "命令为空")
        if len(cmd) > 8000:
            return self._err(400, "命令过长")
        if not isinstance(cwd, str) or not os.path.isdir(cwd):
            cwd = "/"

        t0 = time.time()
        out = err = ""
        rc = -1
        try:
            proc = subprocess.Popen(
                cmd, shell=True, cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
                env=_safe_env(),
                preexec_fn=_apply_rlimits,
            )
        except Exception as exc:
            return self._json(200, {
                "ok": True, "code": -1, "stdout": "",
                "stderr": str(exc),
                "elapsed": round(time.time() - t0, 3),
            })

        try:
            o, e = proc.communicate(timeout=CONFIG["exec_timeout"])
            out = o.decode("utf-8", "replace")
            err = e.decode("utf-8", "replace")
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            _terminate_pgid(proc.pid)
            try:
                o, e = proc.communicate(timeout=3)
                out = o.decode("utf-8", "replace")
                err = e.decode("utf-8", "replace")
            except Exception:
                pass
            msg = f"命令执行超时（{CONFIG['exec_timeout']}s），进程组已被终止"
            err = (err + "\n" + msg) if err else msg
            rc = -1
        except Exception as exc:
            err = str(exc)
            rc = -1
            _terminate_pgid(proc.pid)

        _audit(self._client_ip(), "exec-sync", cmd, rc,
               round(time.time() - t0, 3))
        return self._json(200, {
            "ok": True, "code": rc,
            "stdout": out[-200000:], "stderr": err[-50000:],
            "elapsed": round(time.time() - t0, 3),
        })

    def _api_kill(self):
        try:
            data = self._body_json()
            pid = int(data.get("pid", 0))
        except (ValueError, TypeError):
            return self._err(400, "非法参数")
        sig = str(data.get("signal", "TERM")).upper()
        if pid <= 0:
            return self._err(400, "非法 PID")
        if pid == 1 or pid == os.getpid():
            return self._err(400, "拒绝操作该系统进程")
        if sig not in ("TERM", "KILL", "HUP", "INT", "STOP", "CONT", "USR1", "USR2"):
            return self._err(400, "非法信号")
        try:
            os.kill(pid, getattr(signal, "SIG" + sig))
        except ProcessLookupError:
            return self._err(404, "进程不存在")
        except PermissionError:
            return self._err(403, "权限不足")
        except OSError as exc:
            return self._err(500, str(exc))
        _audit(self._client_ip(), "kill", f"pid={pid} sig={sig}")
        return self._json(200, {"ok": True})

    def _api_save(self):
        try:
            data = self._body_json()
        except ValueError as exc:
            return self._err(400, str(exc))
        rp = safe_path(data.get("path", ""))
        if not rp:
            return self._err(400, "非法路径")
        content = data.get("content", "")
        if not isinstance(content, str):
            return self._err(400, "内容格式错误")
        if len(content.encode("utf-8")) > 8 * 1024 * 1024:
            return self._err(400, "内容过大")
        if not os.path.isdir(os.path.dirname(rp)):
            return self._err(400, "父目录不存在")
        try:
            with open(rp, "w", encoding="utf-8", newline="") as f:
                f.write(content)
        except OSError as exc:
            return self._err(500, str(exc))
        _audit(self._client_ip(), "file-save", rp)
        return self._json(200, {"ok": True})

    def _api_mkdir(self):
        try:
            data = self._body_json()
        except ValueError as exc:
            return self._err(400, str(exc))
        rp = safe_path(data.get("path", ""))
        if not rp:
            return self._err(400, "非法路径")
        try:
            os.makedirs(rp, exist_ok=False)
        except FileExistsError:
            return self._err(400, "目录已存在")
        except OSError as exc:
            return self._err(500, str(exc))
        _audit(self._client_ip(), "mkdir", rp)
        return self._json(200, {"ok": True})

    def _api_delete(self):
        try:
            data = self._body_json()
        except ValueError as exc:
            return self._err(400, str(exc))
        rp = safe_path(data.get("path", ""))
        if not rp:
            return self._err(400, "非法路径")
        if rp == "/":
            return self._err(400, "不允许删除根目录")
        if os.path.islink(rp) or os.path.isfile(rp):
            try:
                os.remove(rp)
            except OSError as exc:
                return self._err(500, str(exc))
        elif os.path.isdir(rp):
            try:
                shutil.rmtree(rp)
            except OSError as exc:
                return self._err(500, str(exc))
        else:
            return self._err(404, "路径不存在")
        _audit(self._client_ip(), "delete", rp)
        return self._json(200, {"ok": True})

    def _api_rename(self):
        try:
            data = self._body_json()
        except ValueError as exc:
            return self._err(400, str(exc))
        src = safe_path(data.get("src", ""))
        dst = safe_path(data.get("dst", ""))
        if not src or not dst:
            return self._err(400, "非法路径")
        if not os.path.exists(src):
            return self._err(404, "源路径不存在")
        if os.path.exists(dst):
            return self._err(400, "目标已存在")
        try:
            os.rename(src, dst)
        except OSError as exc:
            return self._err(500, str(exc))
        _audit(self._client_ip(), "rename", f"{src} -> {dst}")
        return self._json(200, {"ok": True})

    def _api_upload(self, p):
        rp = safe_path(p)
        if not rp:
            return self._err(400, "非法路径")
        base = os.path.basename(rp)
        if not base or base in (".", "..") or "\\" in base:
            return self._err(400, "非法文件名")
        parent = os.path.dirname(rp)
        if not os.path.isdir(parent):
            return self._err(400, "目标目录不存在")
        if os.path.isdir(rp):
            return self._err(400, "目标是一个目录")

        cl = self.headers.get("Content-Length")
        if cl is None:
            return self._err(411, "缺少 Content-Length")
        try:
            n = int(cl)
        except ValueError:
            return self._err(400, "Content-Length 非法")
        if n < 0:
            return self._err(400, "Content-Length 非法")
        if n > CONFIG["max_upload"]:
            self.close_connection = True
            return self._err(413, "文件超过上传上限")

        tmp = rp + ".part." + secrets.token_hex(4)
        got = 0
        try:
            with open(tmp, "wb") as f:
                while got < n:
                    chunk = self.rfile.read(min(65536, n - got))
                    if not chunk:
                        break
                    f.write(chunk)
                    got += len(chunk)
            if got != n:
                raise IOError(f"上传不完整（{got}/{n} 字节）")
            os.replace(tmp, rp)
        except Exception as exc:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            return self._err(500, str(exc))
        _audit(self._client_ip(), "upload", rp)
        return self._json(200, {"ok": True, "size": got})

    def _api_service(self):
        try:
            data = self._body_json()
        except ValueError as exc:
            return self._err(400, str(exc))
        name = str(data.get("name", ""))
        action = str(data.get("action", ""))
        if not re.fullmatch(r"[A-Za-z0-9@._:\-]{1,150}", name):
            return self._err(400, "非法服务名")
        if action not in ("start", "stop", "restart", "reload",
                          "enable", "disable", "status"):
            return self._err(400, "非法操作")
        rc, out, err = run_cmd(["systemctl", action, name], timeout=60)
        _audit(self._client_ip(), "service", f"{action} {name}", rc)
        return self._json(200, {
            "ok": rc == 0, "code": rc, "stdout": out[-20000:], "stderr": err[-20000:],
        })


# --------------------------------------------------------------------------- #
# 前端页面
# --------------------------------------------------------------------------- #
LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · Linux 管理面板</title>
<style>
*{box-sizing:border-box}
body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;
  background:radial-gradient(1200px 600px at 50% -10%,#1f2937,#0d1117 60%);
  color:#c9d1d9;font:14px/1.5 system-ui,-apple-system,"Segoe UI","PingFang SC",sans-serif}
.box{width:340px;padding:32px 28px;background:#161b22;border:1px solid #30363d;
  border-radius:14px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
h1{margin:0 0 22px;font-size:18px;font-weight:600;text-align:center;letter-spacing:1px}
input{width:100%;padding:11px 12px;background:#0d1117;color:#c9d1d9;border:1px solid #30363d;
  border-radius:8px;outline:none;font:inherit;margin-bottom:14px}
input:focus{border-color:#58a6ff}
button{width:100%;padding:11px;background:#1f6feb;color:#fff;border:none;border-radius:8px;
  font:inherit;font-weight:600;cursor:pointer}
button:hover{background:#388bfd}
#msg{color:#f85149;min-height:20px;margin:12px 0 0;text-align:center;font-size:13px}
</style>
</head>
<body>
<form class="box" id="f">
  <h1>🐧 Linux 管理面板</h1>
  <input type="password" id="pwd" placeholder="请输入密码" autofocus autocomplete="current-password">
  <button type="submit">登 录</button>
  <p id="msg"></p>
</form>
<script>
document.getElementById('f').addEventListener('submit', async e => {
  e.preventDefault();
  const msg = document.getElementById('msg');
  msg.textContent = '';
  try {
    const r = await fetch('api/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: document.getElementById('pwd').value})
    });
    const d = await r.json();
    if (d.ok) location.href = './';
    else msg.textContent = d.error || '登录失败';
  } catch (err) { msg.textContent = '网络错误'; }
});
</script>
</body>
</html>
"""


PAGE_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Linux 管理面板</title>
<style>
:root{
  --bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--bd:#30363d;
  --fg:#c9d1d9;--fg2:#8b949e;--acc:#58a6ff;--ok:#3fb950;--warn:#d29922;--err:#f85149;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
  font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif}
a{color:var(--acc);text-decoration:none;cursor:pointer}
a:hover{text-decoration:underline}
button{font:inherit;cursor:pointer;background:var(--bg3);color:var(--fg);
  border:1px solid var(--bd);border-radius:6px;padding:5px 11px;transition:.15s}
button:hover{border-color:var(--acc);color:var(--acc)}
button.primary{background:#1f6feb;border-color:#1f6feb;color:#fff}
button.primary:hover{background:#388bfd;color:#fff}
button.danger:hover{border-color:var(--err);color:var(--err)}
button:disabled{opacity:.45;cursor:not-allowed}
input,textarea,select{font:inherit;background:var(--bg);color:var(--fg);
  border:1px solid var(--bd);border-radius:6px;padding:6px 9px;outline:none}
input:focus,textarea:focus,select:focus{border-color:var(--acc)}

header{display:flex;align-items:center;gap:6px;padding:0 16px;height:52px;
  background:var(--bg2);border-bottom:1px solid var(--bd);position:sticky;top:0;z-index:20}
.brand{font-weight:600;margin-right:20px;white-space:nowrap}
.brand span{color:var(--acc)}
nav{display:flex;gap:4px;flex:1;overflow-x:auto}
nav button{background:transparent;border:1px solid transparent;color:var(--fg2);padding:6px 12px}
nav button:hover{color:var(--fg);background:var(--bg3)}
nav button.on{background:var(--bg3);border-color:var(--bd);color:var(--acc)}

main{padding:18px;max-width:1500px;margin:0 auto}
.muted{color:var(--fg2);font-size:13px}
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:14px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}

.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px}
.card{background:var(--bg2);border:1px solid var(--bd);border-radius:10px;padding:14px 16px}
.card-h{color:var(--fg2);font-size:12px;letter-spacing:.5px;text-transform:uppercase}
.big{font-size:24px;font-weight:600;margin:8px 0 10px;word-break:break-all}
.bar{height:6px;background:var(--bg3);border-radius:3px;overflow:hidden;margin-bottom:8px}
.bar i{display:block;height:100%;background:var(--acc);border-radius:3px;transition:width .4s}
.bar i.yellow{background:var(--warn)}
.bar i.red{background:var(--err)}
.sub{color:var(--fg2);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

.table-wrap{background:var(--bg2);border:1px solid var(--bd);border-radius:10px;overflow:auto;max-height:calc(100vh - 190px)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--bd);white-space:nowrap}
th{background:var(--bg3);color:var(--fg2);font-weight:500;position:sticky;top:0;z-index:1}
th[data-sk]{cursor:pointer;user-select:none}
th[data-sk]:hover{color:var(--acc)}
tr:hover td{background:rgba(88,166,255,.06)}
td.cmd{max-width:520px;overflow:hidden;text-overflow:ellipsis;color:var(--fg2)}
.tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;background:var(--bg3)}
.tag.ok{background:rgba(63,185,80,.15);color:var(--ok)}
.tag.err{background:rgba(248,81,73,.15);color:var(--err)}
.tag.warn{background:rgba(210,153,34,.15);color:var(--warn)}
.tag.red{background:rgba(248,81,73,.15);color:var(--err)}
.tag.yellow{background:rgba(210,153,34,.15);color:var(--warn)}

.crumbs{font-family:ui-monospace,monospace;font-size:13px;margin-bottom:10px;word-break:break-all}
.crumbs .sep{color:var(--fg2);margin:0 3px}
.file-name{display:flex;align-items:center;gap:8px;cursor:pointer}
.file-name:hover{color:var(--acc)}

pre.out{background:#010409;border:1px solid var(--bd);border-radius:8px;padding:14px;
  min-height:340px;max-height:calc(100vh - 320px);overflow:auto;margin:0;
  font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.55;
  white-space:pre-wrap;word-break:break-all}
pre.out .e{color:var(--err)}
pre.out .i{color:var(--fg2)}
.cmdline{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;align-items:center}
.cmdline input#cmd{flex:1;min-width:240px;font-family:ui-monospace,monospace}

.mask{position:fixed;inset:0;background:rgba(0,0,0,.65);display:flex;align-items:center;
  justify-content:center;z-index:100;padding:20px}
.dialog{background:var(--bg2);border:1px solid var(--bd);border-radius:12px;
  width:min(900px,100%);max-height:88vh;display:flex;flex-direction:column;overflow:hidden}
.dialog h3{margin:0;padding:14px 18px;border-bottom:1px solid var(--bd);font-size:15px;
  display:flex;justify-content:space-between;align-items:center}
.dialog .body{padding:16px 18px;overflow:auto}
.dialog textarea{width:100%;min-height:420px;font-family:ui-monospace,monospace;font-size:13px;resize:vertical}
.dialog .foot{padding:12px 18px;border-top:1px solid var(--bd);display:flex;justify-content:flex-end;gap:8px}
.close{cursor:pointer;color:var(--fg2)}
.close:hover{color:var(--err)}
.toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:var(--bg3);
  border:1px solid var(--bd);border-radius:8px;padding:10px 18px;z-index:200;
  box-shadow:0 8px 24px rgba(0,0,0,.5);font-size:13px}
.toast.err{border-color:var(--err);color:#ffb4ae}
</style>
</head>
<body>
<header>
  <div class="brand">🐧 <span>Linux</span> 管理面板</div>
  <nav id="nav"></nav>
  <button id="logout">退出</button>
</header>
<main id="view"></main>
<div id="toastbox"></div>

<script>
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const state = {
  tab:'overview', path:'/', sysTimer:null, procTimer:null, procs:[],
  editPath:null, procSort:{key:'cpu_pct', dir:-1}
};

function esc(s){
  return String(s == null ? '' : s).replace(/[&<>"']/g,
    c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtBytes(n){
  if(!n) return '0 B';
  const u = ['B','KB','MB','GB','TB','PB'];
  let i = 0;
  while(n >= 1024 && i < u.length - 1){ n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(n < 10 ? 2 : 1)) + ' ' + u[i];
}
function fmtDur(sec){
  sec = Math.floor(sec || 0);
  const d = Math.floor(sec/86400), h = Math.floor(sec%86400/3600),
        m = Math.floor(sec%3600/60), s = sec%60;
  const p = [];
  if(d) p.push(d+' 天');
  if(h) p.push(h+' 时');
  if(m) p.push(m+' 分');
  if(!d) p.push(s+' 秒');
  return p.join(' ');
}
function fmtTime(ts){
  if(!ts) return '-';
  const d = new Date(ts * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function toast(msg, isErr){
  const el = document.createElement('div');
  el.className = 'toast' + (isErr ? ' err' : '');
  el.textContent = msg;
  document.getElementById('toastbox').appendChild(el);
  setTimeout(() => el.remove(), 2600);
}

async function api(url, opts){
  const o = Object.assign({headers:{'Content-Type':'application/json'}}, opts || {});
  if(o.body !== undefined && typeof o.body !== 'string' && !(o.body instanceof Blob)){
    o.body = JSON.stringify(o.body);
  }
  const r = await fetch(url, o);
  if(r.status === 401){ location.href = './'; throw new Error('未登录'); }
  const ct = r.headers.get('Content-Type') || '';
  if(ct.includes('application/json')){
    const d = await r.json();
    if(d.ok === false) throw new Error(d.error || '请求失败');
    return d;
  }
  return r.text();
}

const TABS = [
  ['overview', '概览'],
  ['processes', '进程'],
  ['files', '文件'],
  ['services', '服务'],
  ['logs', '日志'],
  ['terminal', '终端']
];

function stopTimers(){
  clearInterval(state.sysTimer); state.sysTimer = null;
  clearInterval(state.procTimer); state.procTimer = null;
}

function switchTab(tab){
  stopTimers();
  state.tab = tab;
  document.querySelectorAll('#nav button').forEach(b => {
    b.classList.toggle('on', b.dataset.tab === tab);
  });
  const view = $('#view');
  view.innerHTML = '<p class="muted">加载中…</p>';
  const fn = {overview:renderOverview, processes:renderProcesses, files:renderFiles,
              services:renderServices, logs:renderLogs, terminal:renderTerminal}[tab];
  fn(view).catch(e => { view.innerHTML = '<p class="muted">加载失败：' + esc(e.message) + '</p>'; });
}

function buildNav(){
  const nav = $('#nav');
  nav.innerHTML = TABS.map(([k, t]) =>
    `<button data-tab="${k}" class="${k === state.tab ? 'on' : ''}">${t}</button>`).join('');
  nav.addEventListener('click', e => {
    const b = e.target.closest('button[data-tab]');
    if(b) switchTab(b.dataset.tab);
  });
}

/* ============================ 概览 ============================ */
function card(title, big, pct, sub){
  const p = Math.max(0, Math.min(100, pct || 0));
  const cls = p > 90 ? 'red' : p > 70 ? 'yellow' : '';
  return `<div class="card">
    <div class="card-h">${title}</div>
    <div class="big">${big}</div>
    ${pct == null ? '' : `<div class="bar"><i class="${cls}" style="width:${p}%"></i></div>`}
    <div class="sub" title="${sub}">${sub}</div>
  </div>`;
}

async function renderOverview(el){
  el.innerHTML = '<div class="cards" id="cards"></div>';
  const tick = async () => {
    let d;
    try { d = await api('api/sysinfo'); } catch(e){ return; }
    const c = document.getElementById('cards');
    if(!c) return;
    c.innerHTML =
      card('CPU', d.cpu.percent + '%', d.cpu.percent,
           d.cpu.count + ' 核 · ' + esc(d.cpu.model || '未知型号')) +
      card('内存', fmtBytes(d.mem.used) + ' / ' + fmtBytes(d.mem.total), d.mem.percent,
           '缓存 ' + fmtBytes(d.mem.cached) + ' · 可用 ' + fmtBytes(d.mem.free)) +
      card('交换分区', fmtBytes(d.swap.used) + ' / ' + fmtBytes(d.swap.total), d.swap.percent,
           d.swap.total ? '' : '未启用') +
      card('系统负载', d.load.join(' / '),
           Math.min(100, d.load[0] / Math.max(1, d.cpu.count) * 100), '1 / 5 / 15 分钟') +
      card('运行时间', fmtDur(d.uptime), null, esc(d.os) + ' · ' + esc(d.kernel)) +
      card('网络 ↓', fmtBytes(d.net.rx_rate) + '/s', null, '总计 ' + fmtBytes(d.net.rx_total)) +
      card('网络 ↑', fmtBytes(d.net.tx_rate) + '/s', null, '总计 ' + fmtBytes(d.net.tx_total)) +
      card('主机名', esc(d.hostname), null, '本地时间 ' + d.time) +
      d.disks.map(k => card('磁盘 ' + esc(k.mount),
            fmtBytes(k.used) + ' / ' + fmtBytes(k.total), k.percent,
            esc(k.fstype) + ' · 可用 ' + fmtBytes(k.free))).join('');
  };
  await tick();
  state.sysTimer = setInterval(tick, 2000);
}

/* ============================ 进程 ============================ */
async function renderProcesses(el){
  el.innerHTML = `
    <div class="toolbar">
      <input id="pf" placeholder="过滤：名称 / 用户 / 命令 / PID" style="width:320px">
      <button id="pr">刷新</button>
      <span class="muted" id="pc"></span>
    </div>
    <div class="table-wrap">
      <table id="ptable">
        <thead><tr>
          <th data-sk="pid">PID</th>
          <th data-sk="user">用户</th>
          <th data-sk="name">名称</th>
          <th data-sk="state">状态</th>
          <th data-sk="cpu_pct">CPU%</th>
          <th data-sk="cpu_time">CPU 时间</th>
          <th data-sk="rss">内存</th>
          <th data-sk="mem_pct">内存%</th>
          <th data-sk="start_ts">启动时间</th>
          <th data-sk="cmdline">命令</th>
          <th>操作</th>
        </tr></thead>
        <tbody id="pb"></tbody>
      </table>
    </div>`;

  let warm = 0;
  const load = async () => {
    if (!document.getElementById('pb')) return;
    try {
      const d = await api('api/processes');
      state.procs = d.processes;
      drawProcs();
      if (warm < 1) { warm++; setTimeout(load, 1000); }
    } catch(e){ toast(e.message, true); }
  };

  const drawProcs = () => {
    const pb = document.getElementById('pb');
    if (!pb) return;
    const kw = ($('#pf').value || '').toLowerCase().trim();
    let rows = state.procs.filter(p =>
      !kw || p.name.toLowerCase().includes(kw) ||
      p.user.toLowerCase().includes(kw) ||
      p.cmdline.toLowerCase().includes(kw) || String(p.pid) === kw);

    const {key, dir} = state.procSort;
    rows.sort((a, b) => {
      const va = a[key], vb = b[key];
      if (typeof va === 'string' || typeof vb === 'string')
        return String(va).localeCompare(String(vb)) * dir;
      return (va - vb) * dir;
    });

    $('#pc').textContent = `共 ${state.procs.length} 个进程，显示 ${rows.length} 个`;

    document.querySelectorAll('#ptable th[data-sk]').forEach(th => {
      if (!th.dataset.label) th.dataset.label = th.textContent.trim();
      th.textContent = th.dataset.label +
        (th.dataset.sk === key ? (dir < 0 ? ' ▼' : ' ▲') : '');
    });

    pb.innerHTML = rows.slice(0, 500).map(p => {
      const st = p.state === 'R' ? 'ok' : (p.state === 'Z' ? 'err' : '');
      const cp = p.cpu_pct >= 50 ? 'red' : (p.cpu_pct >= 10 ? 'yellow' : '');
      return `<tr>
        <td class="mono">${p.pid}</td>
        <td class="mono">${esc(p.user)}</td>
        <td>${esc(p.name)}</td>
        <td><span class="tag ${st}">${esc(p.state)}</span></td>
        <td><span class="tag ${cp}">${(p.cpu_pct || 0).toFixed(1)}%</span></td>
        <td>${p.cpu_time}s</td>
        <td>${fmtBytes(p.rss)}</td>
        <td>${p.mem_pct}%</td>
        <td>${fmtTime(p.start_ts)}</td>
        <td class="cmd" title="${esc(p.cmdline)}">${esc(p.cmdline)}</td>
        <td><button class="danger" data-kill="${p.pid}" data-name="${esc(p.name)}">结束</button></td>
      </tr>`;
    }).join('') || '<tr><td colspan="11" class="muted">无匹配进程</td></tr>';
  };

  $('#pf').addEventListener('input', drawProcs);
  $('#pr').addEventListener('click', load);
  $('#ptable').addEventListener('click', async e => {
    const th = e.target.closest('th[data-sk]');
    if (th) {
      const k = th.dataset.sk;
      const s = state.procSort;
      if (s.key === k) s.dir = -s.dir;
      else {
        s.key = k;
        s.dir = ['name','user','state','cmdline'].includes(k) ? 1 : -1;
      }
      drawProcs();
      return;
    }
    const b = e.target.closest('button[data-kill]');
    if(!b) return;
    const pid = b.dataset.kill;
    if(!confirm(`确定结束进程 ${b.dataset.name} (PID ${pid}) 吗？`)) return;
    try {
      await api('api/process/kill', {method:'POST', body:{pid:Number(pid), signal:'TERM'}});
      toast('已发送 SIGTERM');
      setTimeout(load, 400);
    } catch(err){ toast(err.message, true); }
  });

  await load();
  state.procTimer = setInterval(load, 5000);
}

/* ============================ 文件 ============================ */
function crumbs(path){
  const parts = path.split('/').filter(Boolean);
  let acc = '', html = `<a data-p="/">/</a>`;
  for(const p of parts){
    acc += '/' + p;
    html += `<span class="sep">›</span><a data-p="${esc(acc)}">${esc(p)}</a>`;
  }
  return html;
}

async function renderFiles(el){
  el.innerHTML = `
    <div class="toolbar">
      <button id="fup">↑ 上级</button>
      <button id="fr">刷新</button>
      <button id="fmk">新建目录</button>
      <button id="fupl" class="primary">上传文件</button>
      <input type="file" id="ffile" multiple hidden>
      <span class="muted" id="fstat"></span>
    </div>
    <div class="crumbs" id="fcrumb"></div>
    <div class="table-wrap" style="max-height:calc(100vh - 240px)">
      <table>
        <thead><tr>
          <th>名称</th><th>大小</th><th>权限</th><th>修改时间</th><th>操作</th>
        </tr></thead>
        <tbody id="fb"></tbody>
      </table>
    </div>`;

  const load = async p => {
    try {
      const d = await api('api/files?path=' + encodeURIComponent(p));
      state.path = d.path;
      $('#fcrumb').innerHTML = crumbs(d.path);
      $('#fstat').textContent = d.entries.length + ' 项';
      $('#fb').innerHTML = d.entries.map(e => {
        const icon = e.type === 'dir' ? '📁' : (e.type === 'link' ? '🔗' : '📄');
        const size = e.type === 'dir' ? '-' : fmtBytes(e.size);
        return `<tr>
          <td><div class="file-name" data-name="${esc(e.name)}" data-type="${e.type}">
              <span>${icon}</span><span>${esc(e.name)}</span></div></td>
          <td>${size}</td>
          <td class="mono">${esc(e.mode)}</td>
          <td>${fmtTime(e.mtime)}</td>
          <td>
            ${e.type === 'file' ? `<button data-edit="${esc(e.name)}">编辑</button>
              <button data-dl="${esc(e.name)}">下载</button>` : ''}
            <button data-rename="${esc(e.name)}">重命名</button>
            <button class="danger" data-del="${esc(e.name)}">删除</button>
          </td>
        </tr>`;
      }).join('') || '<tr><td colspan="5" class="muted">空目录</td></tr>';
    } catch(e){ toast(e.message, true); }
  };
  const join = name => (state.path === '/' ? '' : state.path) + '/' + name;

  $('#fcrumb').addEventListener('click', e => {
    const a = e.target.closest('a[data-p]');
    if(a) load(a.dataset.p);
  });
  $('#fr').addEventListener('click', () => load(state.path));
  $('#fup').addEventListener('click', () => {
    if(state.path === '/') return;
    load(state.path.replace(/\/[^/]+$/, '') || '/');
  });
  $('#fmk').addEventListener('click', async () => {
    const name = prompt('新目录名称：');
    if(!name) return;
    try {
      await api('api/file/mkdir', {method:'POST', body:{path: join(name)}});
      toast('已创建'); load(state.path);
    } catch(e){ toast(e.message, true); }
  });
  $('#fupl').addEventListener('click', () => $('#ffile').click());
  $('#ffile').addEventListener('change', async e => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    for(const f of files){
      try {
        await fetch('api/upload?path=' + encodeURIComponent(join(f.name)),
                    {method:'POST', body:f});
        toast('已上传 ' + f.name);
      } catch(err){ toast('上传失败：' + f.name, true); }
    }
    load(state.path);
  });

  $('#fb').addEventListener('click', async e => {
    const t = e.target.closest('[data-name],[data-edit],[data-dl],[data-rename],[data-del]');
    if(!t) return;

    if(t.dataset.edit !== undefined) return openEditor(join(t.dataset.edit));
    if(t.dataset.dl !== undefined)
      return void (location.href = 'api/download?path=' + encodeURIComponent(join(t.dataset.dl)));
    if(t.dataset.del !== undefined){
      const n = t.dataset.del;
      if(!confirm(`确定删除 “${n}” 吗？该操作不可恢复。`)) return;
      try {
        await api('api/file/delete', {method:'POST', body:{path: join(n)}});
        toast('已删除'); load(state.path);
      } catch(err){ toast(err.message, true); }
      return;
    }
    if(t.dataset.rename !== undefined){
      const n = t.dataset.rename;
      const nn = prompt('重命名为：', n);
      if(!nn || nn === n) return;
      try {
        await api('api/file/rename', {method:'POST', body:{src: join(n), dst: join(nn)}});
        toast('已重命名'); load(state.path);
      } catch(err){ toast(err.message, true); }
      return;
    }
    if(t.dataset.name !== undefined && t.dataset.type === 'dir')
      return load(join(t.dataset.name));
  });

  const openEditor = async full => {
    try {
      const d = await api('api/file?path=' + encodeURIComponent(full));
      state.editPath = d.path;
      const mask = document.createElement('div');
      mask.className = 'mask';
      mask.innerHTML = `<div class="dialog">
        <h3><span>编辑：${esc(d.path)}</span><span class="close">✕</span></h3>
        <div class="body"><textarea id="editArea" spellcheck="false"></textarea></div>
        <div class="foot">
          <span class="muted" style="margin-right:auto">${fmtBytes(d.size)}</span>
          <button id="cancelEdit">取消</button>
          <button class="primary" id="saveEdit">保存</button>
        </div>
      </div>`;
      document.body.appendChild(mask);
      const ta = mask.querySelector('#editArea');
      ta.value = d.content;
      const close = () => mask.remove();
      mask.querySelector('.close').onclick = close;
      mask.querySelector('#cancelEdit').onclick = close;
      mask.querySelector('#saveEdit').onclick = async () => {
        try {
          await api('api/file/save', {method:'POST',
            body:{path: state.editPath, content: ta.value}});
          toast('已保存'); close(); load(state.path);
        } catch(err){ toast(err.message, true); }
      };
    } catch(e){ toast(e.message, true); }
  };

  await load(state.path || '/');
}

/* ============================ 服务 ============================ */
async function renderServices(el){
  el.innerHTML = `
    <div class="toolbar">
      <input id="sf" placeholder="过滤服务名 / 描述" style="width:320px">
      <button id="sr">刷新</button>
      <span class="muted" id="sc"></span>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr>
          <th>服务</th><th>状态</th><th>子状态</th><th>描述</th><th>操作</th>
        </tr></thead>
        <tbody id="sb"></tbody>
      </table>
    </div>`;

  let list = [];
  const draw = () => {
    const kw = ($('#sf').value || '').toLowerCase().trim();
    const rows = list.filter(s => !kw ||
      s.name.toLowerCase().includes(kw) || s.desc.toLowerCase().includes(kw));
    $('#sc').textContent = `共 ${list.length} 个服务，显示 ${rows.length} 个`;
    $('#sb').innerHTML = rows.slice(0, 800).map(s => {
      const cls = s.active === 'active' ? 'ok' : (s.active === 'failed' ? 'err' : '');
      return `<tr>
        <td class="mono">${esc(s.name)}</td>
        <td><span class="tag ${cls}">${esc(s.active)}</span></td>
        <td>${esc(s.sub)}</td>
        <td class="cmd" title="${esc(s.desc)}">${esc(s.desc)}</td>
        <td>
          <button data-svc="${esc(s.name)}" data-act="start">启动</button>
          <button data-svc="${esc(s.name)}" data-act="stop">停止</button>
          <button data-svc="${esc(s.name)}" data-act="restart">重启</button>
          <button data-svc="${esc(s.name)}" data-act="enable">开机自启</button>
          <button data-svc="${esc(s.name)}" data-act="disable">禁用自启</button>
        </td>
      </tr>`;
    }).join('') || '<tr><td colspan="5" class="muted">无服务（可能需要 systemd 或 root 权限）</td></tr>';
  };

  const load = async () => {
    try {
      const d = await api('api/services');
      list = d.services;
      draw();
    } catch(e){ toast(e.message, true); }
  };

  $('#sf').addEventListener('input', draw);
  $('#sr').addEventListener('click', load);
  $('#sb').addEventListener('click', async e => {
    const b = e.target.closest('button[data-svc]');
    if(!b) return;
    const {svc, act} = b.dataset;
    if(!confirm(`确定对 ${svc} 执行 ${act} 吗？`)) return;
    try {
      const d = await api('api/service', {method:'POST', body:{name: svc, action: act}});
      toast(d.ok ? `${act} 成功` : `失败：${(d.stderr || '').slice(0, 120)}`, !d.ok);
      setTimeout(load, 600);
    } catch(err){ toast(err.message, true); }
  });

  await load();
}

/* ============================ 日志 ============================ */
async function renderLogs(el){
  el.innerHTML = `
    <div class="toolbar">
      <select id="lfile" style="min-width:260px"></select>
      <input id="llines" type="number" value="300" min="10" max="5000" style="width:100px">
      <button id="lgo" class="primary">查看</button>
      <span class="muted" id="linfo"></span>
    </div>
    <pre class="out" id="lout">请选择日志文件后点击“查看”。</pre>`;

  try {
    const d = await api('api/logfiles');
    $('#lfile').innerHTML = d.files.map(f =>
      `<option value="${esc(f.name)}">${esc(f.name)} (${fmtBytes(f.size)})</option>`).join('')
      || '<option value="">（无可读日志）</option>';
  } catch(e){ toast(e.message, true); }

  const go = async () => {
    const name = $('#lfile').value;
    if(!name) return;
    const n = Math.max(10, Math.min(5000, Number($('#llines').value) || 300));
    try {
      const d = await api('api/log?name=' + encodeURIComponent(name) + '&lines=' + n);
      $('#lout').textContent = d.lines.join('\n') || '（空）';
      $('#lout').scrollTop = $('#lout').scrollHeight;
      $('#linfo').textContent = `最后 ${d.lines.length} 行`;
    } catch(e){ toast(e.message, true); }
  };
  $('#lgo').addEventListener('click', go);
  $('#lfile').addEventListener('change', go);
}

/* ============================ 终端（阶段1：流式 + ANSI） ============================ */
const ANSI_COLORS = {
  30:'#484f58',31:'#f85149',32:'#3fb950',33:'#d29922',
  34:'#58a6ff',35:'#bc8cff',36:'#39c5cf',37:'#c9d1d9',
  90:'#6e7681',91:'#ff7b72',92:'#56d364',93:'#e3b341',
  94:'#79c0ff',95:'#d2a8ff',96:'#56d4dd',97:'#f0f6fc'
};

// ANSI → HTML，覆盖 90% 常见场景：SGR 颜色 / 粗体 / 下划线 / 反显
function ansiToHtml(text){
  if (!text) return '';
  if (text.indexOf('\x1b[') < 0) return esc(text);
  let out = '', open = 0, last = 0;
  const re = /\x1b\[([0-9;]*)m/g;
  let m;
  while ((m = re.exec(text))) {
    out += esc(text.slice(last, m.index));
    last = re.lastIndex;
    const codes = m[1] ? m[1].split(';').map(Number) : [0];
    if (codes.length === 0 || codes.includes(0)) {
      if (open) { out += '</span>'.repeat(open); open = 0; }
      continue;
    }
    const style = [];
    if (codes.includes(1)) style.push('font-weight:600');
    if (codes.includes(2)) style.push('opacity:.6');
    if (codes.includes(4)) style.push('text-decoration:underline');
    if (codes.includes(7)) style.push('filter:invert(1)');
    for (const c of codes) {
      if (ANSI_COLORS[c]) { style.push('color:' + ANSI_COLORS[c]); break; }
    }
    if (style.length) {
      out += `<span style="${style.join(';')}">`;
      open++;
    }
  }
  out += esc(text.slice(last));
  if (open) out += '</span>'.repeat(open);
  return out;
}

async function renderTerminal(el){
  el.innerHTML = `
    <div class="cmdline">
      <input id="cwd" class="mono" value="${esc(state.path || '/')}" style="width:240px" title="工作目录">
      <label class="muted" style="display:flex;align-items:center;gap:4px;white-space:nowrap">
        <input type="checkbox" id="follow" checked> 跟随文件管理器
      </label>
      <input id="cmd" class="mono" placeholder="输入 shell 命令后回车（↑/↓ 翻历史）" autocomplete="off">
      <button id="run" class="primary">执行</button>
      <button id="stop" disabled>停止</button>
      <button id="clear">清屏</button>
    </div>
    <div class="muted" style="margin-bottom:8px">
      命令以面板进程身份执行，请注意安全。输出超过 500KB 会自动截断。
    </div>
    <pre class="out" id="tout"></pre>`;

  const HIST_KEY = 'panel_term_hist';
  let hist = [];
  try { hist = JSON.parse(localStorage.getItem(HIST_KEY) || '[]'); } catch {}
  if (!Array.isArray(hist)) hist = [];
  const saveHist = () => {
    try { localStorage.setItem(HIST_KEY, JSON.stringify(hist.slice(-200))); } catch {}
  };
  let hi = hist.length;

  const out = $('#tout');
  let es = null;
  let taskId = null;
  let pendingTask = null;   // ready 事件之前的 task_id 缓冲

  const appendHtml = html => {
    out.insertAdjacentHTML('beforeend', html);
    out.scrollTop = out.scrollHeight;
  };
  const appendText = (text, cls) => {
    const span = document.createElement('span');
    if (cls) span.className = cls;
    span.textContent = text;
    out.appendChild(span);
    out.scrollTop = out.scrollHeight;
  };

  const followCwd = () => {
    if ($('#follow').checked) $('#cwd').value = state.path || '/';
  };
  $('#follow').addEventListener('change', followCwd);

  const stop = async () => {
    if (es) { es.close(); es = null; }
    const tid = taskId || pendingTask;
    taskId = null; pendingTask = null;
    if (tid) {
      try {
        await fetch('api/exec/kill', {
          method:'POST',
          headers:{'Content-Type':'application/json'},
          body: JSON.stringify({task_id: tid})
        });
      } catch(e){}
    }
    $('#stop').disabled = true;
    $('#run').disabled = false;
  };

  const run = async () => {
    if (es) return;    // 已有任务在跑
    const input = $('#cmd');
    const cmd = input.value.trim();
    if (!cmd) return;
    hist.push(cmd);
    if (hist.length > 200) hist = hist.slice(-200);
    hi = hist.length;
    saveHist();
    input.value = '';

    let cwd = $('#cwd').value.trim();
    if (!cwd || cwd[0] !== '/') cwd = state.path || '/';

    appendText('\n$ ' + cmd + '\n', 'i');

    const url = 'api/exec/stream?cmd=' + encodeURIComponent(cmd) +
                '&cwd=' + encodeURIComponent(cwd);
    es = new EventSource(url);
    $('#run').disabled = true;
    $('#stop').disabled = false;
    taskId = null;
    pendingTask = null;

    es.addEventListener('ready', e => {
      try {
        const d = JSON.parse(e.data);
        taskId = d.task_id;
      } catch(err){}
    });
    es.addEventListener('out', e => {
      try {
        const chunk = JSON.parse(e.data).chunk;
        appendHtml(ansiToHtml(chunk));
      } catch(err){}
    });
    es.addEventListener('err', e => {
      try {
        const msg = JSON.parse(e.data).msg;
        appendText(msg + '\n', 'e');
      } catch(err){}
    });
    es.addEventListener('trunc', e => {
      try {
        const lim = JSON.parse(e.data).limit;
        appendText(
          `\n[⚠ 输出已超过 ${fmtBytes(lim)}，后续内容不再显示，建议改用重定向到文件]\n`,
          'e'
        );
      } catch(err){}
    });
    es.addEventListener('done', e => {
      try {
        const d = JSON.parse(e.data);
        appendText(`[退出码 ${d.code} · 用时 ${d.elapsed}s]\n`, 'i');
      } catch(err){}
      if (es) { es.close(); es = null; }
      taskId = null; pendingTask = null;
      $('#stop').disabled = true;
      $('#run').disabled = false;
    });
    es.onerror = () => {
      appendText('[连接中断]\n', 'e');
      if (es) { es.close(); es = null; }
      taskId = null; pendingTask = null;
      $('#stop').disabled = true;
      $('#run').disabled = false;
    };
  };

  $('#run').addEventListener('click', run);
  $('#stop').addEventListener('click', stop);
  $('#clear').addEventListener('click', () => { out.innerHTML = ''; });
  $('#cmd').addEventListener('keydown', e => {
    if (e.key === 'Enter') { run(); }
    else if (e.key === 'ArrowUp') {
      if (hi > 0) { hi--; $('#cmd').value = hist[hi]; }
      e.preventDefault();
    } else if (e.key === 'ArrowDown') {
      if (hi < hist.length - 1) { hi++; $('#cmd').value = hist[hi]; }
      else { hi = hist.length; $('#cmd').value = ''; }
      e.preventDefault();
    }
  });
  $('#cmd').focus();
  followCwd();
}

/* ============================ 启动 ============================ */
$('#logout').addEventListener('click', async () => {
  try { await api('api/logout', {method:'POST', body:{}}); } catch(e){}
  location.href = './';
});

buildNav();
switchTab('overview');
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(
        description="单文件 Linux 管理面板（纯标准库）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("-H", "--host", default="0.0.0.0", help="监听地址（默认 0.0.0.0）")
    ap.add_argument("-p", "--port", type=int, default=8080, help="监听端口（默认 8080）")
    ap.add_argument("-P", "--password", default=os.environ.get("PANEL_PASSWORD", "admin"),
                    help="登录密码（默认取环境变量 PANEL_PASSWORD，否则 admin）")
    ap.add_argument("--no-exec", action="store_true", help="禁用命令执行功能")
    ap.add_argument("--file-root", default="/", help="文件管理允许访问的根目录（默认 /）")
    ap.add_argument("--max-upload", type=int, default=512,
                    help="单文件上传上限，单位 MB（默认 512）")
    ap.add_argument("--exec-timeout", type=int, default=300,
                    help="单条命令超时（秒），默认 300")
    ap.add_argument("--audit-log", default=os.environ.get("PANEL_AUDIT_LOG", ""),
                    help="审计日志文件路径（默认写 stderr）")
    ap.add_argument("--trust-proxy", action="append", default=None, metavar="CIDR_OR_IP",
                    help="额外信任的代理地址（可多次指定），用于读取 X-Real-IP。"
                         "默认信任 127.0.0.1 和 ::1")
    args = ap.parse_args()

    CONFIG["host"] = args.host
    CONFIG["port"] = args.port
    CONFIG["password"] = args.password
    CONFIG["allow_exec"] = not args.no_exec
    CONFIG["file_roots"] = [args.file_root]
    CONFIG["max_upload"] = max(1, args.max_upload) * 1024 * 1024
    CONFIG["exec_timeout"] = max(1, args.exec_timeout)
    CONFIG["audit_log"] = args.audit_log

    if args.trust_proxy:
        CONFIG["trusted_proxies"].update(args.trust_proxy)

    if not CONFIG["password"]:
        print("错误：密码不能为空", file=sys.stderr)
        return 1

    try:
        srv = ThreadingHTTPServer((CONFIG["host"], CONFIG["port"]), PanelHandler)
    except OSError as exc:
        print(f"无法监听 {CONFIG['host']}:{CONFIG['port']} —— {exc}", file=sys.stderr)
        return 1

    srv.daemon_threads = True

    # 预热采样：否则概览首帧会显示自开机以来的历史平均
    _cpu_percent()
    _net_info()

    print("=" * 64)
    print("  🐧  Linux 单文件管理面板")
    print("=" * 64)
    print(f"  地址      : http://{CONFIG['host']}:{CONFIG['port']}/")
    print(f"  本地访问  : http://127.0.0.1:{CONFIG['port']}/")
    print(f"  文件根目录: {CONFIG['file_roots'][0]}")
    print(f"  命令执行  : {'已启用（流式 SSE）' if CONFIG['allow_exec'] else '已禁用'}")
    print(f"  执行超时  : {CONFIG['exec_timeout']}s / 条")
    print(f"  审计日志  : {CONFIG['audit_log'] or '（stderr）'}")
    print(f"  运行身份  : uid={os.getuid()} ({'root' if os.getuid() == 0 else '普通用户'})")
    print(f"  信任代理  : {sorted(CONFIG['trusted_proxies'])}")
    if CONFIG["password"] == "admin":
        print("  ⚠ 警告    : 正在使用默认密码 admin，请尽快修改！")
    print("  提示      : 反代时请确保 nginx 里配置 proxy_buffering off;")
    print("              否则终端输出会被缓冲到命令结束才显示。")
    print("  按 Ctrl+C 停止")
    print("=" * 64)

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止…")
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())