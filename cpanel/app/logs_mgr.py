import glob
import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time

_SAFE_UNIT_RE = re.compile(r"^lite-(?:php-fpm|nextjs)-[A-Za-z0-9._-]+\.service$")
_SYSTEMD_UNIT_DIR = "/etc/systemd/system"


def _static_log_sources():
    candidates = [
        ("nginx_error", "Nginx Error Log", "Web & DB", "/var/log/nginx/error.log"),
        ("nginx_access", "Nginx Access Log", "Web & DB", "/var/log/nginx/access.log"),
        ("apache_error", "Apache Error Log", "Web & DB", "/var/log/apache2/error.log"),
        ("apache_access", "Apache Access Log", "Web & DB", "/var/log/apache2/access.log"),
        ("mysql_error", "MySQL / MariaDB Error Log", "Web & DB", "/var/log/mysql/error.log"),
        ("mysql_slow", "MySQL Global Slow Log", "Web & DB", "/var/log/mysql/mariadb-slow.log"),
        ("syslog", "System Log (syslog)", "System & Panel", "/var/log/syslog"),
        ("panel_auth", "Login Security Auth Log", "System & Panel", "/var/log/lite-cpanel-auth.log"),
        ("panel_autoupdate", "OS Auto-Update Log", "System & Panel", "/var/log/lite-cpanel-autoupdate.log"),
        ("backup_log", "Backup Engine Log", "System & Panel", "/var/log/lite_cpanel_backup.log"),
        ("migration_log", "Server Migration Log", "System & Panel", "/var/log/lite-cpanel-migration.log"),
        ("letsencrypt_log", "Let's Encrypt SSL Log", "System & Panel", "/var/log/letsencrypt/letsencrypt.log"),
    ]
    sources = []
    for sid, label, group, path in candidates:
        sources.append({
            "id": sid,
            "label": label,
            "group": group,
            "type": "file",
            "target": path,
            "exists": os.path.isfile(path) and not os.path.islink(path),
        })

    # Discover global phpX.Y-fpm logs
    for p in sorted(glob.glob("/var/log/php*-fpm*.log")):
        if os.path.islink(p):
            continue
        base = os.path.basename(p)
        sid = "phpfile:" + re.sub(r"[^A-Za-z0-9._-]", "_", base)
        sources.append({
            "id": sid,
            "label": base,
            "group": "PHP-FPM Logs",
            "type": "file",
            "target": p,
            "exists": True,
        })
    return sources


def _systemd_unit_sources():
    sources = []
    if not shutil.which("journalctl"):
        return sources
    seen = set()
    for pat in ("lite-php-fpm-*.service", "lite-nextjs-*.service"):
        for unit_path in sorted(glob.glob(os.path.join(_SYSTEMD_UNIT_DIR, pat))):
            unit = os.path.basename(unit_path)
            if unit in seen or not _SAFE_UNIT_RE.match(unit):
                continue
            seen.add(unit)
            sources.append({
                "id": f"unit:{unit}",
                "label": unit,
                "group": "Isolated Services (journalctl)",
                "type": "journal",
                "target": unit,
                "exists": True,
            })
    return sources


def get_available_log_sources():
    return _static_log_sources() + _systemd_unit_sources()


def resolve_log_source(source_id):
    sid = str(source_id or "").strip()
    if not sid:
        return None
    for src in get_available_log_sources():
        if src["id"] == sid:
            return src
    return None


def _matches_filter(line, search_lower, level_filter):
    if search_lower and search_lower not in line.lower():
        return False
    if level_filter == "error":
        return any(k in line.lower() for k in ("error", "crit", "fatal", "emerg", "alert", "traceback", "exception"))
    if level_filter == "warn":
        return any(k in line.lower() for k in ("warn", "notice", "deprecated", "error", "crit", "fatal"))
    return True


def tail_log_source(source_id, lines=200, search="", level="all"):
    """Read last `lines` lines from an allowlisted file or journalctl unit with optional filtering."""
    src = resolve_log_source(source_id)
    if not src:
        return False, "Log source not found or not allowed.", []

    try:
        n = max(20, min(1000, int(lines)))
    except (TypeError, ValueError):
        n = 200
    search_lower = str(search or "").strip().lower()
    lvl = str(level or "all").strip().lower()

    if src["type"] == "file":
        path = src["target"]
        if not os.path.isfile(path) or os.path.islink(path):
            return True, f"Log file does not exist yet: {path}", []
        try:
            res = subprocess.run(
                ["tail", "-n", str(n), "--", path],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                errors="replace",
                timeout=10,
            )
            raw_lines = (res.stdout or "").splitlines()
        except Exception as e:
            return False, f"Failed to read log: {str(e)}", []
    else:
        unit = src["target"]
        if not _SAFE_UNIT_RE.match(unit):
            return False, "Invalid systemd unit name.", []
        try:
            res = subprocess.run(
                ["journalctl", "-u", unit, "-n", str(n), "--no-pager", "-o", "short-iso"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                errors="replace",
                timeout=10,
            )
            raw_lines = (res.stdout or "").splitlines()
        except Exception as e:
            return False, f"Failed to read journalctl: {str(e)}", []

    filtered = [ln for ln in raw_lines if _matches_filter(ln, search_lower, lvl)]
    return True, "", filtered


def stream_log_source(source_id, lines=120, search="", level="all", max_seconds=300):
    """Yield NDJSON events streaming live appended lines from an allowlisted log source."""
    def emit(payload):
        return json.dumps(payload) + "\n"

    src = resolve_log_source(source_id)
    if not src:
        yield emit({"type": "error", "message": "Log source not found or not allowed."})
        return

    try:
        n = max(10, min(500, int(lines)))
    except (TypeError, ValueError):
        n = 120
    search_lower = str(search or "").strip().lower()
    lvl = str(level or "all").strip().lower()

    if src["type"] == "file":
        path = src["target"]
        if not os.path.isfile(path) or os.path.islink(path):
            yield emit({"type": "error", "message": f"Log file does not exist yet: {path}"})
            return
        cmd = ["tail", "-n", str(n), "-F", "--", path]
    else:
        unit = src["target"]
        if not _SAFE_UNIT_RE.match(unit):
            yield emit({"type": "error", "message": "Invalid systemd unit name."})
            return
        if not shutil.which("journalctl"):
            yield emit({"type": "error", "message": "journalctl is not available on this host."})
            return
        cmd = ["journalctl", "-u", unit, "-n", str(n), "-f", "--no-pager", "-o", "short-iso"]

    yield emit({"type": "ready", "source": src["label"], "target": src["target"]})

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        errors="replace",
    )
    q = queue.Queue()

    def _reader():
        try:
            for raw in proc.stdout:
                q.put(("line", raw.rstrip("\r\n")))
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
            q.put(("eof", None))

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    deadline = time.monotonic() + max_seconds
    try:
        while time.monotonic() < deadline:
            try:
                kind, payload = q.get(timeout=2.0)
            except queue.Empty:
                yield emit({"type": "ping"})
                continue
            if kind == "eof":
                break
            if _matches_filter(payload, search_lower, lvl):
                yield emit({"type": "line", "text": payload})
    except GeneratorExit:
        pass
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        t.join(timeout=1)

