import ipaddress
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
from datetime import datetime

_PROD_DATA_DIR = "/var/lib/lite-cpanel"
_FALLBACK_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_DB_FILENAME = "login_security.db"
_FAIL2BAN_LOG_FILE = "/var/log/lite-cpanel-auth.log"

_DB_LOCK = threading.Lock()
_LAST_PRUNE_TS = 0.0

DEFAULT_SETTINGS = {
    "brute_force_enabled": True,
    "max_attempts": 5,
    "window_minutes": 15,
    "ban_duration_minutes": 60,  # 0 = permanent
    "csf_ban_enabled": True,
    "fail2ban_log_enabled": True,
    "admin_ip_allowlist_enabled": False,
    "allowlist_scope": "admin_only",  # 'admin_only' | 'all_panel'
    "trust_proxy_headers": False,
    "auto_whitelist_on_login": True,
    "retention_days": 90,
}

logger = logging.getLogger("lite_cpanel.login_security")


def _get_db_path():
    if os.geteuid() == 0:
        os.makedirs(_PROD_DATA_DIR, exist_ok=True)
        return os.path.join(_PROD_DATA_DIR, _DB_FILENAME)
    os.makedirs(_FALLBACK_DATA_DIR, exist_ok=True)
    return os.path.join(_FALLBACK_DATA_DIR, _DB_FILENAME)


def _db_conn():
    db_path = _get_db_path()
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS login_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            event_type TEXT NOT NULL,
            username TEXT,
            ip TEXT NOT NULL,
            user_agent TEXT,
            role TEXT,
            detail TEXT
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_login_audit_ts ON login_audit(timestamp DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_login_audit_ip ON login_audit(ip, event_type, timestamp)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS banned_ips (
            ip TEXT PRIMARY KEY,
            reason TEXT,
            banned_at REAL NOT NULL,
            expires_at REAL,
            source TEXT NOT NULL DEFAULT 'manual',
            attempts INTEGER NOT NULL DEFAULT 0,
            csf_synced INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ip_allowlist (
            entry TEXT PRIMARY KEY,
            label TEXT,
            added_by TEXT,
            added_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS security_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.commit()
    try:
        if os.path.exists(db_path):
            os.chmod(db_path, 0o600)
    except OSError:
        pass
    return conn


def normalize_ip(raw_ip):
    """Validate and normalize a single IPv4 or IPv6 address string."""
    if not raw_ip or not isinstance(raw_ip, str):
        return None
    candidate = raw_ip.strip()
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def normalize_allowlist_entry(raw_entry):
    """Validate and normalize a single IP or CIDR network entry."""
    if not raw_entry or not isinstance(raw_entry, str):
        return None
    candidate = raw_entry.strip()
    if not candidate:
        return None
    try:
        if "/" in candidate:
            return str(ipaddress.ip_network(candidate, strict=False))
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def is_loopback_ip(ip_str):
    norm = normalize_ip(ip_str)
    if not norm:
        return False
    return ipaddress.ip_address(norm).is_loopback


def get_settings():
    settings = dict(DEFAULT_SETTINGS)
    with _DB_LOCK:
        conn = _db_conn()
        try:
            rows = conn.execute("SELECT key, value FROM security_settings").fetchall()
            for r in rows:
                k = r["key"]
                if k in settings:
                    try:
                        settings[k] = json.loads(r["value"])
                    except (ValueError, TypeError):
                        pass
        finally:
            conn.close()
    return settings


def save_settings(submitted, current_admin_ip=None):
    """Validate and persist brute-force / allowlist settings with anti-lockout guard."""
    current = get_settings()
    updated = dict(current)

    for bool_key in (
        "brute_force_enabled",
        "csf_ban_enabled",
        "fail2ban_log_enabled",
        "admin_ip_allowlist_enabled",
        "trust_proxy_headers",
        "auto_whitelist_on_login",
    ):
        if bool_key in submitted:
            val = submitted[bool_key]
            updated[bool_key] = val in (True, 1, "1", "true", "on", "yes")

    def _parse_int(key, lo, hi, label):
        if key not in submitted or submitted[key] in (None, ""):
            return None
        try:
            num = int(str(submitted[key]).strip())
        except (TypeError, ValueError):
            raise ValueError(f"{label} must be a whole number.")
        if num < lo or num > hi:
            raise ValueError(f"{label} must be between {lo} and {hi}.")
        return num

    try:
        v = _parse_int("max_attempts", 2, 50, "Max failed attempts")
        if v is not None:
            updated["max_attempts"] = v
        v = _parse_int("window_minutes", 1, 1440, "Detection window (minutes)")
        if v is not None:
            updated["window_minutes"] = v
        v = _parse_int("ban_duration_minutes", 0, 43200, "Ban duration (minutes)")
        if v is not None:
            updated["ban_duration_minutes"] = v
        v = _parse_int("retention_days", 1, 3650, "Log retention (days)")
        if v is not None:
            updated["retention_days"] = v
    except ValueError as e:
        return False, str(e)

    scope = str(submitted.get("allowlist_scope", updated["allowlist_scope"])).strip().lower()
    if scope not in ("admin_only", "all_panel"):
        return False, "Invalid allowlist scope."
    updated["allowlist_scope"] = scope

    # Anti-lockout safety check before enabling IP allowlist enforcement
    if updated["admin_ip_allowlist_enabled"]:
        entries = [row["entry"] for row in get_allowlist_entries()]
        if not entries:
            return False, "Cannot enable IP Allowlist while the allowlist is empty. Add your IP address first."
        norm_admin_ip = normalize_ip(current_admin_ip) if current_admin_ip else None
        if norm_admin_ip and not is_ip_in_allowlist(norm_admin_ip, entries):
            return (
                False,
                f"Anti-lockout check blocked this change: your current IP ({norm_admin_ip}) is not in the allowlist. Add it first.",
            )

    with _DB_LOCK:
        conn = _db_conn()
        try:
            for k, val in updated.items():
                conn.execute(
                    "INSERT INTO security_settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, json.dumps(val)),
                )
            conn.commit()
        finally:
            conn.close()

    return True, "Brute-force protection and IP restriction settings saved."


def get_client_ip(flask_request):
    """
    Resolve and validate the connecting client IP address.
    Only honors proxy headers when `trust_proxy_headers` is explicitly enabled.
    """
    settings = get_settings()
    if settings.get("trust_proxy_headers"):
        for hdr in ("CF-Connecting-IP", "X-Real-IP"):
            val = normalize_ip(flask_request.headers.get(hdr, ""))
            if val:
                return val
        xff = flask_request.headers.get("X-Forwarded-For", "")
        if xff:
            first = normalize_ip(xff.split(",")[0].strip())
            if first:
                return first
    return normalize_ip(flask_request.remote_addr or "") or "0.0.0.0"


def _write_fail2ban_log(event_type, username, ip, detail=""):
    """Append a structured, single-line auth log entry for Fail2ban integration."""
    if os.geteuid() != 0:
        return
    try:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        safe_user = str(username or "-").replace("\n", " ").replace("\r", " ")[:64]
        safe_detail = str(detail or "").replace("\n", " ").replace("\r", " ")[:200]
        line = f"{ts} lite-cpanel-auth: event={event_type} user={safe_user} rhost={ip}"
        if safe_detail:
            line += f" msg={safe_detail}"
        line += "\n"
        with open(_FAIL2BAN_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
        try:
            os.chmod(_FAIL2BAN_LOG_FILE, 0o640)
        except OSError:
            pass
    except OSError:
        pass


def _maybe_prune_logs(conn, retention_days):
    global _LAST_PRUNE_TS
    now = time.time()
    if now - _LAST_PRUNE_TS < 3600:
        return
    _LAST_PRUNE_TS = now
    cutoff = now - (max(1, int(retention_days or 90)) * 86400)
    conn.execute("DELETE FROM login_audit WHERE timestamp < ?", (cutoff,))


def record_login_event(event_type, username, ip, user_agent="", role="", detail=""):
    """Persist an authentication/security audit event and optionally emit to Fail2ban log."""
    norm_ip = normalize_ip(ip) or str(ip or "0.0.0.0")[:64]
    safe_user = str(username or "")[:128]
    safe_ua = str(user_agent or "")[:255]
    safe_role = str(role or "")[:32]
    safe_detail = str(detail or "")[:400]
    settings = get_settings()

    with _DB_LOCK:
        conn = _db_conn()
        try:
            conn.execute(
                """
                INSERT INTO login_audit (timestamp, event_type, username, ip, user_agent, role, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (time.time(), event_type, safe_user, norm_ip, safe_ua, safe_role, safe_detail),
            )
            _maybe_prune_logs(conn, settings.get("retention_days", 90))
            conn.commit()
        finally:
            conn.close()

    if settings.get("fail2ban_log_enabled"):
        _write_fail2ban_log(event_type, safe_user, norm_ip, safe_detail)


def get_allowlist_entries():
    with _DB_LOCK:
        conn = _db_conn()
        try:
            rows = conn.execute(
                "SELECT entry, label, added_by, added_at FROM ip_allowlist ORDER BY added_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def is_ip_in_allowlist(ip_str, entries=None):
    norm_ip = normalize_ip(ip_str)
    if not norm_ip:
        return False
    ip_obj = ipaddress.ip_address(norm_ip)
    if entries is None:
        entries = [r["entry"] for r in get_allowlist_entries()]
    for raw in entries:
        try:
            if "/" in raw:
                if ip_obj in ipaddress.ip_network(raw, strict=False):
                    return True
            else:
                if ip_obj == ipaddress.ip_address(raw):
                    return True
        except ValueError:
            continue
    return False


def add_allowlist_entry(raw_entry, label="", added_by="admin"):
    norm = normalize_allowlist_entry(raw_entry)
    if not norm:
        return False, "Invalid IP address or CIDR range (e.g., 203.0.113.10 or 10.0.0.0/8)."
    safe_label = str(label or "").strip()[:120]
    with _DB_LOCK:
        conn = _db_conn()
        try:
            conn.execute(
                "INSERT INTO ip_allowlist (entry, label, added_by, added_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(entry) DO UPDATE SET label = excluded.label, added_by = excluded.added_by",
                (norm, safe_label, str(added_by or "admin")[:64], time.time()),
            )
            conn.commit()
        finally:
            conn.close()

    # Remove any active ban record (and CSF deny) for this IP without short-circuiting on allowlist
    try:
        if "/" not in norm and get_active_ban(norm) is not None:
            unban_ip(norm, actor=added_by, reason="Added to IP allowlist")
    except Exception:
        pass

    return True, f"Added {norm} to the IP allowlist."


def remove_allowlist_entry(raw_entry, current_admin_ip=None):
    norm = normalize_allowlist_entry(raw_entry)
    if not norm:
        return False, "Invalid allowlist entry."
    settings = get_settings()
    existing = [r["entry"] for r in get_allowlist_entries()]
    if norm not in existing:
        return False, f"Allowlist entry not found: {norm}"

    remaining = [e for e in existing if e != norm]
    if settings.get("admin_ip_allowlist_enabled"):
        if not remaining:
            return False, "Cannot remove the last allowlist entry while IP Allowlist enforcement is enabled."
        norm_admin = normalize_ip(current_admin_ip) if current_admin_ip else None
        if norm_admin and not is_ip_in_allowlist(norm_admin, remaining):
            return (
                False,
                f"Anti-lockout check: removing {norm} would lock out your current IP ({norm_admin}). Disable allowlist enforcement or add another covering entry first.",
            )

    with _DB_LOCK:
        conn = _db_conn()
        try:
            conn.execute("DELETE FROM ip_allowlist WHERE entry = ?", (norm,))
            conn.commit()
        finally:
            conn.close()
    return True, f"Removed {norm} from the IP allowlist."


def _csf_available():
    try:
        import csf_mgr
        return bool(csf_mgr.check_csf_installed())
    except Exception:
        return False


def _sync_csf_ban(ip, ttl_seconds, reason):
    if not _csf_available():
        return False
    try:
        import csf_mgr
        comment = f"Lite-cPanel: {reason}"[:120]
        if ttl_seconds and ttl_seconds > 0:
            ok, _ = csf_mgr.csf_temp_ip_action("deny", ip, int(ttl_seconds), comment=comment)
        else:
            ok, _ = csf_mgr.csf_ip_action("deny", ip, comment=comment)
        return bool(ok)
    except Exception:
        return False


def _sync_csf_unban(ip):
    if not _csf_available():
        return False
    try:
        import csf_mgr
        # Remove temporary ban/allow entry and permanent deny entry safely
        subprocess.run(["/usr/sbin/csf", "-tr", ip], capture_output=True, text=True, check=False, timeout=10)
        csf_mgr.csf_ip_action("undeny", ip)
        return True
    except Exception:
        return False


def _sync_csf_temp_allow(ip, username, ttl_seconds=3600):
    if not _csf_available():
        return False
    try:
        import csf_mgr
        ok, _ = csf_mgr.csf_temp_ip_action("allow", ip, int(ttl_seconds), comment=f"cPanel Login: {username}"[:100])
        return bool(ok)
    except Exception:
        return False


def _cleanup_expired_bans(conn):
    now = time.time()
    conn.execute("DELETE FROM banned_ips WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,))


def is_ip_banned(ip_str):
    """Return True if `ip_str` currently has an active (non-expired) ban."""
    norm_ip = normalize_ip(ip_str)
    if not norm_ip or is_loopback_ip(norm_ip):
        return False
    if is_ip_in_allowlist(norm_ip):
        return False
    with _DB_LOCK:
        conn = _db_conn()
        try:
            _cleanup_expired_bans(conn)
            row = conn.execute("SELECT 1 FROM banned_ips WHERE ip = ?", (norm_ip,)).fetchone()
            conn.commit()
            return row is not None
        finally:
            conn.close()


def get_active_ban(ip_str):
    norm_ip = normalize_ip(ip_str)
    if not norm_ip:
        return None
    with _DB_LOCK:
        conn = _db_conn()
        try:
            _cleanup_expired_bans(conn)
            row = conn.execute("SELECT * FROM banned_ips WHERE ip = ?", (norm_ip,)).fetchone()
            conn.commit()
            return dict(row) if row else None
        finally:
            conn.close()


def get_banned_ips():
    now = time.time()
    with _DB_LOCK:
        conn = _db_conn()
        try:
            _cleanup_expired_bans(conn)
            rows = conn.execute("SELECT * FROM banned_ips ORDER BY banned_at DESC").fetchall()
            conn.commit()
            result = []
            for r in rows:
                d = dict(r)
                d["remaining_seconds"] = int(d["expires_at"] - now) if d["expires_at"] else None
                result.append(d)
            return result
        finally:
            conn.close()


def ban_ip(ip_str, reason="Repeated failed logins", duration_minutes=60, source="manual", attempts=0, actor="system"):
    norm_ip = normalize_ip(ip_str)
    if not norm_ip:
        return False, "Invalid IP address."
    if is_loopback_ip(norm_ip):
        return False, "Refusing to ban loopback address."
    if is_ip_in_allowlist(norm_ip):
        return False, f"Cannot ban {norm_ip} because it is in the IP allowlist."

    try:
        dur_min = max(0, min(43200, int(duration_minutes)))
    except (TypeError, ValueError):
        dur_min = 60

    now = time.time()
    expires_at = None if dur_min == 0 else (now + dur_min * 60)
    settings = get_settings()
    csf_synced = False
    if settings.get("csf_ban_enabled"):
        csf_synced = _sync_csf_ban(norm_ip, dur_min * 60 if dur_min > 0 else 0, reason)

    with _DB_LOCK:
        conn = _db_conn()
        try:
            conn.execute(
                """
                INSERT INTO banned_ips (ip, reason, banned_at, expires_at, source, attempts, csf_synced)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    reason = excluded.reason,
                    banned_at = excluded.banned_at,
                    expires_at = excluded.expires_at,
                    source = excluded.source,
                    attempts = excluded.attempts,
                    csf_synced = excluded.csf_synced
                """,
                (norm_ip, str(reason or "")[:240], now, expires_at, source, int(attempts or 0), 1 if csf_synced else 0),
            )
            conn.commit()
        finally:
            conn.close()

    dur_label = "permanently" if dur_min == 0 else f"for {dur_min} min"
    ev = "auto_ban" if source == "auto" else "manual_ban"
    record_login_event(
        ev,
        actor,
        norm_ip,
        detail=f"Banned {dur_label}: {reason}" + (" (synced to CSF)" if csf_synced else ""),
    )
    return True, f"IP {norm_ip} banned {dur_label}." + (" Synced to CSF firewall." if csf_synced else "")


def unban_ip(ip_str, actor="admin", reason="Manual unban"):
    norm_ip = normalize_ip(ip_str)
    if not norm_ip:
        return False, "Invalid IP address."
    with _DB_LOCK:
        conn = _db_conn()
        try:
            cur = conn.execute("DELETE FROM banned_ips WHERE ip = ?", (norm_ip,))
            conn.commit()
            deleted = cur.rowcount
        finally:
            conn.close()

    _sync_csf_unban(norm_ip)
    if deleted:
        record_login_event("manual_unban", actor, norm_ip, detail=reason)
        return True, f"IP {norm_ip} has been unbanned."
    return False, f"IP {norm_ip} is not currently banned."


def check_access_before_login(ip_str):
    """Return (allowed, message, block_event_type) for incoming requests to /login or panel."""
    norm_ip = normalize_ip(ip_str) or "0.0.0.0"
    if is_ip_in_allowlist(norm_ip):
        return True, "", None

    ban = get_active_ban(norm_ip)
    if ban:
        if ban.get("expires_at"):
            mins_left = max(1, int((ban["expires_at"] - time.time()) / 60) + 1)
            msg = f"Your IP ({norm_ip}) is temporarily banned due to repeated failed logins. Try again in ~{mins_left} minute(s)."
        else:
            msg = f"Your IP ({norm_ip}) is permanently banned from accessing this control panel."
        return False, msg, "login_blocked_ban"

    settings = get_settings()
    if settings.get("admin_ip_allowlist_enabled") and settings.get("allowlist_scope") == "all_panel":
        entries = [r["entry"] for r in get_allowlist_entries()]
        if entries and not is_ip_in_allowlist(norm_ip, entries):
            return False, f"Access denied: IP {norm_ip} is not in the panel allowlist.", "login_blocked_allowlist"

    return True, "", None


def check_admin_ip_allowed(ip_str):
    """Return True if an admin session/login from `ip_str` is allowed by the IP allowlist."""
    settings = get_settings()
    if not settings.get("admin_ip_allowlist_enabled"):
        return True
    entries = [r["entry"] for r in get_allowlist_entries()]
    if not entries:
        return True
    return is_ip_in_allowlist(ip_str, entries)


def handle_failed_login(username, ip_str, user_agent=""):
    """Log failed login and auto-ban if threshold within window is exceeded."""
    norm_ip = normalize_ip(ip_str) or "0.0.0.0"
    record_login_event("login_failed", username, norm_ip, user_agent=user_agent, detail="Invalid credentials")

    settings = get_settings()
    if not settings.get("brute_force_enabled"):
        return False, None
    if is_loopback_ip(norm_ip) or is_ip_in_allowlist(norm_ip):
        return False, None

    window_sec = max(1, int(settings.get("window_minutes", 15))) * 60
    max_attempts = max(2, int(settings.get("max_attempts", 5)))
    since_ts = time.time() - window_sec

    with _DB_LOCK:
        conn = _db_conn()
        try:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM login_audit
                WHERE ip = ? AND event_type = 'login_failed' AND timestamp >= ?
                """,
                (norm_ip, since_ts),
            ).fetchone()
            recent_fails = int(row["cnt"]) if row else 0
        finally:
            conn.close()

    if recent_fails >= max_attempts:
        dur = int(settings.get("ban_duration_minutes", 60))
        ok, msg = ban_ip(
            norm_ip,
            reason=f"{recent_fails} failed login attempts in {settings.get('window_minutes', 15)}m",
            duration_minutes=dur,
            source="auto",
            attempts=recent_fails,
            actor=username or "unknown",
        )
        return ok, msg
    return False, None


def handle_successful_login(username, ip_str, role, user_agent=""):
    """Log successful login and optionally add temporary CSF allow entry."""
    norm_ip = normalize_ip(ip_str) or "0.0.0.0"
    record_login_event("login_success", username, norm_ip, user_agent=user_agent, role=role, detail="Authenticated")
    settings = get_settings()
    if settings.get("auto_whitelist_on_login") and not is_loopback_ip(norm_ip):
        _sync_csf_temp_allow(norm_ip, username, ttl_seconds=3600)


def get_audit_logs(limit=200, event_filter="", search=""):
    limit = max(10, min(1000, int(limit or 200)))
    clauses = []
    params = []
    if event_filter and event_filter != "all":
        clauses.append("event_type = ?")
        params.append(event_filter)
    if search:
        like = f"%{search.strip()}%"
        clauses.append("(username LIKE ? OR ip LIKE ? OR detail LIKE ?)")
        params.extend([like, like, like])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM login_audit {where} ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    with _DB_LOCK:
        conn = _db_conn()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def clear_audit_logs(older_than_days=None):
    with _DB_LOCK:
        conn = _db_conn()
        try:
            if older_than_days is None:
                cur = conn.execute("DELETE FROM login_audit")
            else:
                cutoff = time.time() - (max(1, int(older_than_days)) * 86400)
                cur = conn.execute("DELETE FROM login_audit WHERE timestamp < ?", (cutoff,))
            conn.commit()
            removed = cur.rowcount
        finally:
            conn.close()
    return True, f"Cleared {removed} audit log entry(ies)."


def get_security_summary():
    since_24h = time.time() - 86400
    with _DB_LOCK:
        conn = _db_conn()
        try:
            _cleanup_expired_bans(conn)
            ok_24h = conn.execute(
                "SELECT COUNT(*) AS c FROM login_audit WHERE event_type = 'login_success' AND timestamp >= ?",
                (since_24h,),
            ).fetchone()["c"]
            fail_24h = conn.execute(
                "SELECT COUNT(*) AS c FROM login_audit WHERE event_type = 'login_failed' AND timestamp >= ?",
                (since_24h,),
            ).fetchone()["c"]
            blocked_24h = conn.execute(
                "SELECT COUNT(*) AS c FROM login_audit WHERE event_type IN ('login_blocked_ban', 'login_blocked_allowlist') AND timestamp >= ?",
                (since_24h,),
            ).fetchone()["c"]
            active_bans = conn.execute("SELECT COUNT(*) AS c FROM banned_ips").fetchone()["c"]
            allowlist_cnt = conn.execute("SELECT COUNT(*) AS c FROM ip_allowlist").fetchone()["c"]
            conn.commit()
        finally:
            conn.close()

    return {
        "success_24h": int(ok_24h),
        "failed_24h": int(fail_24h),
        "blocked_24h": int(blocked_24h),
        "active_bans": int(active_bans),
        "allowlist_count": int(allowlist_cnt),
        "csf_installed": _csf_available(),
        "fail2ban_log_path": _FAIL2BAN_LOG_FILE,
    }


_FAIL2BAN_FILTER_PATH = "/etc/fail2ban/filter.d/lite-cpanel.conf"
_FAIL2BAN_JAIL_PATH = "/etc/fail2ban/jail.d/lite-cpanel.local"
_FAIL2BAN_ACTION_PATH = "/etc/fail2ban/action.d/lite-cpanel-csf.conf"


def get_fail2ban_snippets():
    """Return Fail2ban filter, jail, and optional CSF whole-IP ban action synced to current settings."""
    settings = get_settings()
    use_csf = _csf_available()
    max_retry = max(1, int(settings.get("max_attempts") or 5))
    find_time = max(60, int(settings.get("window_minutes") or 15) * 60)
    ban_mins = int(settings.get("ban_duration_minutes") or 0)
    ban_time = -1 if ban_mins == 0 else max(60, ban_mins * 60)

    filter_conf = (
        "[Definition]\n"
        "failregex = ^.*lite-cpanel-auth: event=login_failed user=.* rhost=<HOST>(?:\\s|$)\n"
        "ignoreregex =\n"
    )
    action_conf = ""
    if use_csf:
        csf_bin = shutil.which("csf") or "/usr/sbin/csf"
        if ban_time == -1:
            ban_cmd = f'{csf_bin} -d <ip> "Fail2ban: lite-cpanel"'
            unban_cmd = f"{csf_bin} -dr <ip>"
        else:
            ban_cmd = f'{csf_bin} -td <ip> {ban_time} "Fail2ban: lite-cpanel"'
            unban_cmd = f"{csf_bin} -tr <ip>"
        action_conf = (
            "[Definition]\n"
            "actionstart =\n"
            "actionstop =\n"
            "actioncheck =\n"
            f"actionban = {ban_cmd}\n"
            f"actionunban = {unban_cmd}\n"
        )
        jail_conf = (
            "[lite-cpanel]\n"
            "enabled = true\n"
            "filter = lite-cpanel\n"
            f"logpath = {_FAIL2BAN_LOG_FILE}\n"
            f"maxretry = {max_retry}\n"
            f"findtime = {find_time}\n"
            f"bantime = {ban_time}\n"
            "banaction = lite-cpanel-csf\n"
        )
        ban_mode = "csf_allports"
    else:
        jail_conf = (
            "[lite-cpanel]\n"
            "enabled = true\n"
            "filter = lite-cpanel\n"
            f"logpath = {_FAIL2BAN_LOG_FILE}\n"
            f"maxretry = {max_retry}\n"
            f"findtime = {find_time}\n"
            f"bantime = {ban_time}\n"
            "banaction = iptables-allports\n"
        )
        ban_mode = "iptables_allports"
    return {
        "filter_conf": filter_conf,
        "jail_conf": jail_conf,
        "action_conf": action_conf,
        "ban_mode": ban_mode,
        "use_csf": use_csf,
        "log_path": _FAIL2BAN_LOG_FILE,
        "filter_path": _FAIL2BAN_FILTER_PATH,
        "jail_path": _FAIL2BAN_JAIL_PATH,
        "action_path": _FAIL2BAN_ACTION_PATH,
    }


def get_fail2ban_status():
    """Inspect whether Fail2ban is installed, running, and configured with the lite-cpanel jail."""
    installed = bool(shutil.which("fail2ban-client"))
    configured = os.path.isfile(_FAIL2BAN_FILTER_PATH) and os.path.isfile(_FAIL2BAN_JAIL_PATH)
    service_active = False
    jail_active = False
    banned_count = 0

    if installed and os.geteuid() == 0:
        try:
            p = subprocess.run(
                ["systemctl", "is-active", "--quiet", "fail2ban"],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=5,
            )
            service_active = (p.returncode == 0)
        except Exception:
            service_active = False

        if service_active:
            try:
                jp = subprocess.run(
                    ["fail2ban-client", "status", "lite-cpanel"],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    timeout=5,
                )
                if jp.returncode == 0:
                    jail_active = True
                    m = re.search(r"Currently banned:\s*(\d+)", jp.stdout or "")
                    if m:
                        banned_count = int(m.group(1))
            except Exception:
                jail_active = False

    return {
        "installed": installed,
        "service_active": service_active,
        "configured": configured,
        "jail_active": jail_active,
        "banned_count": banned_count,
        "filter_path": _FAIL2BAN_FILTER_PATH,
        "jail_path": _FAIL2BAN_JAIL_PATH,
        "log_path": _FAIL2BAN_LOG_FILE,
    }


def apply_fail2ban_integration():
    """One-click install (if needed), write filter/jail configs, enable auth log, and reload Fail2ban."""
    if os.geteuid() != 0:
        return False, "Root privileges are required to configure Fail2ban."

    steps = []
    # 1. Install fail2ban if missing
    if not shutil.which("fail2ban-client"):
        if not shutil.which("apt-get"):
            return False, "Fail2ban is not installed and apt-get is unavailable."
        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        try:
            subprocess.run(
                ["apt-get", "update", "-qq"],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                env=env,
                timeout=120,
            )
            inst = subprocess.run(
                ["apt-get", "install", "-y", "fail2ban"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                env=env,
                timeout=240,
            )
            if inst.returncode != 0 or not shutil.which("fail2ban-client"):
                err = (inst.stderr or inst.stdout or "apt-get install fail2ban failed").strip()[:220]
                return False, f"Failed to install Fail2ban: {err}"
            steps.append("Installed fail2ban")
        except Exception as e:
            return False, f"Failed to install Fail2ban: {e}"

    # 2. Ensure auth log file exists and logging toggle is enabled
    try:
        os.makedirs(os.path.dirname(_FAIL2BAN_LOG_FILE), exist_ok=True)
        if not os.path.exists(_FAIL2BAN_LOG_FILE):
            with open(_FAIL2BAN_LOG_FILE, "a", encoding="utf-8"):
                pass
        os.chmod(_FAIL2BAN_LOG_FILE, 0o640)
    except OSError as e:
        return False, f"Could not prepare {_FAIL2BAN_LOG_FILE}: {e}"

    save_settings({"fail2ban_log_enabled": True})

    # 3. Write filter, optional CSF whole-IP action, & jail configs
    snippets = get_fail2ban_snippets()
    try:
        os.makedirs(os.path.dirname(_FAIL2BAN_FILTER_PATH), exist_ok=True)
        os.makedirs(os.path.dirname(_FAIL2BAN_JAIL_PATH), exist_ok=True)
        with open(_FAIL2BAN_FILTER_PATH, "w", encoding="utf-8") as f:
            f.write(snippets["filter_conf"])
        os.chmod(_FAIL2BAN_FILTER_PATH, 0o644)
        if snippets.get("use_csf") and snippets.get("action_conf"):
            os.makedirs(os.path.dirname(_FAIL2BAN_ACTION_PATH), exist_ok=True)
            with open(_FAIL2BAN_ACTION_PATH, "w", encoding="utf-8") as f:
                f.write(snippets["action_conf"])
            os.chmod(_FAIL2BAN_ACTION_PATH, 0o644)
            steps.append("Wrote CSF full-IP ban action")
        elif os.path.isfile(_FAIL2BAN_ACTION_PATH):
            os.remove(_FAIL2BAN_ACTION_PATH)
        with open(_FAIL2BAN_JAIL_PATH, "w", encoding="utf-8") as f:
            f.write(snippets["jail_conf"])
        os.chmod(_FAIL2BAN_JAIL_PATH, 0o644)
        steps.append("Wrote lite-cpanel filter & jail")
    except OSError as e:
        return False, f"Failed to write Fail2ban config files: {e}"

    # 4. Enable/start/reload fail2ban and verify jail status
    try:
        subprocess.run(
            ["systemctl", "enable", "--now", "fail2ban"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=20,
        )
        rl = subprocess.run(
            ["fail2ban-client", "reload"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=20,
        )
        if rl.returncode != 0:
            subprocess.run(
                ["systemctl", "restart", "fail2ban"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=20,
            )
        st = subprocess.run(
            ["fail2ban-client", "status", "lite-cpanel"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=10,
        )
        if st.returncode != 0:
            err = (st.stderr or st.stdout or rl.stderr or rl.stdout or "jail not active").strip()[:220]
            return False, f"Configs written, but Fail2ban jail failed to activate: {err}"
        steps.append("Reloaded Fail2ban (lite-cpanel jail active)")
    except Exception as e:
        return False, f"Configs written, but failed to reload Fail2ban: {e}"

    return True, " / ".join(steps)


def remove_fail2ban_integration():
    """Remove lite-cpanel Fail2ban filter & jail configs and reload Fail2ban if running."""
    if os.geteuid() != 0:
        return False, "Root privileges are required to modify Fail2ban."
    removed = []
    for p in (_FAIL2BAN_JAIL_PATH, _FAIL2BAN_FILTER_PATH, _FAIL2BAN_ACTION_PATH):
        if os.path.isfile(p):
            try:
                os.remove(p)
                removed.append(os.path.basename(p))
            except OSError as e:
                return False, f"Failed to remove {p}: {e}"
    if shutil.which("fail2ban-client"):
        try:
            subprocess.run(
                ["fail2ban-client", "reload"],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
        except Exception:
            pass
    if removed:
        return True, f"Removed Fail2ban config ({', '.join(removed)}) and reloaded Fail2ban."
    return True, "No lite-cpanel Fail2ban config files were present."
