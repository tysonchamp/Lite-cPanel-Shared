"""User account, filesystem, process, and kernel isolation management for Lite-cPanel."""

import glob
import grp
import json
import logging
import os
import pwd
import re
import shlex
import shutil
import sqlite3
import subprocess

from hosting_mgr import DB_PATH, get_user_data, get_user_plan_limits, get_users
from user_cleanup_mgr import is_valid_target_username

SYSCTL_HARDENING_FILE = "/etc/sysctl.d/99-lite-cpanel-hardening.conf"
PROCVIEW_GROUP = "procview"
FSTAB_PATH = "/etc/fstab"
PHP_ISOLATION_CONF_DIR = "/etc/lite-cpanel/php-fpm"
PHP_RUN_DIR = "/run/lite-php"
NEXTJS_RUN_DIR = "/run/lite-nextjs"
SYSTEMD_UNIT_DIR = "/etc/systemd/system"
APPARMOR_DIR = "/etc/apparmor.d"
ISOLATION_BACKUPS_DIR = "/var/lib/lite-cpanel/isolation_backups"
SYSTEM_NODE_DIR = "/usr/local/lite-node"

SYSCTL_SETTINGS = {
    "fs.protected_symlinks": "1",
    "fs.protected_hardlinks": "1",
    "fs.protected_fifos": "2",
    "fs.protected_regular": "2",
    "kernel.kptr_restrict": "2",
    "kernel.dmesg_restrict": "1",
    "kernel.yama.ptrace_scope": "1",
    "kernel.unprivileged_bpf_disabled": "1",
    "kernel.perf_event_paranoid": "3",
    "kernel.apparmor_restrict_unprivileged_userns": "1",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.default.rp_filter": "1",
}

DEFAULT_SAFE_DISABLE_FUNCTIONS = "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl"


def _db_conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    _ensure_isolation_tables(conn)
    return conn


def _ensure_isolation_tables(conn):
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS user_isolation (
            username TEXT PRIMARY KEY,
            isolated INTEGER DEFAULT 0,
            strict_php INTEGER DEFAULT 0,
            mode TEXT DEFAULT 'systemd',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS isolation_settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS user_cron_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            schedule TEXT NOT NULL,
            calendar_spec TEXT NOT NULL,
            command TEXT NOT NULL,
            unit_base TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS php_slowlog_settings (
            username TEXT PRIMARY KEY,
            enabled INTEGER DEFAULT 0,
            timeout_seconds INTEGER DEFAULT 2,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.commit()


def get_isolation_settings():
    """Return global user isolation configuration flags."""
    conn = _db_conn()
    rows = conn.execute("SELECT key, value FROM isolation_settings").fetchall()
    conn.close()
    raw = {r["key"]: r["value"] for r in rows}
    return {
        "auto_isolate_new_users": raw.get("auto_isolate_new_users", "0") == "1",
        "default_strict_php": raw.get("default_strict_php", "0") == "1",
    }


def save_isolation_settings(auto_isolate_new_users=False, default_strict_php=False):
    """Persist global user isolation configuration flags."""
    conn = _db_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT OR REPLACE INTO isolation_settings (key, value) VALUES (?, ?)",
        ("auto_isolate_new_users", "1" if auto_isolate_new_users else "0"),
    )
    cur.execute(
        "INSERT OR REPLACE INTO isolation_settings (key, value) VALUES (?, ?)",
        ("default_strict_php", "1" if default_strict_php else "0"),
    )
    conn.commit()
    conn.close()
    return True, "Isolation settings saved."


def is_user_isolated(username):
    """Return True if username is currently marked isolated in hosting.db."""
    if not username:
        return False
    conn = _db_conn()
    row = conn.execute(
        "SELECT isolated FROM user_isolation WHERE username = ?",
        (username,),
    ).fetchone()
    conn.close()
    return bool(row and row["isolated"])


def get_user_isolation_record(username):
    """Return isolation status dict for username."""
    conn = _db_conn()
    row = conn.execute(
        "SELECT * FROM user_isolation WHERE username = ?",
        (username,),
    ).fetchone()
    conn.close()
    if row:
        return dict(row)
    return {"username": username, "isolated": 0, "strict_php": 0, "mode": "legacy"}


def set_user_isolation_record(username, isolated, strict_php=False, mode="systemd"):
    """Insert or update a user's isolation state."""
    conn = _db_conn()
    conn.execute(
        """
        INSERT INTO user_isolation (username, isolated, strict_php, mode, updated_at)
        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(username) DO UPDATE SET
            isolated = excluded.isolated,
            strict_php = excluded.strict_php,
            mode = excluded.mode,
            updated_at = CURRENT_TIMESTAMP
        """,
        (username, 1 if isolated else 0, 1 if strict_php else 0, mode),
    )
    conn.commit()
    conn.close()


def get_user_php_slowlog_settings(username):
    """Return per-user PHP-FPM slowlog settings from hosting.db."""
    if not username:
        return {"enabled": False, "timeout_seconds": 2}
    conn = _db_conn()
    row = conn.execute(
        "SELECT enabled, timeout_seconds FROM php_slowlog_settings WHERE username = ?",
        (username,),
    ).fetchone()
    conn.close()
    if row:
        timeout = row["timeout_seconds"] if row["timeout_seconds"] is not None else 2
        return {
            "enabled": bool(row["enabled"]),
            "timeout_seconds": max(1, min(60, int(timeout))),
        }
    return {"enabled": False, "timeout_seconds": 2}


def _ensure_slowlog_runtime_ready():
    """Ensure ptrace_scope=1 and AppArmor self-trace rule so isolated FPM masters can log worker slowtraces."""
    warnings = []
    try:
        cur_val = None
        proc_ptrace = "/proc/sys/kernel/yama/ptrace_scope"
        if os.path.exists(proc_ptrace):
            with open(proc_ptrace, "r") as f:
                cur_val = f.read().strip()
        if cur_val and cur_val not in ("0", "1"):
            res = subprocess.run(["sysctl", "-w", "kernel.yama.ptrace_scope=1"], capture_output=True, text=True)
            if res.returncode != 0:
                warnings.append(f"Could not set kernel.yama.ptrace_scope=1: {(res.stderr or res.stdout).strip()}")
        if os.path.exists(SYSCTL_HARDENING_FILE):
            with open(SYSCTL_HARDENING_FILE, "r") as f:
                txt = f.read()
            new_txt = re.sub(r"^kernel\.yama\.ptrace_scope\s*=.*$", "kernel.yama.ptrace_scope = 1", txt, flags=re.M)
            if new_txt != txt:
                with open(SYSCTL_HARDENING_FILE, "w") as f:
                    f.write(new_txt)
    except Exception as exc:
        warnings.append(f"ptrace_scope update warning: {exc}")

    aa_php = os.path.join(APPARMOR_DIR, "lite-cpanel-user-php")
    if os.path.exists(aa_php):
        try:
            with open(aa_php, "r") as f:
                aa_txt = f.read()
            if "deny ptrace," in aa_txt:
                ok_aa, msg_aa = install_apparmor_profiles()
                if not ok_aa:
                    warnings.append(msg_aa)
        except Exception as exc:
            warnings.append(f"AppArmor slowlog rule warning: {exc}")

    return warnings


def get_user_php_versions_in_use(username):
    """Return sorted list of PHP versions configured or used by username's domains."""
    versions = set()
    if not is_valid_target_username(username):
        return []
    for conf in glob.glob(os.path.join(PHP_ISOLATION_CONF_DIR, "*", f"{username}.conf")):
        ver = os.path.basename(os.path.dirname(conf))
        if re.fullmatch(r"\d+\.\d+", ver):
            versions.add(ver)

    udata = get_user_data(username)
    if udata:
        try:
            from php_mgr import get_default_php_version, get_php_domains
            default_php = get_default_php_version()
            php_domain_map = {d["domain"]: d for d in get_php_domains("admin", None)}
            for domain in _get_user_all_domains(username, udata):
                info = php_domain_map.get(domain)
                if info:
                    ver = info.get("php_version") or default_php
                    if ver and ver != "Unknown" and re.fullmatch(r"\d+\.\d+", str(ver)):
                        versions.add(str(ver))
        except Exception:
            pass
    return sorted(versions)


def _resolve_user_slowlog_path(username, php_version):
    """Return validated slowlog path inside /home/{username}/tmp or raise ValueError."""
    if not is_valid_target_username(username):
        raise ValueError("Invalid username.")
    if not re.fullmatch(r"\d+\.\d+", str(php_version or "")):
        raise ValueError("Invalid PHP version.")
    tmp_dir = os.path.abspath(f"/home/{username}/tmp")
    target = os.path.abspath(os.path.join(tmp_dir, f"php{php_version}-fpm-slow.log"))
    if os.path.commonpath([tmp_dir, target]) != tmp_dir:
        raise ValueError("Invalid slowlog path.")
    if os.path.islink(target):
        raise ValueError("Refusing to access symlinked slowlog file.")
    return target


def list_user_slowlog_files(username):
    """Return per-version isolated PHP-FPM slowlog file metadata for username."""
    if not is_valid_target_username(username):
        return []
    versions = get_user_php_versions_in_use(username)
    for fp in glob.glob(f"/home/{username}/tmp/php*-fpm-slow.log"):
        m = re.search(r"php(\d+\.\d+)-fpm-slow\.log$", fp)
        if m:
            versions.append(m.group(1))
    items = []
    for ver in sorted(set(versions)):
        try:
            path = _resolve_user_slowlog_path(username, ver)
        except ValueError:
            continue
        exists = os.path.isfile(path)
        size_kb = round(os.path.getsize(path) / 1024.0, 1) if exists else 0.0
        svc_name = get_user_php_service_name(username, ver)
        installed = bool(_find_php_fpm_binary(ver))
        svc_active = False
        if installed and shutil.which("systemctl"):
            r = subprocess.run(["systemctl", "is-active", svc_name], capture_output=True, text=True)
            svc_active = (r.returncode == 0 and r.stdout.strip() == "active")
        items.append({
            "version": ver,
            "path": path,
            "exists": exists,
            "size_kb": size_kb,
            "installed": installed,
            "service_name": svc_name,
            "service_active": svc_active,
        })
    return items


def set_user_php_slowlog(username, enabled, timeout_seconds=2):
    """Persist and apply per-user PHP-FPM slowlog settings on isolated pools."""
    if not is_valid_target_username(username):
        return False, "Invalid username."
    udata = get_user_data(username)
    if not udata:
        return False, f"User '{username}' does not exist."

    try:
        timeout_val = int(timeout_seconds)
    except (TypeError, ValueError):
        return False, "Slow log threshold must be an integer number of seconds (1-60)."
    if timeout_val < 1 or timeout_val > 60:
        return False, "Slow log threshold must be between 1 and 60 seconds."

    if not is_user_isolated(username):
        return False, (
            f"Account '{username}' is not using Isolated PHP-FPM pools yet. "
            "Enable User Isolation for this account first so slow logs are isolated per user."
        )

    conn = _db_conn()
    conn.execute(
        """
        INSERT INTO php_slowlog_settings (username, enabled, timeout_seconds, updated_at)
        VALUES (?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(username) DO UPDATE SET
            enabled = excluded.enabled,
            timeout_seconds = excluded.timeout_seconds,
            updated_at = CURRENT_TIMESTAMP
        """,
        (username, 1 if enabled else 0, timeout_val),
    )
    conn.commit()
    conn.close()

    warnings = []
    if enabled:
        warnings.extend(_ensure_slowlog_runtime_ready())

    rec = get_user_isolation_record(username)
    strict_php = bool(rec.get("strict_php"))
    plan_limits = get_user_plan_limits(username)
    versions = get_user_php_versions_in_use(username)

    reloaded = 0
    errors = []
    for ver in versions:
        if not _find_php_fpm_binary(ver):
            warnings.append(f"PHP {ver} skipped (not installed on this server)")
            continue
        ok, msg = provision_user_php_fpm(username, ver, strict_php=strict_php, plan_limits=plan_limits)
        if ok:
            reloaded += 1
        else:
            errors.append(f"PHP {ver}: {msg}")

    if errors and reloaded == 0:
        return False, f"Saved setting, but failed to apply on pool(s): {'; '.join(errors)}"
    if errors:
        warnings.extend(errors)

    state_lbl = f"enabled ({timeout_val}s threshold)" if enabled else "disabled"
    warn_suffix = f" Warnings: {'; '.join(warnings)}" if warnings else ""
    if reloaded == 0:
        return True, f"Slow log {state_lbl} for '{username}'. (No active PHP-FPM pools found yet; will apply automatically when a PHP domain is active.){warn_suffix}"
    return True, f"Slow log {state_lbl} for '{username}' across {reloaded} isolated PHP-FPM pool(s).{warn_suffix}"


def read_user_slowlog(username, php_version, max_lines=250):
    """Return (ok, content, path) for an isolated user's PHP-FPM slowlog."""
    try:
        path = _resolve_user_slowlog_path(username, php_version)
    except ValueError as exc:
        return False, str(exc), ""
    if not os.path.isfile(path):
        return True, "(Slow log file does not exist yet — no slow requests recorded since enabling.)", path
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        content = "".join(lines[-max_lines:])
        return True, content or "(Slow log file is empty.)", path
    except OSError as exc:
        return False, f"Unable to read slow log: {exc}", path


def clear_user_slowlog(username, php_version):
    """Truncate an isolated user's PHP-FPM slowlog file safely."""
    try:
        path = _resolve_user_slowlog_path(username, php_version)
    except ValueError as exc:
        return False, str(exc)
    if not os.path.exists(path):
        return True, f"Slow log for PHP {php_version} is already empty."
    try:
        with open(path, "w", encoding="utf-8"):
            pass
        return True, f"Cleared PHP {php_version} slow log for '{username}'."
    except OSError as exc:
        return False, f"Failed to clear slow log: {exc}"


def _safe_service_token(value):
    return re.sub(r"[^a-zA-Z0-9._-]", "_", str(value or ""))


def get_user_php_socket_path(username, version):
    """Return the isolated PHP-FPM Unix socket path for (username, version)."""
    return f"{PHP_RUN_DIR}/{username}/php{version}-fpm.sock"


def get_user_php_service_name(username, version):
    """Return the systemd unit name for (username, version) PHP-FPM."""
    return f"lite-php-fpm-{version}-{_safe_service_token(username)}.service"


def reload_all_user_php_fpm(version=None, restart=False):
    """Reload or restart all active isolated user PHP-FPM services (optionally for one PHP version)."""
    if not shutil.which("systemctl"):
        return 0
    if version is not None and not re.fullmatch(r"\d+\.\d+", str(version)):
        return 0

    pattern = f"lite-php-fpm-{version}-*.service" if version else "lite-php-fpm-*-*.service"
    unit_paths = sorted(glob.glob(os.path.join(SYSTEMD_UNIT_DIR, pattern)))
    action = "restart" if restart else "reload-or-restart"
    refreshed = 0
    for unit_path in unit_paths:
        svc = os.path.basename(unit_path)
        st = subprocess.run(
            ["systemctl", "is-active", svc],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if st.stdout.strip() != "active":
            continue
        res = subprocess.run(
            ["systemctl", action, svc],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0:
            refreshed += 1
        elif not restart:
            res2 = subprocess.run(
                ["systemctl", "restart", svc],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                check=False,
            )
            if res2.returncode == 0:
                refreshed += 1
    return refreshed


def get_user_php_fpm_services(username):
    """Return isolated `lite-php-fpm-<ver>-<user>.service` units and live statuses for `username`."""
    if not is_valid_target_username(username):
        return []
    token = _safe_service_token(username)
    pattern = f"lite-php-fpm-*-{token}.service"
    unit_re = re.compile(rf"^lite-php-fpm-(\d+\.\d+)-{re.escape(token)}\.service$")
    services = []
    has_systemctl = bool(shutil.which("systemctl"))
    for unit_path in sorted(glob.glob(os.path.join(SYSTEMD_UNIT_DIR, pattern))):
        svc = os.path.basename(unit_path)
        m = unit_re.match(svc)
        if not m:
            continue
        ver = m.group(1)
        status = "unknown"
        if has_systemctl:
            st = subprocess.run(
                ["systemctl", "is-active", svc],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                check=False,
            )
            raw_st = (st.stdout or "").strip()
            status = raw_st if raw_st in ("active", "inactive", "failed", "activating", "deactivating") else "inactive"
        services.append({
            "service": svc,
            "version": ver,
            "status": status,
        })
    return services


def restart_user_php_fpm_service(username, version=None):
    """Restart one or all isolated `lite-php-fpm-<ver>-<user>.service` units for `username`."""
    if not is_valid_target_username(username):
        return False, "Invalid username."
    if version is not None and not re.fullmatch(r"\d+\.\d+", str(version)):
        return False, f"Invalid PHP version: {version}"
    if not shutil.which("systemctl"):
        return False, "systemctl is not available on this host."

    if version:
        target_units = [get_user_php_service_name(username, str(version))]
        missing = [u for u in target_units if not os.path.exists(os.path.join(SYSTEMD_UNIT_DIR, u))]
        if missing:
            return False, f"Isolated PHP-FPM service not found: {missing[0]}"
    else:
        target_units = [s["service"] for s in get_user_php_fpm_services(username)]
        if not target_units:
            return False, f"No isolated lite-php-fpm services found for '{username}'."

    restarted = []
    errors = []
    for svc in target_units:
        res = subprocess.run(
            ["systemctl", "restart", svc],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
            timeout=30,
        )
        if res.returncode == 0:
            restarted.append(svc)
        else:
            errors.append(f"{svc}: {(res.stderr or res.stdout or f'exit {res.returncode}').strip()}")

    if errors and not restarted:
        return False, f"Failed to restart PHP-FPM service(s): {'; '.join(errors)}"
    if errors:
        return False, f"Restarted {', '.join(restarted)}, but errors occurred: {'; '.join(errors)}"
    return True, f"Restarted {', '.join(restarted)} successfully."


def get_user_nextjs_service_name(domain):
    """Return the systemd unit name for a sandboxed Next.js domain."""
    return f"lite-nextjs-{_safe_service_token(domain)}.service"


def _find_php_fpm_binary(version):
    for candidate in (f"/usr/sbin/php-fpm{version}", f"/usr/bin/php-fpm{version}"):
        if os.path.exists(candidate):
            return candidate
    return shutil.which(f"php-fpm{version}")


def find_system_node_binary():
    """Return a Node.js binary path outside /root/.nvm if available."""
    for candidate in (
        f"{SYSTEM_NODE_DIR}/bin/node",
        "/usr/local/bin/node",
        "/usr/bin/node",
    ):
        if os.path.exists(candidate) and not os.path.realpath(candidate).startswith("/root/"):
            return candidate
    which_node = shutil.which("node")
    if which_node and not os.path.realpath(which_node).startswith("/root/"):
        return which_node
    return None


def ensure_system_node_runtime():
    """Expose a world-readable Node.js runtime outside /root if only /root/.nvm exists."""
    existing = find_system_node_binary()
    if existing:
        return True, existing

    nvm_bins = sorted(glob.glob("/root/.nvm/versions/node/*/bin/node"), reverse=True)
    if not nvm_bins:
        return False, "Node.js is not installed."

    nvm_root = os.path.dirname(os.path.dirname(nvm_bins[0]))
    try:
        if os.path.exists(SYSTEM_NODE_DIR):
            shutil.rmtree(SYSTEM_NODE_DIR)
        shutil.copytree(nvm_root, SYSTEM_NODE_DIR, symlinks=True)
        subprocess.run(["chmod", "-R", "a+rX", SYSTEM_NODE_DIR], capture_output=True, check=False)
        for tool in ("node", "npm", "npx"):
            src = os.path.join(SYSTEM_NODE_DIR, "bin", tool)
            dst = f"/usr/local/bin/{tool}"
            if os.path.exists(src):
                if os.path.islink(dst) or os.path.exists(dst):
                    try:
                        os.remove(dst)
                    except OSError:
                        pass
                os.symlink(src, dst)
        return True, f"{SYSTEM_NODE_DIR}/bin/node"
    except Exception as exc:
        return False, f"Failed to expose system Node.js runtime: {exc}"


def apply_kernel_hardening():
    """Write sysctl hardening config, configure /proc hidepid=2, and apply live."""
    messages = []
    ok_all = True

    # 1. Sysctl hardening
    try:
        os.makedirs(os.path.dirname(SYSCTL_HARDENING_FILE), exist_ok=True)
        lines = ["# Managed by Lite-cPanel User Isolation"]
        for k, v in SYSCTL_SETTINGS.items():
            lines.append(f"{k} = {v}")
        with open(SYSCTL_HARDENING_FILE, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(SYSCTL_HARDENING_FILE, 0o644)

        res = subprocess.run(["sysctl", "-p", SYSCTL_HARDENING_FILE], capture_output=True, text=True)
        if res.returncode == 0:
            messages.append("Applied kernel sysctl hardening.")
        else:
            # Apply individual keys so unsupported container keys do not block valid ones
            applied = 0
            for k, v in SYSCTL_SETTINGS.items():
                r = subprocess.run(["sysctl", "-w", f"{k}={v}"], capture_output=True, text=True)
                if r.returncode == 0:
                    applied += 1
            messages.append(f"Applied {applied}/{len(SYSCTL_SETTINGS)} sysctl hardening keys.")
    except Exception as exc:
        ok_all = False
        messages.append(f"Sysctl hardening error: {exc}")

    # 2. procview group + /proc hidepid=2
    try:
        subprocess.run(["groupadd", "-f", PROCVIEW_GROUP], capture_output=True, check=False)
        if os.path.exists(FSTAB_PATH):
            with open(FSTAB_PATH, "r") as f:
                fstab_lines = f.read().splitlines()
            has_proc = any(
                line.strip() and not line.strip().startswith("#") and line.split()[1] == "/proc"
                for line in fstab_lines
                if len(line.split()) >= 2
            )
            if not has_proc:
                fstab_lines.append(f"proc /proc proc defaults,hidepid=2,gid={PROCVIEW_GROUP} 0 0")
                with open(FSTAB_PATH, "w") as f:
                    f.write("\n".join(fstab_lines) + "\n")
        remount = subprocess.run(
            ["mount", "-o", f"remount,hidepid=2,gid={PROCVIEW_GROUP}", "/proc"],
            capture_output=True,
            text=True,
        )
        if remount.returncode == 0:
            messages.append("/proc mounted with hidepid=2.")
        else:
            messages.append(f"/proc remount skipped ({(remount.stderr or 'restricted').strip()}).")
    except Exception as exc:
        messages.append(f"/proc hidepid setup warning: {exc}")

    return ok_all, " ".join(messages)


def install_apparmor_profiles():
    """Write and load AppArmor profiles for isolated user PHP-FPM and Node runtimes."""
    parser = shutil.which("apparmor_parser")
    if not os.path.isdir(APPARMOR_DIR) or not parser:
        return False, "AppArmor is not installed on this system."

    profiles = {
        "lite-cpanel-user-php": """#include <tunables/global>

profile lite-cpanel-user-php flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>
  #include <abstractions/nameservice>
  #include <abstractions/openssl>
  #include <abstractions/php>

  network inet stream,
  network inet dgram,
  network inet6 stream,
  network inet6 dgram,
  network unix stream,
  network unix dgram,
  network netlink raw,
  network netlink dgram,
  deny network inet raw,
  deny network inet6 raw,
  deny network packet,
  ptrace peer=lite-cpanel-user-php,

  /home/** rwk,
  /tmp/** rwk,
  /run/lite-php/** rwk,
  /usr/sbin/php-fpm* mr,
  /usr/bin/php* mr,
  /usr/share/php/** r,
  /usr/share/zoneinfo/** r,
  /etc/php/** r,
  /etc/lite-cpanel/php-fpm/** r,

  deny /etc/shadow r,
  deny /etc/gshadow r,
  deny /root/** rwkx,
  deny /var/lib/lite-cpanel/** rwkx,
  deny /etc/mysql/** rwkx,
  deny /etc/letsencrypt/** rwkx,
}
""",
        "lite-cpanel-user-node": """#include <tunables/global>

profile lite-cpanel-user-node flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>
  #include <abstractions/nameservice>
  #include <abstractions/openssl>

  network inet stream,
  network inet dgram,
  network inet6 stream,
  network inet6 dgram,
  network unix stream,
  network unix dgram,
  network netlink raw,
  network netlink dgram,
  deny network inet raw,
  deny network inet6 raw,
  deny network packet,
  ptrace peer=lite-cpanel-user-php,

  /home/** mrwkix,
  /tmp/** mrwk,
  /run/lite-nextjs/** rwk,
  /bin/sh rix,
  /bin/dash rix,
  /bin/bash rix,
  /usr/bin/env rix,
  /usr/bin/node* mrix,
  /usr/bin/npm rix,
  /usr/local/bin/node* mrix,
  /usr/local/bin/npm rix,
  /usr/local/lite-node/** mrix,
  /usr/lib/node_modules/** mr,
  /usr/local/lib/node_modules/** mr,

  deny /etc/shadow r,
  deny /etc/gshadow r,
  deny /root/** rwkx,
  deny /var/lib/lite-cpanel/** rwkx,
  deny /etc/mysql/** rwkx,
  deny /etc/letsencrypt/** rwkx,
}
""",
    }

    loaded = []
    errors = []
    for name, content in profiles.items():
        path = os.path.join(APPARMOR_DIR, name)
        try:
            with open(path, "w") as f:
                f.write(content)
            res = subprocess.run([parser, "-r", path], capture_output=True, text=True)
            if res.returncode == 0:
                loaded.append(name)
            else:
                errors.append(f"{name}: {(res.stderr or res.stdout).strip()}")
        except Exception as exc:
            errors.append(f"{name}: {exc}")

    if errors:
        return False, "; ".join(errors)
    return True, f"Loaded AppArmor profiles: {', '.join(loaded)}."


def apply_host_hardening():
    """Apply kernel sysctls, /proc hidepid, AppArmor profiles, and system Node runtime."""
    results = []
    ok1, msg1 = apply_kernel_hardening()
    results.append(msg1)

    ok2, msg2 = install_apparmor_profiles()
    results.append(msg2)

    ok3, msg3 = ensure_system_node_runtime()
    if ok3:
        results.append(f"System Node.js ready at {msg3}.")
    else:
        results.append(msg3)

    return ok1, " ".join(results)


def get_host_hardening_status():
    """Inspect current host hardening state."""
    sysctl_active = {}
    for k, expected in SYSCTL_SETTINGS.items():
        try:
            res = subprocess.run(["sysctl", "-n", k], capture_output=True, text=True, timeout=3)
            actual = res.stdout.strip() if res.returncode == 0 else "unavailable"
        except Exception:
            actual = "unavailable"
        sysctl_active[k] = {"expected": expected, "actual": actual, "ok": actual == expected}

    proc_hidepid = False
    try:
        with open("/proc/mounts", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[1] == "/proc" and "hidepid=" in parts[3]:
                    proc_hidepid = "hidepid=0" not in parts[3]
                    break
    except Exception:
        pass

    apparmor_loaded = False
    if os.path.exists("/sys/kernel/security/apparmor/profiles"):
        try:
            with open("/sys/kernel/security/apparmor/profiles", "r") as f:
                text = f.read()
                apparmor_loaded = "lite-cpanel-user-php" in text and "lite-cpanel-user-node" in text
        except Exception:
            pass

    node_bin = find_system_node_binary()
    return {
        "sysctl_file_exists": os.path.exists(SYSCTL_HARDENING_FILE),
        "sysctl_ok_count": sum(1 for v in sysctl_active.values() if v["ok"]),
        "sysctl_total": len(sysctl_active),
        "sysctl_details": sysctl_active,
        "proc_hidepid": proc_hidepid,
        "apparmor_loaded": apparmor_loaded,
        "system_node": node_bin,
        "terminal_admin_only": True,
        "docker_admin_only": True,
    }


def apply_user_cgroups(username, plan_limits=None):
    """Configure systemd user-{uid}.slice cgroups v2 resource limits for username."""
    if not is_valid_target_username(username):
        return False, "Invalid username."
    try:
        uid = pwd.getpwnam(username).pw_uid
    except KeyError:
        return False, f"System user '{username}' does not exist."

    limits = plan_limits or get_user_plan_limits(username) or {}
    cpu_quota = max(10, int(limits.get("cpu_quota_percent") or 100))
    memory_mb = max(128, int(limits.get("memory_max_mb") or 1024))
    tasks_max = max(16, int(limits.get("tasks_max") or 128))
    io_weight = max(10, min(10000, int(limits.get("io_weight") or 100)))

    slice_name = f"user-{uid}.slice"
    dropin_dir = os.path.join(SYSTEMD_UNIT_DIR, f"{slice_name}.d")
    dropin_path = os.path.join(dropin_dir, "50-lite-cpanel.conf")

    try:
        os.makedirs(dropin_dir, exist_ok=True)
        with open(dropin_path, "w") as f:
            f.write(
                "[Slice]\n"
                "CPUAccounting=yes\n"
                f"CPUQuota={cpu_quota}%\n"
                "MemoryAccounting=yes\n"
                f"MemoryMax={memory_mb}M\n"
                "TasksAccounting=yes\n"
                f"TasksMax={tasks_max}\n"
                "IOAccounting=yes\n"
                f"IOWeight={io_weight}\n"
            )
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
            subprocess.run(
                [
                    "systemctl",
                    "set-property",
                    slice_name,
                    "CPUAccounting=yes",
                    f"CPUQuota={cpu_quota}%",
                    "MemoryAccounting=yes",
                    f"MemoryMax={memory_mb}M",
                    "TasksAccounting=yes",
                    f"TasksMax={tasks_max}",
                    "IOAccounting=yes",
                    f"IOWeight={io_weight}",
                ],
                capture_output=True,
                check=False,
            )
        return True, f"Applied cgroups v2 limits to {slice_name}."
    except Exception as exc:
        return False, f"Failed to apply cgroups limits: {exc}"


def remove_user_cgroups(username):
    """Remove persisted systemd slice drop-in for username."""
    try:
        uid = pwd.getpwnam(username).pw_uid
    except KeyError:
        return
    dropin_dir = os.path.join(SYSTEMD_UNIT_DIR, f"user-{uid}.slice.d")
    dropin_path = os.path.join(dropin_dir, "50-lite-cpanel.conf")
    if os.path.exists(dropin_path):
        try:
            os.remove(dropin_path)
            if os.path.isdir(dropin_dir) and not os.listdir(dropin_dir):
                os.rmdir(dropin_dir)
            if shutil.which("systemctl"):
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
        except OSError:
            pass


def _is_www_data_in_group(username):
    try:
        import grp
        return "www-data" in grp.getgrnam(username).gr_mem
    except Exception:
        return False


def prepare_user_filesystem(username):
    """Create private temp dir and apply safe non-world-readable permissions inside /home/{username}."""
    if not is_valid_target_username(username):
        return False, "Invalid username."
    home_dir = f"/home/{username}"
    if not os.path.isdir(home_dir):
        return False, f"Home directory not found: {home_dir}"

    try:
        pw = pwd.getpwnam(username)
        uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        return False, f"System user '{username}' does not exist."

    tmp_dir = os.path.join(home_dir, "tmp")
    os.makedirs(tmp_dir, exist_ok=True)
    os.chown(tmp_dir, uid, gid)
    os.chmod(tmp_dir, 0o700)

    public_html = os.path.join(home_dir, "public_html")
    if os.path.isdir(public_html):
        # Ensure www-data can traverse/read static files via group while 'other' has 0 permissions
        subprocess.run(["usermod", "-aG", username, "www-data"], capture_output=True, check=False)
        subprocess.run(["chown", "-R", f"{username}:{username}", public_html], capture_output=True, check=False)
        subprocess.run(["find", public_html, "-type", "d", "-exec", "chmod", "2750", "{}", "+"], capture_output=True, check=False)
        subprocess.run(["find", public_html, "-type", "f", "-exec", "chmod", "0640", "{}", "+"], capture_output=True, check=False)

    # Preserve root:root 0755 if home_dir is an OpenSSH ChrootDirectory jail, otherwise 0710 + ACL
    try:
        st = os.stat(home_dir)
        if st.st_uid == 0:
            os.chmod(home_dir, 0o755)
        else:
            os.chmod(home_dir, 0o710)
            if shutil.which("setfacl"):
                subprocess.run(["setfacl", "-m", "u:www-data:x", home_dir], capture_output=True, check=False)
    except OSError:
        pass

    return True, f"Prepared isolated filesystem permissions for {username}."


def _get_www_data_gid(fallback_gid):
    try:
        return grp.getgrnam("www-data").gr_gid
    except KeyError:
        return fallback_gid


def _get_php_tmpfiles_conf_path(username):
    return f"/etc/tmpfiles.d/lite-cpanel-php-{_safe_service_token(username)}.conf"


def _ensure_user_php_runtime_dir(username, uid, fallback_gid):
    """Prepare setgid www-data socket dir (/run/lite-php/<user>) and persist via tmpfiles.d."""
    www_gid = _get_www_data_gid(fallback_gid)
    os.makedirs(PHP_RUN_DIR, exist_ok=True)
    try:
        os.chmod(PHP_RUN_DIR, 0o755)
    except OSError:
        pass

    user_run_dir = os.path.join(PHP_RUN_DIR, username)
    os.makedirs(user_run_dir, exist_ok=True)
    os.chown(user_run_dir, uid, www_gid)
    os.chmod(user_run_dir, 0o2750)

    tmpfiles_path = _get_php_tmpfiles_conf_path(username)
    try:
        os.makedirs(os.path.dirname(tmpfiles_path), exist_ok=True)
        group_name = "www-data" if www_gid != fallback_gid else username
        with open(tmpfiles_path, "w") as f:
            f.write(f"d {user_run_dir} 2750 {username} {group_name} -\n")
        os.chmod(tmpfiles_path, 0o644)
        if shutil.which("systemd-tmpfiles"):
            subprocess.run(["systemd-tmpfiles", "--create", tmpfiles_path], capture_output=True, check=False)
    except OSError:
        pass
    return user_run_dir


def _build_user_php_fpm_conf(username, php_version, strict_php=False, plan_limits=None):
    socket_path = get_user_php_socket_path(username, php_version)
    home_dir = f"/home/{username}"
    tmp_dir = f"{home_dir}/tmp"
    disable_line = (
        f"php_admin_value[disable_functions] = {DEFAULT_SAFE_DISABLE_FUNCTIONS}\n"
        if strict_php
        else ""
    )
    slowlog_cfg = get_user_php_slowlog_settings(username)
    slowlog_lines = ""
    if slowlog_cfg.get("enabled"):
        slow_path = os.path.join(tmp_dir, f"php{php_version}-fpm-slow.log")
        slow_timeout = int(slowlog_cfg.get("timeout_seconds") or 2)
        slowlog_lines = (
            f"slowlog = {slow_path}\n"
            f"request_slowlog_timeout = {slow_timeout}s\n"
        )
    return (
        f"[global]\n"
        f"pid = {PHP_RUN_DIR}/{username}/php{php_version}-fpm.pid\n"
        f"error_log = {home_dir}/tmp/php{php_version}-fpm-error.log\n"
        f"daemonize = no\n\n"
        f"[user_{username}]\n"
        f"listen = {socket_path}\n"
        f"listen.mode = 0660\n"
        f"pm = ondemand\n"
        f"pm.max_children = 10\n"
        f"pm.process_idle_timeout = 30s\n"
        f"pm.max_requests = 500\n"
        f"{slowlog_lines}"
        f"php_admin_value[open_basedir] = {home_dir}:{tmp_dir}:/usr/share/php:/usr/share/pear\n"
        f"php_admin_value[sys_temp_dir] = {tmp_dir}\n"
        f"php_admin_value[upload_tmp_dir] = {tmp_dir}\n"
        f"php_admin_value[session.save_path] = {tmp_dir}\n"
        f"{disable_line}"
    )


def _build_user_php_systemd_unit(username, php_version, fpm_bin, conf_path, uid):
    home_dir = f"/home/{username}"
    run_dir = os.path.join(PHP_RUN_DIR, username)
    apparmor_line = (
        "AppArmorProfile=lite-cpanel-user-php\n"
        if os.path.exists(os.path.join(APPARMOR_DIR, "lite-cpanel-user-php"))
        else ""
    )
    return (
        "[Unit]\n"
        f"Description=Lite-cPanel Isolated PHP {php_version} FPM ({username})\n"
        "After=network.target systemd-tmpfiles-setup.service\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={username}\n"
        f"Group={username}\n"
        f"ExecStart={fpm_bin} --nodaemonize --fpm-config {conf_path}\n"
        "ExecReload=/bin/kill -USR2 $MAINPID\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        f"Slice=user-{uid}.slice\n"
        "ProtectSystem=strict\n"
        "ProtectHome=tmpfs\n"
        f"BindPaths={home_dir}\n"
        f"ReadWritePaths={run_dir}\n"
        "BindReadOnlyPaths=-/etc/ssl/certs -/etc/resolv.conf -/usr/share/php\n"
        "InaccessiblePaths=-/root -/var/lib/lite-cpanel -/etc/shadow -/etc/mysql -/etc/letsencrypt\n"
        "PrivateTmp=yes\n"
        "PrivateDevices=yes\n"
        "ProtectKernelTunables=yes\n"
        "ProtectKernelModules=yes\n"
        "ProtectControlGroups=yes\n"
        "ProtectProc=invisible\n"
        "ProcSubset=pid\n"
        "NoNewPrivileges=yes\n"
        "CapabilityBoundingSet=\n"
        "RestrictSUIDSGID=yes\n"
        "LockPersonality=yes\n"
        "RestrictRealtime=yes\n"
        f"{apparmor_line}\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def provision_user_php_fpm(username, php_version, strict_php=False, plan_limits=None):
    """Create and start an isolated systemd PHP-FPM instance for (username, php_version)."""
    if not is_valid_target_username(username):
        return False, "Invalid username."
    if not re.fullmatch(r"\d+\.\d+", str(php_version or "")):
        return False, f"Invalid PHP version: {php_version}"

    fpm_bin = _find_php_fpm_binary(php_version)
    if not fpm_bin:
        return False, f"php-fpm{php_version} binary is not installed."

    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return False, f"System user '{username}' does not exist."

    tmp_dir = f"/home/{username}/tmp"
    os.makedirs(tmp_dir, exist_ok=True)
    os.chown(tmp_dir, pw.pw_uid, pw.pw_gid)
    os.chmod(tmp_dir, 0o700)

    error_log_path = os.path.join(tmp_dir, f"php{php_version}-fpm-error.log")
    slow_log_path = os.path.join(tmp_dir, f"php{php_version}-fpm-slow.log")
    for lp in (error_log_path, slow_log_path):
        if os.path.exists(lp) and not os.path.islink(lp):
            os.chown(lp, pw.pw_uid, pw.pw_gid)
            os.chmod(lp, 0o640)

    _ensure_user_php_runtime_dir(username, pw.pw_uid, pw.pw_gid)

    conf_dir = os.path.join(PHP_ISOLATION_CONF_DIR, str(php_version))
    os.makedirs(conf_dir, exist_ok=True)
    conf_path = os.path.join(conf_dir, f"{username}.conf")
    with open(conf_path, "w") as f:
        f.write(_build_user_php_fpm_conf(username, php_version, strict_php=strict_php, plan_limits=plan_limits))
    os.chmod(conf_path, 0o644)

    # Validate PHP-FPM config as the target user so any touched error_log stays owned by username
    chk_kwargs = {"capture_output": True, "text": True}
    if os.geteuid() == 0:
        chk_kwargs["user"] = pw.pw_uid
        chk_kwargs["group"] = pw.pw_gid
    chk = subprocess.run([fpm_bin, "-t", "--fpm-config", conf_path], **chk_kwargs)
    for lp in (error_log_path, slow_log_path):
        if os.path.exists(lp) and not os.path.islink(lp):
            try:
                os.chown(lp, pw.pw_uid, pw.pw_gid)
            except OSError:
                pass
    if chk.returncode != 0:
        return False, f"PHP-FPM config test failed: {(chk.stderr or chk.stdout).strip()}"

    service_name = get_user_php_service_name(username, php_version)
    unit_path = os.path.join(SYSTEMD_UNIT_DIR, service_name)
    with open(unit_path, "w") as f:
        f.write(_build_user_php_systemd_unit(username, php_version, fpm_bin, conf_path, pw.pw_uid))

    apply_user_cgroups(username, plan_limits=plan_limits)
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "stop", service_name], capture_output=True, check=False)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
        _ensure_user_php_runtime_dir(username, pw.pw_uid, pw.pw_gid)
        res = subprocess.run(["systemctl", "restart", service_name], capture_output=True, text=True)
        subprocess.run(["systemctl", "enable", service_name], capture_output=True, text=True)
        if res.returncode != 0:
            return False, f"Failed to start {service_name}: {(res.stderr or res.stdout).strip()}"

    return True, get_user_php_socket_path(username, php_version)


def remove_user_php_fpm(username, php_version=None):
    """Stop, disable, and delete isolated PHP-FPM systemd units and configs for username."""
    pattern = (
        f"lite-php-fpm-{php_version}-{_safe_service_token(username)}.service"
        if php_version
        else f"lite-php-fpm-*-{_safe_service_token(username)}.service"
    )
    for unit_path in glob.glob(os.path.join(SYSTEMD_UNIT_DIR, pattern)):
        svc = os.path.basename(unit_path)
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "disable", "--now", svc], capture_output=True, check=False)
        try:
            os.remove(unit_path)
        except OSError:
            pass

    conf_pattern = (
        os.path.join(PHP_ISOLATION_CONF_DIR, str(php_version), f"{username}.conf")
        if php_version
        else os.path.join(PHP_ISOLATION_CONF_DIR, "*", f"{username}.conf")
    )
    for conf_path in glob.glob(conf_pattern):
        try:
            os.remove(conf_path)
        except OSError:
            pass

    if php_version is None:
        tmpfiles_path = _get_php_tmpfiles_conf_path(username)
        if os.path.exists(tmpfiles_path):
            try:
                os.remove(tmpfiles_path)
            except OSError:
                pass
        run_dir = os.path.join(PHP_RUN_DIR, username)
        if os.path.isdir(run_dir):
            try:
                shutil.rmtree(run_dir)
            except OSError:
                pass

    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)


def _resolve_nextjs_exec(app_path, port):
    node_bin = find_system_node_binary()
    if not node_bin:
        ok, res = ensure_system_node_runtime()
        if not ok:
            return None, None, res
        node_bin = res

    npm_bin = os.path.join(os.path.dirname(node_bin), "npm")
    if not os.path.exists(npm_bin):
        npm_bin = shutil.which("npm") or "/usr/bin/npm"

    next_bin = os.path.join(app_path, "node_modules", ".bin", "next")
    pkg_json = os.path.join(app_path, "package.json")
    custom_start = False
    if os.path.isfile(pkg_json):
        try:
            with open(pkg_json, "r") as f:
                start_script = str((json.load(f).get("scripts") or {}).get("start") or "")
            if start_script and "next" not in start_script:
                custom_start = True
        except Exception:
            pass

    if os.path.exists(next_bin) and not custom_start:
        return f"{node_bin} {next_bin} start -p {int(port)}", node_bin, None
    return f"{npm_bin} start -- -p {int(port)}", node_bin, None


def provision_user_nextjs_service(username, domain, app_path, port, plan_limits=None):
    """Create and start a sandboxed systemd Next.js service owned by username."""
    if not is_valid_target_username(username):
        return False, "Invalid username."
    if not os.path.isdir(app_path):
        return False, f"Application directory does not exist: {app_path}"
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return False, f"System user '{username}' does not exist."

    exec_cmd, node_bin, err = _resolve_nextjs_exec(app_path, port)
    if err:
        return False, err

    try:
        from process_mgr import ensure_node_bin_executable
        ensure_node_bin_executable(app_path)
    except Exception:
        pass

    home_dir = f"/home/{username}"
    node_dir = os.path.dirname(node_bin)
    service_name = get_user_nextjs_service_name(domain)
    unit_path = os.path.join(SYSTEMD_UNIT_DIR, service_name)
    apparmor_line = (
        "AppArmorProfile=lite-cpanel-user-node\n"
        if os.path.exists(os.path.join(APPARMOR_DIR, "lite-cpanel-user-node"))
        else ""
    )

    unit_content = (
        "[Unit]\n"
        f"Description=Lite-cPanel Isolated Next.js App ({domain} / {username})\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={username}\n"
        f"Group={username}\n"
        f"WorkingDirectory={app_path}\n"
        f"Environment=HOME={home_dir}\n"
        f"Environment=PORT={int(port)}\n"
        "Environment=NODE_ENV=production\n"
        f"Environment=PATH={node_dir}:/usr/local/bin:/usr/bin:/bin\n"
        f"ExecStart={exec_cmd}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        f"Slice=user-{pw.pw_uid}.slice\n"
        "ProtectSystem=strict\n"
        "ProtectHome=tmpfs\n"
        f"BindPaths={home_dir}\n"
        "BindReadOnlyPaths=-/etc/ssl/certs -/etc/resolv.conf\n"
        "InaccessiblePaths=-/root -/var/lib/lite-cpanel -/etc/shadow -/etc/mysql -/etc/letsencrypt\n"
        "PrivateTmp=yes\n"
        "PrivateDevices=yes\n"
        "ProtectKernelTunables=yes\n"
        "ProtectKernelModules=yes\n"
        "ProtectControlGroups=yes\n"
        "ProtectProc=invisible\n"
        "ProcSubset=pid\n"
        "NoNewPrivileges=yes\n"
        "CapabilityBoundingSet=\n"
        "RestrictSUIDSGID=yes\n"
        "LockPersonality=yes\n"
        "RestrictRealtime=yes\n"
        f"{apparmor_line}\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    with open(unit_path, "w") as f:
        f.write(unit_content)

    apply_user_cgroups(username, plan_limits=plan_limits)
    try:
        from process_mgr import list_processes, manage_process
        if any(p.get("name") == domain for p in list_processes()):
            manage_process("delete", domain)
    except Exception:
        pass

    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "stop", service_name], capture_output=True, check=False)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
        res = subprocess.run(["systemctl", "restart", service_name], capture_output=True, text=True)
        subprocess.run(["systemctl", "enable", service_name], capture_output=True, text=True)
        if res.returncode != 0:
            return False, f"Failed to start {service_name}: {(res.stderr or res.stdout).strip()}"

    return True, f"Isolated Next.js service '{service_name}' started on port {port}."


def manage_user_nextjs_service(domain, action):
    """Run start/stop/restart/delete on an isolated Next.js systemd service."""
    if action not in ("start", "stop", "restart", "delete"):
        return False, "Invalid action."
    svc = get_user_nextjs_service_name(domain)
    unit_path = os.path.join(SYSTEMD_UNIT_DIR, svc)
    if not os.path.exists(unit_path):
        return False, f"Isolated service '{svc}' not found."

    if action == "delete":
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "disable", "--now", svc], capture_output=True, check=False)
        try:
            os.remove(unit_path)
        except OSError:
            pass
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
        return True, f"Service '{svc}' removed."

    res = subprocess.run(["systemctl", action, svc], capture_output=True, text=True)
    if res.returncode == 0:
        return True, f"Service '{svc}' {action}ed successfully."
    return False, (res.stderr or res.stdout or f"Failed to {action} {svc}").strip()


def get_user_nextjs_service_logs(domain, lines=100):
    """Fetch journalctl logs for an isolated Next.js systemd service."""
    svc = get_user_nextjs_service_name(domain)
    try:
        res = subprocess.run(
            ["journalctl", "-u", svc, "-n", str(int(lines)), "--no-pager"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.stdout or res.stderr or "No logs recorded yet."
    except Exception as exc:
        return f"Error fetching service logs: {exc}"


def remove_user_nextjs_service(domain):
    """Remove an isolated Next.js systemd unit if present."""
    svc = get_user_nextjs_service_name(domain)
    unit_path = os.path.join(SYSTEMD_UNIT_DIR, svc)
    if os.path.exists(unit_path):
        manage_user_nextjs_service(domain, "delete")


def list_user_nextjs_services(username=None):
    """Return status dicts for isolated Next.js systemd services."""
    services = []
    for unit_path in sorted(glob.glob(os.path.join(SYSTEMD_UNIT_DIR, "lite-nextjs-*.service"))):
        svc = os.path.basename(unit_path)
        domain = svc[len("lite-nextjs-"):-len(".service")]
        owner = ""
        port = ""
        try:
            with open(unit_path, "r") as f:
                content = f.read()
            m_user = re.search(r"^User=(.+)$", content, re.M)
            m_port = re.search(r"^Environment=PORT=(\d+)$", content, re.M)
            if m_user:
                owner = m_user.group(1).strip()
            if m_port:
                port = m_port.group(1).strip()
        except OSError:
            pass
        if username and owner != username:
            continue
        status = "unknown"
        if shutil.which("systemctl"):
            chk = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True)
            status = chk.stdout.strip() or "inactive"
        services.append({"name": domain, "service": svc, "user": owner, "port": port, "status": status})
    return services


_CRON_MACROS = {
    "@hourly": "hourly",
    "@daily": "daily",
    "@midnight": "daily",
    "@weekly": "weekly",
    "@monthly": "monthly",
    "@yearly": "yearly",
    "@annually": "yearly",
    "@reboot": "@reboot",
}
_DOW_MAP = {
    "0": "Sun", "7": "Sun", "sun": "Sun",
    "1": "Mon", "mon": "Mon",
    "2": "Tue", "tue": "Tue",
    "3": "Wed", "wed": "Wed",
    "4": "Thu", "thu": "Thu",
    "5": "Fri", "fri": "Fri",
    "6": "Sat", "sat": "Sat",
}


def _convert_cron_token(token, default_step_base, is_dow=False):
    tok = token.strip()
    if tok == "*":
        return "*"
    if "/" in tok:
        base_part, step_part = tok.split("/", 1)
        if not step_part.isdigit() or int(step_part) <= 0:
            raise ValueError(f"Invalid step '{token}'")
        if base_part == "*":
            return f"{default_step_base}/{int(step_part)}"
        converted_base = _convert_cron_token(base_part, default_step_base, is_dow=is_dow)
        return f"{converted_base}/{int(step_part)}"
    if "-" in tok:
        start_s, end_s = tok.split("-", 1)
        a = _convert_cron_token(start_s, default_step_base, is_dow=is_dow)
        b = _convert_cron_token(end_s, default_step_base, is_dow=is_dow)
        return f"{a}..{b}"
    if is_dow:
        mapped = _DOW_MAP.get(tok.lower())
        if not mapped:
            raise ValueError(f"Invalid weekday '{token}'")
        return mapped
    if not tok.isdigit():
        raise ValueError(f"Invalid cron field value '{token}'")
    return str(int(tok))


def _convert_cron_field(field, default_step_base, is_dow=False):
    parts = [_convert_cron_token(p, default_step_base, is_dow=is_dow) for p in field.split(",")]
    if "*" in parts and len(parts) > 1:
        raise ValueError(f"Invalid wildcard combination '{field}'")
    return ",".join(parts)


def cron_to_systemd_calendar(schedule):
    """Validate and convert a 5-field cron schedule (or @macro) to a systemd OnCalendar spec."""
    if not schedule or not isinstance(schedule, str):
        return False, "", "Schedule is required."
    if any(ch in schedule for ch in ("\n", "\r", "\x00")):
        return False, "", "Schedule contains invalid control characters."

    raw = schedule.strip()
    macro = _CRON_MACROS.get(raw.lower())
    if macro:
        return True, macro, ""

    fields = raw.split()
    if len(fields) != 5:
        return False, "", "Schedule must be a 5-field cron expression or @macro."
    for f in fields:
        if not re.fullmatch(r"[0-9a-zA-Z*,/-]+", f):
            return False, "", f"Invalid characters in schedule field '{f}'."

    min_f, hour_f, dom_f, month_f, dow_f = fields
    try:
        min_s = _convert_cron_field(min_f, "0")
        hour_s = _convert_cron_field(hour_f, "0")
        dom_s = _convert_cron_field(dom_f, "1")
        month_s = _convert_cron_field(month_f, "1")
        dow_s = _convert_cron_field(dow_f, "0", is_dow=True) if dow_f != "*" else "*"
    except ValueError as exc:
        return False, "", str(exc)

    dow_prefix = f"{dow_s} " if dow_s != "*" else ""
    spec = f"{dow_prefix}*-{month_s}-{dom_s} {hour_s}:{min_s}:00"

    analyzer = shutil.which("systemd-analyze")
    if analyzer:
        chk = subprocess.run([analyzer, "calendar", spec], capture_output=True, text=True)
        if chk.returncode != 0:
            return False, "", f"Unsupported cron schedule for systemd timer: {(chk.stderr or chk.stdout).strip()}"

    return True, spec, ""


def _write_user_cron_units(username, uid, unit_base, calendar_spec, command, plan_limits=None):
    home_dir = f"/home/{username}"
    tmp_dir = f"{home_dir}/tmp"
    os.makedirs(tmp_dir, exist_ok=True)
    os.chown(tmp_dir, uid, pwd.getpwnam(username).pw_gid)
    os.chmod(tmp_dir, 0o700)

    escaped_cmd = shlex.quote(command).replace("%", "%%")
    svc_name = f"{unit_base}.service"
    tmr_name = f"{unit_base}.timer"
    svc_path = os.path.join(SYSTEMD_UNIT_DIR, svc_name)
    tmr_path = os.path.join(SYSTEMD_UNIT_DIR, tmr_name)

    svc_content = (
        "[Unit]\n"
        f"Description=Lite-cPanel Isolated Cron Job ({username})\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"User={username}\n"
        f"Group={username}\n"
        f"WorkingDirectory={home_dir}\n"
        f"Environment=HOME={home_dir}\n"
        "Environment=PATH=/usr/local/bin:/usr/bin:/bin\n"
        f"ExecStart=/bin/sh -c {escaped_cmd}\n"
        f"StandardOutput=append:{tmp_dir}/cron.log\n"
        f"StandardError=append:{tmp_dir}/cron.log\n"
        f"Slice=user-{uid}.slice\n"
        "ProtectSystem=strict\n"
        "ProtectHome=tmpfs\n"
        f"BindPaths={home_dir}\n"
        "BindReadOnlyPaths=/etc/ssl/certs /etc/resolv.conf /usr/share/php\n"
        "InaccessiblePaths=/root /var/lib/lite-cpanel /etc/shadow /etc/mysql /etc/letsencrypt\n"
        "PrivateTmp=yes\n"
        "PrivateDevices=yes\n"
        "ProtectKernelTunables=yes\n"
        "ProtectKernelModules=yes\n"
        "ProtectControlGroups=yes\n"
        "ProtectProc=invisible\n"
        "ProcSubset=pid\n"
        "NoNewPrivileges=yes\n"
        "CapabilityBoundingSet=\n"
        "RestrictSUIDSGID=yes\n"
        "LockPersonality=yes\n"
        "RestrictRealtime=yes\n"
    )

    trigger_line = "OnBootSec=30s\n" if calendar_spec == "@reboot" else f"OnCalendar={calendar_spec}\nPersistent=true\n"
    tmr_content = (
        "[Unit]\n"
        f"Description=Lite-cPanel Isolated Cron Timer ({username})\n\n"
        "[Timer]\n"
        f"{trigger_line}"
        f"Unit={svc_name}\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )

    os.makedirs(SYSTEMD_UNIT_DIR, exist_ok=True)
    with open(svc_path, "w") as f:
        f.write(svc_content)
    with open(tmr_path, "w") as f:
        f.write(tmr_content)

    apply_user_cgroups(username, plan_limits=plan_limits)
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
        res = subprocess.run(["systemctl", "enable", "--now", tmr_name], capture_output=True, text=True)
        if res.returncode != 0:
            return False, f"Failed to enable timer {tmr_name}: {(res.stderr or res.stdout).strip()}"
    return True, tmr_name


def provision_user_cron_job(username, schedule, command, plan_limits=None):
    """Create a sandboxed systemd timer/service cron job for an isolated user."""
    if not is_valid_target_username(username):
        return False, "Invalid username."
    if not command or not isinstance(command, str) or any(ch in command for ch in ("\n", "\r", "\x00")):
        return False, "Cron command is invalid or contains control characters."

    ok_cal, cal_spec, err_cal = cron_to_systemd_calendar(schedule)
    if not ok_cal:
        return False, err_cal

    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return False, f"System user '{username}' does not exist."

    clean_sched = schedule.strip()
    clean_cmd = command.strip()

    conn = _db_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO user_cron_jobs (username, schedule, calendar_spec, command, unit_base)
        VALUES (?, ?, ?, ?, ?)
        """,
        (username, clean_sched, cal_spec, clean_cmd, f"pending-{username}-{os.getpid()}"),
    )
    job_id = cur.lastrowid
    unit_base = f"lite-cron-{_safe_service_token(username)}-{job_id}"
    cur.execute("UPDATE user_cron_jobs SET unit_base = ? WHERE id = ?", (unit_base, job_id))
    conn.commit()
    conn.close()

    ok_u, msg_u = _write_user_cron_units(username, pw.pw_uid, unit_base, cal_spec, clean_cmd, plan_limits=plan_limits)
    if not ok_u:
        conn = _db_conn()
        conn.execute("DELETE FROM user_cron_jobs WHERE id = ?", (job_id,))
        conn.commit()
        conn.close()
        return False, msg_u
    return True, "Sandboxed cron job added successfully."


def list_user_cron_jobs(username):
    """Return isolated systemd cron jobs for username."""
    if not username:
        return []
    conn = _db_conn()
    rows = conn.execute(
        "SELECT * FROM user_cron_jobs WHERE username = ? ORDER BY id ASC",
        (username,),
    ).fetchall()
    conn.close()
    jobs = []
    for r in rows:
        jobs.append({
            "index": r["id"],
            "line": f"{r['schedule']} {r['command']}",
            "is_comment": False,
            "schedule": r["schedule"],
            "command": r["command"],
            "calendar_spec": r["calendar_spec"],
            "unit_base": r["unit_base"],
            "isolated": True,
        })
    return jobs


def remove_user_cron_job(job_id, username):
    """Stop, disable, and delete a sandboxed cron job owned by username."""
    try:
        jid = int(job_id)
    except (TypeError, ValueError):
        return False, "Invalid job index."

    conn = _db_conn()
    row = conn.execute(
        "SELECT * FROM user_cron_jobs WHERE id = ? AND username = ?",
        (jid, username),
    ).fetchone()
    if not row:
        conn.close()
        return False, "Cron job not found."
    unit_base = row["unit_base"]
    conn.execute("DELETE FROM user_cron_jobs WHERE id = ? AND username = ?", (jid, username))
    conn.commit()
    conn.close()

    for suffix in (".timer", ".service"):
        uname = f"{unit_base}{suffix}"
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "disable", "--now", uname], capture_output=True, check=False)
        upath = os.path.join(SYSTEMD_UNIT_DIR, uname)
        if os.path.exists(upath):
            try:
                os.remove(upath)
            except OSError:
                pass
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
    return True, "Sandboxed cron job deleted successfully."


def cleanup_user_crons(username):
    """Remove all sandboxed cron timers/services and DB rows for username."""
    if not username:
        return
    conn = _db_conn()
    rows = conn.execute("SELECT unit_base FROM user_cron_jobs WHERE username = ?", (username,)).fetchall()
    conn.execute("DELETE FROM user_cron_jobs WHERE username = ?", (username,))
    conn.commit()
    conn.close()

    bases = {r["unit_base"] for r in rows}
    for upath in glob.glob(os.path.join(SYSTEMD_UNIT_DIR, f"lite-cron-{_safe_service_token(username)}-*")):
        bases.add(os.path.splitext(os.path.basename(upath))[0])

    for base in bases:
        for suffix in (".timer", ".service"):
            uname = f"{base}{suffix}"
            if shutil.which("systemctl"):
                subprocess.run(["systemctl", "disable", "--now", uname], capture_output=True, check=False)
            p = os.path.join(SYSTEMD_UNIT_DIR, uname)
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
    if bases and shutil.which("systemctl"):
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)


def migrate_user_crons(username, plan_limits=None):
    """Migrate existing crontab entries for username into sandboxed systemd cron jobs."""
    res = subprocess.run(["crontab", "-u", username, "-l"], capture_output=True, text=True)
    if res.returncode != 0 or not res.stdout.strip():
        return 0, []

    backup_dir = os.path.join(ISOLATION_BACKUPS_DIR, username)
    os.makedirs(backup_dir, exist_ok=True)
    cron_bak = os.path.join(backup_dir, "crontab.bak")
    with open(cron_bak, "w") as f:
        f.write(res.stdout)
    os.chmod(cron_bak, 0o600)

    migrated = 0
    warnings = []
    for raw_line in res.stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", line):
            continue
        if line.startswith("@"):
            parts = line.split(None, 1)
            sched, cmd = (parts[0], parts[1]) if len(parts) == 2 else (None, None)
        else:
            parts = line.split(None, 5)
            sched, cmd = (" ".join(parts[0:5]), parts[5]) if len(parts) == 6 else (None, None)
        if not sched or not cmd:
            continue
        ok, msg = provision_user_cron_job(username, sched, cmd, plan_limits=plan_limits)
        if ok:
            migrated += 1
        else:
            warnings.append(f"Skipped cron '{line}': {msg}")

    if not warnings:
        subprocess.run(["crontab", "-u", username, "-r"], capture_output=True, text=True)
    return migrated, warnings


def revert_user_crons(username):
    """Remove sandboxed cron timers and restore backed-up user crontab if present."""
    cleanup_user_crons(username)
    cron_bak = os.path.join(ISOLATION_BACKUPS_DIR, username, "crontab.bak")
    if os.path.exists(cron_bak):
        with open(cron_bak, "r") as f:
            raw = f.read()
        proc = subprocess.Popen(["crontab", "-u", username, "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.communicate(input=raw.encode())
        return True
    return False


def _get_user_all_domains(username, udata):
    domains = []
    if udata.get("main_domain"):
        domains.append(udata["main_domain"])
    for d in udata.get("domains") or []:
        if d not in domains:
            domains.append(d)
    return domains


def _get_user_ftp_accounts_in_home(username):
    """Return Pure-FTPd virtual accounts rooted inside /home/{username}/..."""
    from ftp_mgr import check_pureftpd_installed, get_ftp_users
    if not check_pureftpd_installed():
        return []
    prefix = f"/home/{username}"
    matched = []
    for u in get_ftp_users():
        d = u.get("directory") or ""
        if d == prefix or d.startswith(prefix + "/"):
            matched.append(u)
    return matched


def audit_isolation_readiness():
    """Stage 0 read-only dry-run audit across all shared users, vhosts, PM2, and FTP accounts."""
    from php_mgr import get_default_php_version, get_php_domains
    from process_mgr import list_processes

    users = get_users()
    default_php = get_default_php_version()
    all_php_domains = {d["domain"]: d for d in get_php_domains("admin", None)}
    pm2_procs = list_processes()
    host_status = get_host_hardening_status()

    user_reports = []
    for username, udata in users.items():
        domains = _get_user_all_domains(username, udata)
        nextjs_apps = udata.get("nextjs_apps") or []
        php_versions = sorted({
            (all_php_domains[d]["php_version"] or default_php or "")
            for d in domains
            if d in all_php_domains and (all_php_domains[d]["php_version"] or default_php)
        })
        root_pm2_matches = [
            p.get("name") for p in pm2_procs
            if p.get("name") in nextjs_apps
        ]
        ftp_users = _get_user_ftp_accounts_in_home(username)
        rec = get_user_isolation_record(username)
        user_reports.append({
            "username": username,
            "plan": udata.get("plan"),
            "isolated": bool(rec.get("isolated")),
            "strict_php": bool(rec.get("strict_php")),
            "domains_count": len(domains),
            "php_versions": php_versions,
            "nextjs_apps": nextjs_apps,
            "root_pm2_apps": root_pm2_matches,
            "ftp_accounts": [u["username"] for u in ftp_users],
            "backup_exists": os.path.isdir(os.path.join(ISOLATION_BACKUPS_DIR, username)),
        })

    return {
        "host": host_status,
        "users": user_reports,
        "total_users": len(user_reports),
        "isolated_users": sum(1 for u in user_reports if u["isolated"]),
        "root_pm2_count": len(pm2_procs),
    }


def _snapshot_user_configs(username, domains):
    backup_dir = os.path.join(ISOLATION_BACKUPS_DIR, username)
    os.makedirs(backup_dir, exist_ok=True)
    manifest = {"vhosts": {}, "pm2_apps": []}

    for domain in domains:
        candidates = [
            f"/etc/apache2/sites-available/{domain}.conf",
            f"/etc/apache2/sites-available/{domain}-le-ssl.conf",
            f"/etc/nginx/sites-available/{domain}",
        ]
        for path in candidates:
            if os.path.exists(path):
                with open(path, "r") as f:
                    manifest["vhosts"][path] = f.read()

    manifest_path = os.path.join(backup_dir, "manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)
    os.chmod(manifest_path, 0o600)
    return manifest


def migrate_user_isolation(username, strict_php=False):
    """Stage 2 canary/per-user isolation migration with backup snapshots and rollback on failure."""
    if not is_valid_target_username(username):
        return False, "Invalid or protected username."

    udata = get_user_data(username)
    if not udata:
        return False, f"User '{username}' not found."

    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return False, f"Linux user '{username}' does not exist."

    from php_mgr import (
        _update_apache_vhost_php,
        _update_nginx_vhost_php,
        get_default_php_version,
        get_php_domains,
    )
    from hosting_mgr import get_nextjs_port
    from nextjs_mgr import get_nextjs_apps
    from process_mgr import list_processes, manage_process
    from ftp_mgr import run_system_command

    domains = _get_user_all_domains(username, udata)
    manifest = _snapshot_user_configs(username, domains)
    plan_limits = get_user_plan_limits(username)

    # 1. Filesystem prep & cgroups v2 slice
    prepare_user_filesystem(username)
    apply_user_cgroups(username, plan_limits=plan_limits)

    # 2. Provision isolated PHP-FPM sockets for every PHP version used by user's domains
    default_php = get_default_php_version()
    php_domain_map = {d["domain"]: d for d in get_php_domains("admin", None)}
    sockets_by_domain = {}

    for domain in domains:
        info = php_domain_map.get(domain)
        if not info:
            continue
        ver = info.get("php_version") or default_php
        if not ver:
            continue
        ok_fpm, sock_or_err = provision_user_php_fpm(
            username, ver, strict_php=strict_php, plan_limits=plan_limits
        )
        if not ok_fpm:
            return False, f"PHP-FPM isolation failed for {username} (PHP {ver}): {sock_or_err}"
        sockets_by_domain[domain] = (ver, sock_or_err)

    # 3. Atomic vhost cutover with configtest + rollback
    apache_touched = False
    nginx_touched = False
    try:
        for domain, (ver, sock_path) in sockets_by_domain.items():
            for ap_path in (
                f"/etc/apache2/sites-available/{domain}.conf",
                f"/etc/apache2/sites-available/{domain}-le-ssl.conf",
            ):
                if os.path.exists(ap_path):
                    ok, err = _update_apache_vhost_php(ap_path, ver, sock_path)
                    if not ok:
                        raise RuntimeError(err)
                    apache_touched = True

            ng_path = f"/etc/nginx/sites-available/{domain}"
            if os.path.exists(ng_path):
                with open(ng_path, "r") as f:
                    ng_content = f.read()
                is_hybrid = ("proxy_pass http://127.0.0.1:8080" in ng_content and "fastcgi_pass" not in ng_content)
                if not is_hybrid:
                    ok, err = _update_nginx_vhost_php(ng_path, sock_path)
                    if not ok:
                        raise RuntimeError(err)
                    nginx_touched = True

        if apache_touched and shutil.which("apache2ctl"):
            t_ap = subprocess.run(["apache2ctl", "configtest"], capture_output=True, text=True)
            if t_ap.returncode != 0:
                raise RuntimeError(f"Apache configtest failed: {(t_ap.stderr or t_ap.stdout).strip()}")
            subprocess.run(["systemctl", "reload", "apache2"], check=True, capture_output=True, text=True)

        if nginx_touched and shutil.which("nginx"):
            t_ng = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
            if t_ng.returncode != 0:
                raise RuntimeError(f"Nginx config test failed: {(t_ng.stderr or t_ng.stdout).strip()}")
            subprocess.run(["systemctl", "reload", "nginx"], check=True, capture_output=True, text=True)
    except Exception as exc:
        for path, orig in manifest.get("vhosts", {}).items():
            try:
                with open(path, "w") as f:
                    f.write(orig)
            except OSError:
                pass
        return False, f"Vhost cutover failed and rolled back for {username}: {exc}"

    # 4. Migrate Next.js apps out of /root/.pm2 into per-user systemd services
    nextjs_apps = get_nextjs_apps("user", username)
    root_pm2_names = {p.get("name") for p in list_processes()}
    migrated_next = []
    for app in nextjs_apps:
        dom = app["domain"]
        app_path = app["path"]
        port = get_nextjs_port(dom) or app.get("port")
        if not port or port == "Unknown":
            continue
        if dom not in root_pm2_names and not os.path.exists(os.path.join(app_path, "package.json")):
            continue
        if dom in root_pm2_names:
            manage_process("delete", dom)
        ok_nx, msg_nx = provision_user_nextjs_service(username, dom, app_path, port, plan_limits=plan_limits)
        if ok_nx:
            migrated_next.append(dom)
        else:
            logging.warning("Next.js isolation warning for %s (%s): %s", username, dom, msg_nx)

    # 5. Remap Pure-FTPd virtual users from UID 33 to user's UID/GID
    ftp_updated = 0
    for fu in _get_user_ftp_accounts_in_home(username):
        r = run_system_command(
            ["pure-pw", "usermod", fu["username"], "-u", str(pw.pw_uid), "-g", str(pw.pw_gid), "-m"]
        )
        if r.returncode == 0:
            ftp_updated += 1

    # 6. Migrate existing user crontab jobs into sandboxed systemd timers
    cron_migrated, cron_warnings = migrate_user_crons(username, plan_limits=plan_limits)
    for w in cron_warnings:
        logging.warning("Cron isolation warning for %s: %s", username, w)

    set_user_isolation_record(username, isolated=True, strict_php=strict_php, mode="systemd")
    return True, (
        f"Isolated '{username}' ({len(sockets_by_domain)} PHP domain(s), "
        f"{len(migrated_next)} Next.js app(s), {ftp_updated} FTP account(s), "
        f"{cron_migrated} cron job(s), cgroups v2 active)."
    )


def revert_user_isolation(username):
    """Restore backed-up vhosts and remove isolated PHP-FPM / Next.js units for username."""
    if not is_valid_target_username(username):
        return False, "Invalid username."

    manifest_path = os.path.join(ISOLATION_BACKUPS_DIR, username, "manifest.json")
    restored = 0
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path, "r") as f:
                manifest = json.load(f)
            for path, content in (manifest.get("vhosts") or {}).items():
                if os.path.exists(os.path.dirname(path)):
                    with open(path, "w") as vf:
                        vf.write(content)
                    restored += 1
            if restored and shutil.which("systemctl"):
                if shutil.which("apache2ctl"):
                    if subprocess.run(["apache2ctl", "configtest"], capture_output=True).returncode == 0:
                        subprocess.run(["systemctl", "reload", "apache2"], capture_output=True)
                if shutil.which("nginx"):
                    if subprocess.run(["nginx", "-t"], capture_output=True).returncode == 0:
                        subprocess.run(["systemctl", "reload", "nginx"], capture_output=True)
        except Exception as exc:
            return False, f"Failed restoring vhost backups: {exc}"

    remove_user_php_fpm(username)
    for svc in list_user_nextjs_services(username=username):
        remove_user_nextjs_service(svc["name"])
    revert_user_crons(username)
    remove_user_cgroups(username)
    set_user_isolation_record(username, isolated=False, strict_php=False, mode="legacy")
    return True, f"Reverted '{username}' from isolation ({restored} vhost config(s) restored)."


def migrate_all_users_isolation(strict_php=False):
    """Sequentially isolate all currently non-isolated users."""
    users = get_users()
    succeeded = []
    failed = []
    for username in users:
        if is_user_isolated(username):
            continue
        ok, msg = migrate_user_isolation(username, strict_php=strict_php)
        if ok:
            succeeded.append(username)
        else:
            failed.append(f"{username}: {msg}")

    if failed and not succeeded:
        return False, "; ".join(failed)
    if failed:
        return False, f"Isolated {len(succeeded)} user(s), {len(failed)} failed: {'; '.join(failed)}"
    return True, f"Isolated {len(succeeded)} user(s) successfully."


def repair_all_isolated_php_fpm():
    """Rebuild and restart isolated PHP-FPM configs, systemd units, runtime dirs, and error logs."""
    if os.path.exists(APPARMOR_DIR):
        install_apparmor_profiles()

    from php_mgr import get_default_php_version, get_php_domains
    default_php = get_default_php_version()
    php_domain_map = {d["domain"]: d for d in get_php_domains("admin", None)}

    users = get_users()
    repaired_units = 0
    errors = []

    for username, udata in users.items():
        if not is_user_isolated(username):
            continue
        rec = get_user_isolation_record(username)
        strict_php = bool(rec.get("strict_php"))
        plan_limits = get_user_plan_limits(username)

        versions = set()
        for conf in glob.glob(os.path.join(PHP_ISOLATION_CONF_DIR, "*", f"{username}.conf")):
            ver = os.path.basename(os.path.dirname(conf))
            if re.fullmatch(r"\d+\.\d+", ver):
                versions.add(ver)
        for domain in _get_user_all_domains(username, udata):
            info = php_domain_map.get(domain)
            if info:
                ver = info.get("php_version") or default_php
                if ver and ver != "Unknown":
                    versions.add(ver)

        for ver in sorted(versions):
            ok, msg = provision_user_php_fpm(
                username, ver, strict_php=strict_php, plan_limits=plan_limits
            )
            if ok:
                repaired_units += 1
            else:
                errors.append(f"{username} (PHP {ver}): {msg}")

        try:
            from nextjs_mgr import get_nextjs_apps
            next_map = {a["domain"]: a for a in get_nextjs_apps("user", username)}
        except Exception:
            next_map = {}
        for svc in list_user_nextjs_services(username=username):
            dom = svc["name"]
            port = svc.get("port")
            app_info = next_map.get(dom)
            if app_info and port:
                ok_nx, msg_nx = provision_user_nextjs_service(
                    username, dom, app_info["path"], port, plan_limits=plan_limits
                )
                if ok_nx:
                    repaired_units += 1
                else:
                    errors.append(f"{username} (Next.js {dom}): {msg_nx}")

    if errors and repaired_units == 0:
        return False, "; ".join(errors)
    if errors:
        return False, f"Repaired {repaired_units} isolated service(s), errors: {'; '.join(errors)}"
    return True, f"Repaired and restarted {repaired_units} isolated PHP-FPM / Next.js service(s) successfully."


def cleanup_user_isolation(username):
    """Remove all isolation units, configs, slices, backups, and DB state for a deleted user."""
    if not username:
        return
    remove_user_php_fpm(username)
    for svc in list_user_nextjs_services(username=username):
        remove_user_nextjs_service(svc["name"])
    cleanup_user_crons(username)
    remove_user_cgroups(username)

    for run_dir in (os.path.join(PHP_RUN_DIR, username), os.path.join(ISOLATION_BACKUPS_DIR, username)):
        if os.path.isdir(run_dir):
            try:
                shutil.rmtree(run_dir)
            except OSError:
                pass

    try:
        conn = _db_conn()
        conn.execute("DELETE FROM user_isolation WHERE username = ?", (username,))
        conn.execute("DELETE FROM php_slowlog_settings WHERE username = ?", (username,))
        conn.commit()
        conn.close()
    except Exception:
        pass


def get_isolation_overview():
    """Return full overview data for the Admin User Isolation dashboard."""
    audit = audit_isolation_readiness()
    settings = get_isolation_settings()
    for u in audit["users"]:
        if u.get("isolated"):
            u["php_services"] = get_user_php_fpm_services(u["username"])
        else:
            u["php_services"] = []
    return {
        "host": audit["host"],
        "users": audit["users"],
        "total_users": audit["total_users"],
        "isolated_users": audit["isolated_users"],
        "root_pm2_count": audit["root_pm2_count"],
        "settings": settings,
    }

